"""Runseal sandbox provider for the OpenAI Agents SDK.

Implements the SDK's provider contract (BaseSandboxClient /
BaseSandboxSession, per OpenAI's "Build a sandbox provider" guide)
on top of Runseal: every command the SDK executes in the session is
one sealed Runseal run, and every run leaves a verifiable receipt
(an AER-1 receipt, signed host-side with Ed25519) binding the exact
command, the workspace snapshot it ran against, and its outputs. File reads and writes through the
SDK's session API operate on the staged workspace and are bound
into the next exec's receipt. When the session stops, all of its
receipts are collected into an evidence pack that verifies offline
with no network and no Runseal account:

    from runseal import verify_evidence_pack
    ok, reasons = verify_evidence_pack(pack)

What is backed, and what is not (stated plainly, per the guide's
rule that unsupported features are rejected, never silently routed
to the host):

- Shell exec: backed, sealed per command.
- File read/write and workspace persist/hydrate (tar): backed,
  against the staged workspace.
- Manifests: file and directory entries under the manifest root are
  applied by the SDK's own machinery over the sealed primitives.
  Manifests carrying mounts, extra path grants, users or groups are
  rejected with a clear error: the sealed guest has no mount or
  account model to honor them with.
- PTY sessions: not supported (the base class raises
  NotImplementedError; supports_pty() stays False).
- Exposed ports: not supported; no port is ever configured, and
  resolving one raises the SDK's ExposedPortUnavailableError.
- Per-user execution: not supported; a user argument on exec,
  read or write is rejected, never ignored. The one execution user
  is recorded on each receipt, not enforced.
- Snapshots: the SDK's snapshot specs are carried in session state
  as the SDK defines them; workspace persistence between stop and
  resume runs through persist_workspace/hydrate_workspace tar
  streams, not through a snapshot store of our own.

The execution engine is Runseal's shipped local runner (a Python
subprocess sandbox with PID, mount and network namespaces and
egress deny-all), not a container and not a microVM, and receipts
say so. Network is denied inside every run, so commands that need
the network fail inside the sandbox instead of reaching it.

Receipts are live-client state, never serialized session state:
they are written under the client's receipts directory
(<receipts_dir>/<session_id>/), which defaults to
$RUNSEAL_HOME/agents-sdk-receipts (or ~/.runseal/agents-sdk-receipts).
Resuming a session from serialized state requires a live client
configured by the application, exactly as the guide prescribes.
"""
import asyncio
import io
import json
import os
import shlex
import shutil
import tarfile
import tempfile
import uuid
from pathlib import Path
from typing import Literal

from agents.sandbox import Manifest
from agents.sandbox.session import (
    BaseSandboxClient,
    BaseSandboxClientOptions,
    BaseSandboxSession,
    Dependencies,
    Instrumentation,
    SandboxSession,
    SandboxSessionState,
)
from agents.sandbox.snapshot import SnapshotBase, SnapshotSpec, resolve_snapshot
from agents.sandbox.types import ExecResult

from runseal import build_evidence_pack
from runseal.receipt import TransparencyLog

from ._workspace import SealedWorkspace


class RunsealSandboxSessionState(SandboxSessionState):
    type: Literal["runseal"] = "runseal"


class RunsealSandboxClientOptions(BaseSandboxClientOptions):
    type: Literal["runseal"] = "runseal"
    # Per-exec timeout in seconds for sessions created with these
    # options; None keeps the client's default.
    timeout: float | None = None


def _unsupported_manifest_features(manifest):
    """Feature names in the manifest this provider cannot honor.
    Empty list means the manifest is fully supported."""
    problems = []
    if manifest.mount_targets():
        problems.append("mounts")
    if manifest.extra_path_grants:
        problems.append("extra path grants")
    if manifest.users:
        problems.append("manifest users")
    if manifest.groups:
        problems.append("manifest groups")
    return problems


def _validate_manifest(manifest):
    problems = _unsupported_manifest_features(manifest)
    if problems:
        raise ValueError(
            "RunsealSandboxClient does not support %s: the sealed "
            "guest has no mount, path-grant or account model to "
            "honor them with. Remove them from the manifest."
            % (", ".join(problems),)
        )


class RunsealSandboxSession(BaseSandboxSession):
    """A session whose every exec is one sealed Runseal run."""

    state: RunsealSandboxSessionState

    def __init__(self, *, state, workspace_root, receipts_dir, timeout=300):
        self.state = state
        self._timeout = timeout
        self._running = False
        self._workspace_root = workspace_root
        self._receipts_dir = receipts_dir
        self._workspace = SealedWorkspace(workspace_root, receipts_dir=receipts_dir)
        self._pack_written = False

    # -- introspection for applications ---------------------------

    @property
    def receipts(self):
        """The receipts of this session's sealed runs, in order."""
        return list(self._workspace.receipts)

    @property
    def latest_receipt_id(self):
        """The receipt id of the most recent sealed run, or None."""
        receipts = self._workspace.receipts
        return receipts[-1].get("id") if receipts else None

    @property
    def receipts_dir(self):
        return self._receipts_dir

    # -- lifecycle -------------------------------------------------

    async def _ensure_backend_started(self) -> None:
        self._running = True

    async def _shutdown_backend(self) -> None:
        self._running = False

    async def running(self) -> bool:
        return self._running

    async def _after_stop(self) -> None:
        await asyncio.to_thread(self.finalize_pack)

    def finalize_pack(self):
        """Collect the session's receipts into an evidence pack on
        disk (idempotent). Called at stop; the client also calls it
        before delete in case stop was skipped."""
        if self._pack_written or not self._workspace.receipts:
            return
        receipts = list(self._workspace.receipts)
        pack = self._build_pack(receipts)
        record = {
            "session_id": str(self.state.session_id),
            "backend": "runseal",
            "manifest_root": self.state.manifest.root,
            "receipt_ids": [r.get("id") for r in receipts],
            "latest_receipt_id": receipts[-1].get("id"),
            "evidence_pack": "session-evidence-pack.json",
        }
        with open(
            os.path.join(self._receipts_dir, "session-evidence-pack.json"), "w"
        ) as f:
            json.dump(pack, f, indent=2, sort_keys=True)
        with open(os.path.join(self._receipts_dir, "session-record.json"), "w") as f:
            json.dump(record, f, indent=2, sort_keys=True)
        self._pack_written = True

    def _build_pack(self, receipts):
        try:
            entries = TransparencyLog().entries()
        except Exception:
            entries = None
        try:
            return build_evidence_pack(receipts, log_entries=entries)
        except ValueError:
            # A receipt anchored under a different Runseal home than
            # the ambient log: ship the chain-free pack rather than
            # no pack.
            return build_evidence_pack(receipts)

    # -- manifest ---------------------------------------------------

    async def _validate_manifest_application(
        self, *, only_ephemeral=False, manifest=None, session_running=None
    ) -> None:
        _validate_manifest(manifest or self.state.manifest)

    # -- path mapping ------------------------------------------------

    def _map_path(self, path):
        """Map an SDK path to a staged workspace path. Absolute
        paths are sandbox paths; relative paths resolve under the
        manifest root. The staged root is the sandbox's "/"."""
        root = self.state.manifest.root or "/workspace"
        s = str(path)
        if s == root or s.startswith("/") or root == "/":
            return s
        return root.rstrip("/") + "/" + s

    def _root_rel(self):
        return (self.state.manifest.root or "/workspace").strip("/")

    # -- exec ---------------------------------------------------------

    async def exec(self, *command, timeout=None, shell=True, user=None):
        if user is not None:
            raise ValueError(
                "Runseal sandbox sessions do not support per-user "
                "execution; omit the user argument (or the agent's "
                "run_as setting)."
            )
        return await super().exec(
            *command, timeout=timeout, shell=shell, user=user
        )

    async def _exec_internal(self, *command, timeout=None):
        parts = [str(c) for c in command]
        cmdline = shlex.join(parts)
        effective_timeout = timeout if timeout is not None else self._timeout
        env = {}
        try:
            resolved = await self.state.manifest.environment.resolve()
            env = {str(k): str(v) for k, v in dict(resolved).items()}
        except Exception:
            env = {}
        result = await asyncio.to_thread(
            self._workspace.run,
            cmdline,
            cwd=self._root_rel() or ".",
            env=env,
            timeout=effective_timeout,
            path_roots=[self.state.manifest.root or "/workspace"],
        )
        if result.get("outcome") == "timeout":
            raise TimeoutError(
                "sandbox command timed out after %s seconds" % (effective_timeout,)
            )
        stdout = result["stdout"]
        stderr = result["stderr"]
        return ExecResult(
            stdout=stdout.encode() if isinstance(stdout, str) else (stdout or b""),
            stderr=stderr.encode() if isinstance(stderr, str) else (stderr or b""),
            exit_code=result["exit_code"],
        )

    # -- files ---------------------------------------------------------

    async def read(self, path, *, user=None):
        if user is not None:
            raise ValueError(
                "Runseal sandbox sessions do not support per-user file "
                "access; omit the user argument."
            )
        data = await asyncio.to_thread(
            self._workspace.read, self._map_path(path)
        )
        return io.BytesIO(data)

    async def write(self, path, data, *, user=None):
        if user is not None:
            raise ValueError(
                "Runseal sandbox sessions do not support per-user file "
                "access; omit the user argument."
            )
        payload = data.read()
        if isinstance(payload, str):
            payload = payload.encode()
        await asyncio.to_thread(
            self._workspace.write, self._map_path(path), payload or b""
        )

    # -- workspace persistence -----------------------------------------

    async def persist_workspace(self):
        return await asyncio.to_thread(self._persist_workspace_sync)

    def _persist_workspace_sync(self):
        base = self._workspace.resolve(self._root_rel() or ".")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            if os.path.isdir(base):
                for dirpath, _dirnames, filenames in os.walk(base):
                    for name in filenames:
                        full = os.path.join(dirpath, name)
                        arc = os.path.relpath(full, base)
                        tar.add(full, arcname=arc)
        buf.seek(0)
        return buf

    async def hydrate_workspace(self, data):
        payload = data.read()
        await asyncio.to_thread(self._hydrate_workspace_sync, payload or b"")

    def _hydrate_workspace_sync(self, payload):
        if not payload:
            return
        base = self._workspace.resolve(self._root_rel() or ".")
        os.makedirs(base, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tar:
            for member in tar.getmembers():
                name = os.path.normpath(member.name)
                if name.startswith("..") or os.path.isabs(name):
                    raise ValueError(
                        "workspace archive member escapes the workspace: %r"
                        % (member.name,)
                    )
                if member.isdir():
                    os.makedirs(os.path.join(base, name), exist_ok=True)
                elif member.isfile():
                    src = tar.extractfile(member)
                    dest = os.path.join(base, name)
                    parent = os.path.dirname(dest)
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    with open(dest, "wb") as f:
                        shutil.copyfileobj(src, f)


def _default_receipts_dir():
    override = os.environ.get("RUNSEAL_RECEIPTS_DIR")
    if override:
        return override
    home = os.environ.get("RUNSEAL_HOME") or os.path.join(
        os.path.expanduser("~"), ".runseal"
    )
    return os.path.join(home, "agents-sdk-receipts")


class RunsealSandboxClient(BaseSandboxClient[RunsealSandboxClientOptions | None]):
    """Create Runseal-backed sandbox sessions for the Agents SDK.

    Receipts and evidence packs are live-client configuration, not
    session state: they are written under receipts_dir (default
    $RUNSEAL_HOME/agents-sdk-receipts), one directory per session
    id, and survive delete(). The staged workspace is a client-owned
    temp directory removed by delete().
    """

    backend_id = "runseal"
    supports_default_options = True

    def __init__(
        self,
        *,
        receipts_dir=None,
        timeout=300,
        instrumentation=None,
        dependencies=None,
    ):
        self._receipts_dir = receipts_dir or _default_receipts_dir()
        self._timeout = timeout
        self._instrumentation = (
            instrumentation if instrumentation is not None else Instrumentation()
        )
        self._dependencies = dependencies
        self._workspace_roots = {}

    def _make_session(self, state, options=None):
        session_id = str(state.session_id)
        workspace_root = tempfile.mkdtemp(prefix="runseal-agents-")
        self._workspace_roots[session_id] = workspace_root
        receipts_dir = os.path.join(self._receipts_dir, session_id)
        timeout = self._timeout
        if options is not None and getattr(options, "timeout", None) is not None:
            timeout = options.timeout
        return RunsealSandboxSession(
            state=state,
            workspace_root=workspace_root,
            receipts_dir=receipts_dir,
            timeout=timeout,
        )

    async def create(
        self,
        *,
        snapshot: SnapshotSpec | SnapshotBase | None = None,
        manifest: Manifest | None = None,
        options: RunsealSandboxClientOptions | None = None,
    ) -> SandboxSession:
        manifest = manifest if manifest is not None else Manifest()
        _validate_manifest(manifest)
        self._validate_manifest_for_create(manifest)
        session_id = uuid.uuid4()
        state = RunsealSandboxSessionState(
            session_id=session_id,
            manifest=manifest,
            snapshot=resolve_snapshot(snapshot, str(session_id)),
        )
        inner = self._make_session(state, options)
        return self._wrap_session(inner, instrumentation=self._instrumentation)

    async def resume(self, state: SandboxSessionState) -> SandboxSession:
        if not isinstance(state, RunsealSandboxSessionState):
            raise TypeError(
                "RunsealSandboxClient.resume expects a "
                "RunsealSandboxSessionState"
            )
        _validate_manifest(state.manifest)
        inner = self._make_session(state)
        return self._wrap_session(inner, instrumentation=self._instrumentation)

    async def delete(self, session: SandboxSession) -> SandboxSession:
        inner = session._inner
        if isinstance(inner, RunsealSandboxSession):
            inner.finalize_pack()
            root = self._workspace_roots.pop(str(inner.state.session_id), None)
            if root:
                shutil.rmtree(root, ignore_errors=True)
        return session

    def deserialize_session_state(self, payload: dict) -> SandboxSessionState:
        return self._deserialize_session_state_payload(
            payload, RunsealSandboxSessionState
        )
