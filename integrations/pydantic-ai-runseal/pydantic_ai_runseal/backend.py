"""A Pydantic AI workspace backend whose commands are sealed runs.

`RunsealWorkspaceBackend` implements the `pydantic_ai.workspaces`
backend protocols (`WorkspaceBackend`, `SupportsCommands`,
`SupportsFilesystem`, `SupportsRealpath`, `SupportsRunInDirectory`).
The workspace is a staged host directory, like the framework's own
local backend, with one difference that is the whole point: the
local backend runs commands as plain host subprocesses and isolates
nothing, while every command here executes inside the Runseal guest
as one sealed run and produces a verifiable AER-1 receipt binding
the command, the workspace state going in, and every file coming
out. File operations act on the staged directory directly and are
bound into the next command's receipt, the same shape as the other
Runseal integration packages.

Verify any receipt offline, with no account:

    pip install runsealtech
    runseal verify <receipts-dir>/<receipt-id>.json
"""
from __future__ import annotations

import os
import shutil
import tempfile
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path

import anyio

from pydantic_ai.workspaces import (
    CommandResult,
    FileEntry,
    WorkspaceRef,
    WorkspaceTimeoutError,
    WorkspaceUnavailableError,
)
from pydantic_ai.workspaces.protocol import validate_timeout

from pydantic_ai_runseal._workspace import SealedWorkspace

__all__ = ("RunsealWorkspaceBackend",)

PROVIDER = "runseal"


class RunsealWorkspaceBackend:
    """A workspace backend that seals every command it runs.

    Args:
        root: The staged workspace directory. A leading "~" is
            expanded to the home directory. When omitted, a fresh
            directory path under the system temp dir is chosen at
            construction; the directory itself is created lazily on
            the first operation, never at construction.
        ref: Attach to the environment a previous backend created.
            The ref's provider must be "runseal" and its id is the
            workspace directory; attaching never creates a
            replacement, so a first operation on a directory that is
            gone raises `WorkspaceUnavailableError`.
        receipts_dir: Directory that receives one JSON file per
            receipt, named by receipt id. When unset, receipts are
            kept in memory on `receipts` only.
        timeout: Default per-command timeout in seconds, used when a
            call passes no timeout of its own.
        env: Environment variables for every command, layered under
            each call's own `env`.
    """

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        ref: WorkspaceRef | None = None,
        receipts_dir: str | Path | None = None,
        timeout: float = 300,
        env: Mapping[str, str] | None = None,
    ):
        self._attach = ref is not None
        if ref is not None:
            if ref.provider != PROVIDER:
                raise ValueError(
                    "cannot attach to a workspace of provider %r" % (ref.provider,)
                )
            root = ref.id
        elif root is None:
            root = os.path.join(
                tempfile.gettempdir(), "runseal-pydantic-ai", uuid.uuid4().hex
            )
        self._root = os.path.abspath(os.path.expanduser(os.fspath(root)))
        self._ref = WorkspaceRef(provider=PROVIDER, id=self._root)
        self._receipts_dir = (
            os.path.abspath(os.path.expanduser(os.fspath(receipts_dir)))
            if receipts_dir
            else None
        )
        self._timeout = timeout
        self._env = dict(env or {})
        self._workspace: SealedWorkspace | None = None
        self._lock = anyio.Lock()

    @property
    def ref(self) -> WorkspaceRef:
        """`WorkspaceRef(provider='runseal', id=<workspace directory>)`,
        available from construction and never changed afterwards."""
        return self._ref

    @property
    def receipts(self) -> list:
        """The receipts of every command this backend has run."""
        return self._workspace.receipts if self._workspace else []

    async def _ensure(self) -> SealedWorkspace:
        if self._workspace is None:
            async with self._lock:
                if self._workspace is None:
                    if self._attach and not os.path.isdir(self._root):
                        raise WorkspaceUnavailableError(
                            "the workspace this ref names is gone: %s" % self._root
                        )
                    workspace = SealedWorkspace(
                        self._root, receipts_dir=self._receipts_dir
                    )
                    workspace.prepare()
                    self._workspace = workspace
        return self._workspace

    async def working_dir(self) -> str:
        await self._ensure()
        return os.path.realpath(self._root)

    def _map(self, path: str) -> str:
        """Map an absolute workspace path to its host path, refusing
        anything outside the workspace directory."""
        base = os.path.realpath(self._root)
        raw = os.fspath(path)
        if not os.path.isabs(raw):
            raise ValueError("workspace paths are absolute: %r" % (path,))
        norm = os.path.normpath(raw)
        if norm == base:
            return base
        if norm.startswith(base + os.sep):
            return norm
        raise ValueError("path is outside the workspace: %r" % (path,))

    def _entry(self, host_path: str) -> FileEntry:
        st = os.stat(host_path)
        is_dir = os.path.isdir(host_path)
        return FileEntry(
            name=os.path.basename(host_path),
            path=host_path,
            is_dir=is_dir,
            size=None if is_dir else st.st_size,
        )

    # SupportsCommands

    async def run(
        self,
        command,
        *,
        shell: bool = False,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        return await self.run_in_directory(
            command, cwd=await self.working_dir(), shell=shell, env=env,
            timeout=timeout,
        )

    # SupportsRunInDirectory

    async def run_in_directory(
        self,
        command,
        *,
        cwd: str,
        shell: bool = False,
        env: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> CommandResult:
        validate_timeout(timeout)
        if shell:
            if not isinstance(command, str):
                raise TypeError("with shell=True the command must be a string")
            argv = None
        else:
            if isinstance(command, str):
                raise TypeError(
                    "a string command needs shell=True; pass an argv sequence "
                    "for shell=False"
                )
            argv = [os.fspath(item) for item in command]
            if not argv:
                raise ValueError("command must not be empty")
        workspace = await self._ensure()
        host_cwd = self._map(cwd)
        if not os.path.isdir(host_cwd):
            raise FileNotFoundError("no such directory: %r" % (cwd,))
        rel_cwd = os.path.relpath(host_cwd, os.path.realpath(self._root))
        merged_env = dict(self._env)
        merged_env.update(env or {})
        effective_timeout = self._timeout if timeout is None else timeout
        result = await anyio.to_thread.run_sync(
            lambda: workspace.run(
                command=None if argv is not None else command,
                argv=argv,
                cwd=rel_cwd,
                env=merged_env,
                timeout=effective_timeout,
            )
        )
        if result["timed_out"]:
            raise WorkspaceTimeoutError(
                "the command did not finish within %s seconds" % effective_timeout,
                stdout=result["stdout"],
                stderr=result["stderr"],
            )
        return CommandResult(
            exit_code=result["exit_code"],
            stdout=result["stdout"],
            stderr=result["stderr"],
        )

    # SupportsFilesystem

    async def read_bytes(self, path: str) -> bytes:
        await self._ensure()
        with open(self._map(path), "rb") as f:
            return f.read()

    async def write_bytes(self, path: str, data: bytes) -> None:
        await self._ensure()
        dest = self._map(path)
        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)

    async def stat(self, path: str) -> FileEntry:
        await self._ensure()
        return self._entry(self._map(path))

    async def list_dir(self, path: str) -> Sequence[FileEntry]:
        await self._ensure()
        host = self._map(path)
        entries = []
        for name in sorted(os.listdir(host)):
            entries.append(self._entry(os.path.join(host, name)))
        return entries

    async def make_dir(self, path: str) -> None:
        await self._ensure()
        os.makedirs(self._map(path), exist_ok=True)

    async def remove(self, path: str) -> None:
        await self._ensure()
        host = self._map(path)
        if host == os.path.realpath(self._root):
            raise ValueError("refusing to remove the working directory")
        if os.path.isdir(host) and not os.path.islink(host):
            shutil.rmtree(host)
        else:
            os.remove(host)

    async def exists(self, path: str) -> bool:
        await self._ensure()
        return os.path.exists(self._map(path))

    # SupportsRealpath

    async def realpath(self, path: str) -> str:
        await self._ensure()
        return os.path.realpath(self._map(path))

    @staticmethod
    def verify(receipt):
        """Verify a receipt from one of this backend's runs.
        Returns (ok, reasons)."""
        return SealedWorkspace.verify(receipt)
