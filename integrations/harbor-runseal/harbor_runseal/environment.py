"""Harbor environment provider for Runseal.

Installing this package gives Harbor a local environment type,
selected by import path:

    harbor run --path <task> --agent oracle \
        --environment-import-path harbor_runseal:RunsealEnvironment

or in a trial config:

    environment = {
        "import_path": "harbor_runseal:RunsealEnvironment",
        "kwargs": {"receipts_dir": "runseal-evidence"},
    }

Every command Harbor executes in the environment (agent commands,
setup, artifact collection, the verifier's own commands) runs as a
sealed Runseal run and produces a verifiable AER-1 receipt binding
the command, the workspace state going in, and every file coming
out. The verifier phase is recognised when it arrives: the test
run is committed to a pre-registered manifest, anchored in the
transparency log before the run executes, and graded host-side by
the manifest's pre-registered grader, which reads the reward the
task's tests produced. At stop, the trial directory gains two
offline-verifiable evidence packs: one over every receipt of the
trial, and one over the verifier run alone whose verification
fails if that run is missing, extra, or regraded.

Limitations, stated plainly:

- The runner is Runseal's local subprocess sandbox (PID, mount and
  network namespaces, egress deny-all), not a container and not a
  microVM. The task's Dockerfile is not built; files in the task's
  environment/ directory are staged into the workdir instead. A
  task that needs its image's installed system state, running
  services, GPUs, or internet access is not a fit for this
  environment today: egress is deny-all by construction, which is
  the sealed-eval shape this provider exists for.
- There is one execution user. The user Harbor asks for is
  recorded in each receipt's inputs; it is not enforced as a
  separate account inside the guest.
- Absolute layout paths are rewritten to the staged tree by the
  wrapper program the receipts commit: on the command line, and
  inside script files at staging time (the guest root is read-only
  and has no /tests or /logs of its own). The guest's /etc is
  scrubbed, so /etc/alternatives symlinks (awk is the common case)
  do not resolve inside a run; scripts should call real binaries or
  shell builtins.
- The workspace filesystem is staged per run, so very large
  workspaces pay a snapshot cost on every command, and output
  files above the runner's caps are recorded by hash, not copied
  back.
"""
import base64
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

import anyio
from harbor.environments.base import BaseEnvironment, ExecResult
from harbor.environments.capabilities import EnvironmentCapabilities
from harbor.environments.options import EnvironmentOptions
from harbor.models.trial.paths import EnvironmentPaths
from pydantic import Field
from runseal import build_evidence_pack, build_manifest, anchor_manifest
from runseal.canonical import obj_sha256
from runseal.receipt import TransparencyLog

from ._workspace import GUEST_WRAPPER, SealedWorkspace

# The pre-registered grader for the verifier phase. It runs
# host-side, after the verifier run's guest has exited, and reads
# the reward files the task's own tests wrote inside the run. Its
# code is committed in the trial manifest before the verifier run
# executes, and every verifier receipt records its hash.
REWARD_GRADER = '''import json, os

reward = None
source = None
for rel in ("logs/verifier/reward.json", "logs/verifier/reward.txt"):
    path = os.path.join("outputs", rel)
    if os.path.exists(path):
        with open(path) as f:
            text = f.read().strip()
        if not text:
            continue
        try:
            reward = json.loads(text) if rel.endswith(".json") else float(text)
        except Exception:
            continue
        source = rel
        break
if reward is None:
    print(json.dumps({
        "reward": None,
        "error": "no readable reward file in the verifier run outputs",
    }))
    raise SystemExit(1)
print(json.dumps({"reward": reward, "reward_source": source}))
'''

# Environment definition files are build inputs for other
# providers, not workspace content.
_DEFINITION_FILES = {
    "Dockerfile",
    "docker-compose.yaml",
    "docker-compose.yml",
    "compose.yaml",
    "compose.yml",
    "singularity-compose.yaml",
    "singularity-compose.yml",
}


class RunsealEnvironmentOptions(EnvironmentOptions):
    """User-facing kwargs for the Runseal environment."""

    timeout: int = Field(
        default=300,
        description="Default timeout, in seconds, for each command execution.",
    )
    receipts_dir: str | None = Field(
        default=None,
        description=(
            "Directory that receives the trial's receipts, manifests and "
            "evidence packs. Defaults to <trial artifacts>/runseal."
        ),
    )
    cleanup: bool = Field(
        default=True,
        description="Remove the staged workspace when the trial stops and deletes.",
    )


def _tree_hashes(root):
    """{relative path: sha256 hex} for every file under root."""
    out = {}
    root = Path(root)
    if not root.is_dir():
        return out
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            out[rel] = hashlib.sha256(full.read_bytes()).hexdigest()
    return out


class RunsealEnvironment(BaseEnvironment):
    """Harbor environment whose commands are sealed Runseal runs."""

    options_model = RunsealEnvironmentOptions

    @staticmethod
    def type() -> str:
        return "runseal"

    @property
    def capabilities(self) -> EnvironmentCapabilities:
        # Egress is deny-all by construction in the local runner,
        # so a no-network policy is enforceable exactly; allowlists
        # and public egress are not offered, and Harbor rejects a
        # task that requires them rather than silently weakening it.
        return EnvironmentCapabilities(disable_internet=True)

    def _validate_definition(self) -> None:
        # There is no image to build: the environment directory's
        # files are staged into the workdir at start. A missing
        # directory is a trial setup error Harbor surfaces itself.
        return None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        opts = self.options or RunsealEnvironmentOptions()
        self._timeout = opts.timeout
        self._cleanup = opts.cleanup
        if opts.receipts_dir:
            self._receipts_dir = opts.receipts_dir
        else:
            self._receipts_dir = str(self.trial_paths.artifacts_dir / "runseal")
        self._base = tempfile.mkdtemp(prefix="harbor-runseal-")
        self._workspace = SealedWorkspace(
            os.path.join(self._base, "workspace"),
            receipts_dir=self._receipts_dir,
        )
        paths = EnvironmentPaths.for_os(self.os)
        self._workdir = self.task_env_config.workdir or "/app"
        self._path_roots = [
            self._workdir,
            str(paths.tests_dir),
            str(paths.logs_dir),
            str(paths.solution_dir),
            "/runtime",
        ]
        self._tests_at_start = None
        self._verifiers = []
        self._started = False

    # -- lifecycle -------------------------------------------------

    async def start(self, force_build: bool) -> None:
        # Stage the layout Harbor assumes exists inside the
        # environment, then the task's environment files into the
        # workdir (the file-staging stand-in for an image build).
        paths = EnvironmentPaths.for_os(self.os)
        for rel in (
            str(paths.agent_dir),
            str(paths.verifier_dir),
            str(paths.artifacts_dir),
            str(paths.tests_dir),
            str(paths.solution_dir),
            self._workdir,
        ):
            os.makedirs(self._workspace.resolve(rel), exist_ok=True)
        if any(
            (self.environment_dir / name).exists() for name in _DEFINITION_FILES
        ):
            for dirpath, _dirnames, filenames in os.walk(self.environment_dir):
                for name in filenames:
                    if name in _DEFINITION_FILES:
                        continue
                    full = Path(dirpath) / name
                    rel = full.relative_to(self.environment_dir).as_posix()
                    self._workspace.write(
                        os.path.join(self._workdir.lstrip("/"), rel),
                        full.read_bytes(),
                    )
        else:
            await self._upload_environment_dir_after_start()
        # Commit to the task's tests as defined, before the agent
        # runs: the verifier phase checks the tests it executes
        # against this record.
        tests_dir = self.environment_dir.parent / "tests"
        if tests_dir.is_dir():
            hashes = _tree_hashes(tests_dir)
            if hashes:
                self._tests_at_start = {
                    "source": "task tests directory at environment start",
                    "files_sha256": hashes,
                    "tree_sha256": obj_sha256(hashes),
                }
        self._started = True

    async def stop(self, delete: bool) -> None:
        self._write_trial_pack()
        if delete and self._cleanup:
            shutil.rmtree(self._base, ignore_errors=True)

    # -- execution ---------------------------------------------------

    def _cwd_rel(self, cwd):
        if not cwd:
            rel = os.path.normpath(self._workdir.lstrip("/"))
        elif os.path.isabs(cwd):
            rel = os.path.normpath(str(cwd).lstrip("/"))
        else:
            rel = os.path.normpath(
                os.path.join(self._workdir.lstrip("/"), str(cwd))
            )
        return "" if rel == "." else rel

    def _is_verifier_exec(self, command):
        """The verifier phase's test run: Harbor's verifier executes
        the task's test script out of the tests directory (the
        chmod +x it issues first is a setup exec, not the run)."""
        s = (command or "").strip()
        if not s or s.startswith("chmod"):
            return False
        tests = str(EnvironmentPaths.for_os(self.os).tests_dir)
        # Harbor's verifier wraps the script in a subshell:
        # "(/tests/test.sh) > '/logs/verifier/test-stdout.txt' 2>&1".
        first = s.split()[0].strip("'\"()")
        if not first.startswith(tests + "/"):
            return False
        return os.path.basename(first).startswith("test")

    async def exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        user: str | int | None = None,
    ) -> ExecResult:
        user = self._resolve_user(user)
        merged_env = self._merge_env(env)
        cwd_rel = self._cwd_rel(cwd)
        timeout = timeout_sec or self._timeout
        if self._is_verifier_exec(command):
            result = await anyio.to_thread.run_sync(
                lambda: self._run_verifier(
                    command, cwd_rel, merged_env, timeout, user
                )
            )
        else:
            result = await anyio.to_thread.run_sync(
                lambda: self._workspace.run(
                    command,
                    cwd=cwd_rel,
                    env=merged_env,
                    timeout=timeout,
                    user=str(user) if user is not None else None,
                    path_roots=self._path_roots,
                )
            )
        stdout = result["stdout"]
        stderr = result["stderr"]
        exit_code = result["exit_code"]
        if exit_code is None:
            exit_code = -1
            outcome = result.get("outcome") or {}
            stderr = (
                stderr
                + "\n[runseal] NO VERDICT: %s"
                % (outcome.get("detail") or outcome.get("kind") or "run failed")
            ).strip()
        return ExecResult(stdout=stdout, stderr=stderr, return_code=exit_code)

    def _run_verifier(self, command, cwd_rel, env, timeout, user):
        """The verifier phase as a graded sealed run under a
        pre-registered manifest: the exact run (wrapper code plus
        the full workspace snapshot, tests included) and the grader
        are committed and anchored before the run executes, so the
        evidence pack fails verification if the run is missing,
        extra, or regraded."""
        spec = self._workspace.build_spec(
            command,
            cwd=cwd_rel,
            env=env,
            user=str(user) if user is not None else None,
            path_roots=self._path_roots,
        )
        tests_now = {
            rel[len("tests/"):]: hashlib.sha256(
                base64.b64decode(encoded)
            ).hexdigest()
            for rel, encoded in (spec.get("files") or {}).items()
            if rel.startswith("tests/")
        }
        manifest = build_manifest(
            tasks=[{"code": GUEST_WRAPPER, "inputs": spec, "id": "verifier"}],
            grader_code=REWARD_GRADER,
            label="harbor trial %s" % self.session_id,
        )
        manifest = anchor_manifest(manifest)
        result = self._workspace.run(
            command,
            spec=spec,
            timeout=timeout,
            grader_code=REWARD_GRADER,
            profile="sealed-eval",
            manifest_id=manifest["manifest_id"],
            task_id="verifier",
        )
        checkpoint = {
            "harbor_task": self.environment_name,
            "harbor_session_id": self.session_id,
            "tests_at_trial_start": self._tests_at_start,
            "tests_at_verifier": {
                "files_sha256": tests_now,
                "tree_sha256": obj_sha256(tests_now) if tests_now else None,
            },
            "tests_match_trial_start": (
                (self._tests_at_start or {}).get("files_sha256") == tests_now
                if self._tests_at_start is not None
                else None
            ),
        }
        self._verifiers.append(
            {
                "manifest": manifest,
                "receipt_id": (result["receipt"] or {}).get("id"),
                "checkpoint": checkpoint,
            }
        )
        n = len(self._verifiers)
        suffix = "" if n == 1 else "-%d" % n
        with open(
            os.path.join(self._receipts_dir, "verifier-manifest%s.json" % suffix),
            "w",
        ) as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
        pack = self._build_pack([result["receipt"]], manifest=manifest)
        if pack is not None:
            with open(
                os.path.join(
                    self._receipts_dir, "verifier-evidence-pack%s.json" % suffix
                ),
                "w",
            ) as f:
                json.dump(pack, f, indent=2, sort_keys=True)
        return result

    # -- evidence packs ----------------------------------------------

    def _build_pack(self, receipts, manifest=None):
        """Build an evidence pack, embedding the transparency chain
        when it verifies and falling back to a chain-free pack
        (recorded in the trial record) when it does not. The pack's
        own checkpoint field is the transparency log's signed
        checkpoint and is left to the log; the Harbor checkpoint
        (tests-match attestation) rides in trial-record.json, bound
        to the pack by manifest id and receipt id."""
        receipts = [r for r in receipts if r]
        if not receipts:
            return None
        try:
            entries = TransparencyLog().entries()
        except Exception:
            entries = None
        if entries:
            try:
                return build_evidence_pack(
                    receipts, log_entries=entries, manifest=manifest
                )
            except ValueError:
                pass
        return build_evidence_pack(receipts, log_entries=None, manifest=manifest)

    def _write_trial_pack(self):
        receipts = list(self._workspace.receipts)
        if not receipts:
            return
        os.makedirs(self._receipts_dir, exist_ok=True)
        pack = self._build_pack(receipts)
        if pack is not None:
            with open(
                os.path.join(self._receipts_dir, "trial-evidence-pack.json"), "w"
            ) as f:
                json.dump(pack, f, indent=2, sort_keys=True)
        record = {
            "harbor_task": self.environment_name,
            "harbor_session_id": self.session_id,
            "receipt_ids": [r.get("id") for r in receipts],
            "verifiers": [
                {
                    "manifest_id": v["manifest"]["manifest_id"],
                    "receipt_id": v["receipt_id"],
                    "checkpoint": v["checkpoint"],
                }
                for v in self._verifiers
            ],
        }
        with open(os.path.join(self._receipts_dir, "trial-record.json"), "w") as f:
            json.dump(record, f, indent=2, sort_keys=True)

    # -- file transfer -------------------------------------------------

    async def upload_file(self, source_path, target_path: str) -> None:
        data = await anyio.to_thread.run_sync(
            lambda: Path(source_path).read_bytes()
        )
        await anyio.to_thread.run_sync(
            lambda: self._workspace.write(target_path, data)
        )

    async def upload_dir(self, source_dir, target_dir: str) -> None:
        def _up():
            source = Path(source_dir)
            for dirpath, _dirnames, filenames in os.walk(source):
                for name in filenames:
                    full = Path(dirpath) / name
                    rel = full.relative_to(source).as_posix()
                    self._workspace.write(
                        os.path.join(target_dir.lstrip("/"), rel),
                        full.read_bytes(),
                    )

        await anyio.to_thread.run_sync(_up)

    async def download_file(self, source_path: str, target_path) -> None:
        def _down():
            data = self._workspace.read(source_path)
            target = Path(target_path)
            if target.parent:
                target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

        await anyio.to_thread.run_sync(_down)

    async def download_dir(self, source_dir: str, target_dir) -> None:
        def _down():
            target = Path(target_dir)
            target.mkdir(parents=True, exist_ok=True)
            try:
                source_root = self._workspace.resolve(source_dir)
            except ValueError:
                return
            if not os.path.isdir(source_root):
                return
            for dirpath, _dirnames, filenames in os.walk(source_root):
                for name in filenames:
                    full = Path(dirpath) / name
                    rel = full.relative_to(source_root)
                    dest = target / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(full.read_bytes())

        await anyio.to_thread.run_sync(_down)
