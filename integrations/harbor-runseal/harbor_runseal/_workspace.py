"""A staged workspace whose every command execution is one sealed
Runseal run, shaped for Harbor's container-style filesystem.

The workspace lives on the host and mirrors the environment layout
Harbor tasks assume: the staged root is the container's "/", so a
file at container path /app/main.py is staged as "app/main.py".
Before each command, the workspace files are snapshotted and bound
into the run as inputs; the command runs inside the Runseal guest
(PID, mount and network namespaces, egress deny-all) through a
small wrapper program; afterwards every file in the guest workdir
is collected and synced back, so files the command created or
changed persist and files it deleted are removed.

Harbor commands address files by absolute container path
(/tests/test.sh, /logs/verifier/reward.txt, the task workdir), and
scripts in the workspace do the same in their contents. The guest's
only writable tree is its workdir, so the wrapper rewrites the
known layout roots (the ones named in the run's spec, passed in by
the environment) to staged paths relative to the command's working
directory, both on the command line and inside script files at
staging time. The rewrite is part of the wrapper program, and the
wrapper program is the code every receipt commits to, so the
transformation is itself inside the evidence: a receipt shows the
exact command Harbor issued, the exact staged bytes, and the exact
program that transformed and ran them. A staged file the rewrite
changed is restored to its staged bytes before exit when the
command left it untouched, so the host workspace keeps the original
bytes; file modes are reported back the same way, so a chmod
inside one run persists into the next run's staging.

The receipt, not this module, is the evidence: verify any of them
offline with `runseal verify` or `runseal.verify_receipt`.
"""
import base64
import json
import os

from runseal import Sandbox, verify_receipt

GUEST_WRAPPER = r"""
import base64, json, os, re, subprocess, sys

with open("inputs.json") as f:
    spec = json.load(f)

cwd = spec.get("cwd") or "."
roots = spec.get("path_roots") or []


def _rewrite(command, roots, cwd_rel):
    # Map Harbor's absolute layout roots (/tests, /logs, the task
    # workdir, ...) onto the staged tree, relative to the command's
    # working directory. Only the exact roots named in the spec are
    # rewritten, and only where they appear as path tokens.
    for root in sorted(roots, key=len, reverse=True):
        rel = root.lstrip("/")
        if not rel:
            continue

        def repl(m, rel=rel):
            rest = m.group(1) or ""
            target = rel + rest
            if cwd_rel in (".", ""):
                return target
            return os.path.relpath(target, cwd_rel)

        command = re.sub(re.escape(root) + r"((?:/[^\s'\";|&)]*)?)", repl, command)
    return command


_SCRIPT_EXTS = (
    ".sh", ".bash", ".py", ".js", ".mjs", ".ts", ".rb", ".pl",
    ".php", ".lua", ".r", ".jl",
)

# Scripts in the workspace address the layout by absolute path in
# their contents too (a test script writes /logs/verifier/reward.txt,
# and the guest has no such absolute tree: its only writable tree is
# this workdir). The same rewrite applied to the command line is
# applied to script contents at staging time, so the executed bytes
# are a deterministic function of the committed spec and this
# committed program. A staged file the rewrite changed is restored
# to its staged bytes before exit when the command left it
# untouched, so the workspace on the host keeps the original bytes;
# a file the command itself edited keeps the command's version.
transformed = {}

for rel, encoded in (spec.get("files") or {}).items():
    dest = os.path.normpath(rel)
    if dest.startswith("..") or os.path.isabs(dest):
        continue
    parent = os.path.dirname(dest)
    if parent:
        os.makedirs(parent, exist_ok=True)
    data = base64.b64decode(encoded)
    if rel.lower().endswith(_SCRIPT_EXTS) or data.startswith(b"#!"):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None:
            rewritten = _rewrite(text, roots, cwd)
            if rewritten != text:
                transformed[dest] = (data, rewritten.encode("utf-8"))
                data = rewritten.encode("utf-8")
    with open(dest, "wb") as f:
        f.write(data)
    mode = (spec.get("modes") or {}).get(rel)
    if mode is not None:
        try:
            os.chmod(dest, mode)
        except OSError:
            pass

for rel in spec.get("dirs") or []:
    dest = os.path.normpath(rel)
    if dest.startswith("..") or os.path.isabs(dest):
        continue
    os.makedirs(dest, exist_ok=True)

os.makedirs(cwd, exist_ok=True)
env = dict(os.environ)
env.update(spec.get("env") or {})
stdin = spec.get("stdin")

command = _rewrite(spec["command"], roots, cwd)
proc = subprocess.run(
    command,
    shell=True,
    cwd=cwd,
    env=env,
    input=base64.b64decode(stdin) if stdin is not None else None,
)

for dest, (original, rewritten) in transformed.items():
    try:
        with open(dest, "rb") as f:
            current = f.read()
    except OSError:
        continue
    if current == rewritten:
        with open(dest, "wb") as f:
            f.write(original)

# Report the resulting file modes so permission changes the command
# made (chmod +x on an uploaded script, above all) persist on the
# host copy and are staged into the next run. The report file is a
# reserved name: the host reads it from the run outputs and never
# syncs it into the workspace.
modes = {}
for dirpath, _dirnames, filenames in os.walk("."):
    for name in filenames:
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, ".")
        if rel in ("main.py", "main.js", "inputs.json", ".runseal-modes.json"):
            continue
        try:
            modes[rel] = os.stat(full).st_mode & 0o777
        except OSError:
            pass
with open(".runseal-modes.json", "w") as f:
    json.dump(modes, f)

sys.exit(proc.returncode)
"""

# Files the runner itself puts in the guest workdir, plus the
# wrapper's own mode report. They are never part of the staged
# workspace.
RESERVED = {"main.py", "main.js", "inputs.json", ".runseal-modes.json"}


class SealedWorkspace:
    """A host directory staged into sealed Runseal runs."""

    def __init__(self, root, receipts_dir=None):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.receipts_dir = receipts_dir
        if receipts_dir:
            os.makedirs(receipts_dir, exist_ok=True)
        self.receipts = []

    def resolve(self, path):
        """Map an environment path to a host path under the
        workspace root. Absolute environment paths are relative to
        the root, so "/work/a.txt" and "work/a.txt" name the same
        file. Paths that escape the root are refused."""
        rel = os.path.normpath(str(path).lstrip("/"))
        if rel == ".":
            rel = ""
        if rel == ".." or rel.startswith(".." + os.sep):
            raise ValueError("path escapes the sandbox workspace: %r" % (path,))
        return os.path.join(self.root, rel) if rel else self.root

    def write(self, path, data):
        dest = self.resolve(path)
        parent = os.path.dirname(dest)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)

    def read(self, path):
        with open(self.resolve(path), "rb") as f:
            return f.read()

    def _snapshot(self):
        files = {}
        modes = {}
        for dirpath, _dirnames, filenames in os.walk(self.root):
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, self.root)
                with open(full, "rb") as f:
                    files[rel] = base64.b64encode(f.read()).decode()
                modes[rel] = os.stat(full).st_mode & 0o777
        return files, modes

    def _dirs(self):
        dirs = []
        for dirpath, dirnames, _filenames in os.walk(self.root):
            for name in dirnames:
                dirs.append(os.path.relpath(os.path.join(dirpath, name), self.root))
        return sorted(dirs)

    def build_spec(self, command, cwd=".", env=None, stdin=None,
                   user=None, path_roots=()):
        """The exact run spec (code inputs) for one command. Built
        separately from running it so a caller can commit to the
        spec (a manifest task) before the run executes."""
        files, modes = self._snapshot()
        return {
            "command": command,
            "cwd": cwd,
            "env": env or {},
            "files": files,
            "modes": modes,
            "dirs": self._dirs(),
            "stdin": base64.b64encode(stdin).decode() if stdin is not None else None,
            "user": user,
            "path_roots": list(path_roots),
        }

    def run(self, command, cwd=".", env=None, stdin=None, timeout=300,
            user=None, path_roots=(), spec=None, manifest_id=None,
            task_id=None, agent=None, grader_code=None, profile=None):
        """Run one shell command as a sealed Runseal run and sync
        the workspace with the result. Returns a dict with stdout,
        stderr, exit_code, outcome and the receipt."""
        if spec is None:
            spec = self.build_spec(
                command, cwd=cwd, env=env, stdin=stdin, user=user,
                path_roots=path_roots,
            )
        sent = set(spec.get("files") or {})
        sbx = Sandbox.create(timeout=timeout)
        ex = sbx.run_code(
            GUEST_WRAPPER,
            inputs=spec,
            timeout=timeout,
            manifest_id=manifest_id,
            task_id=task_id,
            agent=agent,
            grader_code=grader_code,
            profile=profile,
        )
        self._sync(ex, sent=sent)
        self._apply_modes(ex)
        receipt = ex.receipt
        self.receipts.append(receipt)
        if self.receipts_dir and receipt and receipt.get("id"):
            with open(
                os.path.join(self.receipts_dir, receipt["id"] + ".json"), "w"
            ) as f:
                json.dump(receipt, f, indent=2, sort_keys=True)
        return {
            "stdout": ex.stdout,
            "stderr": ex.stderr,
            "exit_code": ex.exit_code,
            "outcome": ex.outcome,
            "receipt": receipt,
            "grader": ex.grader,
            "truncated": bool(
                ex.run.get("stdout_truncated") or ex.run.get("stderr_truncated")
            ),
        }

    def _apply_modes(self, ex):
        """Apply the wrapper's mode report to the host workspace, so
        a chmod inside one run (Harbor's chmod +x on the test script
        is the canonical case) persists into the next run's staging
        the way it would in a persistent container."""
        out = (ex.outputs or {}).get(".runseal-modes.json")
        if out is None or out.bytes is None:
            return
        try:
            modes = json.loads(out.bytes.decode())
        except Exception:
            return
        for rel, mode in (modes or {}).items():
            try:
                path = self.resolve(rel)
            except ValueError:
                continue
            if os.path.isfile(path):
                try:
                    os.chmod(path, int(mode))
                except OSError:
                    pass

    def _sync(self, ex, sent):
        returned = set()
        for name, out in (ex.outputs or {}).items():
            if name in RESERVED:
                continue
            returned.add(name)
            data = out.bytes
            if data is None:
                # Content was capped out of the run record; the host
                # copy stays as it was rather than being truncated.
                continue
            dest = self.resolve(name)
            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data)
        for name in sent - returned:
            path = self.resolve(name)
            if os.path.isfile(path):
                os.remove(path)

    @staticmethod
    def verify(receipt):
        """Verify a receipt from one of this workspace's runs.
        Returns (ok, reasons)."""
        return verify_receipt(receipt)
