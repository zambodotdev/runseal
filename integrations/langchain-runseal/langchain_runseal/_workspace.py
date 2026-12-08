"""A staged workspace whose every command execution is one sealed
Runseal run.

The workspace lives on the host. Before each command, its files are
snapshotted and bound into the run as inputs; the command runs
inside the Runseal guest (PID, mount and network namespaces, egress
deny-all) through a small wrapper program; afterwards every file in
the guest workdir is collected and synced back, so files the command
created or changed persist and files it deleted are removed. Each
execution produces a verifiable AER-1 receipt that binds the
command, the workspace state going in, and every file coming out.

The receipt, not this module, is the evidence: verify any of them
offline with `runseal verify` or `runseal.verify_receipt`.
"""
import base64
import json
import os

from runseal import Sandbox, verify_receipt

GUEST_WRAPPER = r"""
import base64, json, os, subprocess, sys

with open("inputs.json") as f:
    spec = json.load(f)

for rel, encoded in (spec.get("files") or {}).items():
    dest = os.path.normpath(rel)
    if dest.startswith("..") or os.path.isabs(dest):
        continue
    parent = os.path.dirname(dest)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(dest, "wb") as f:
        f.write(base64.b64decode(encoded))

cwd = spec.get("cwd") or "."
os.makedirs(cwd, exist_ok=True)
env = dict(os.environ)
env.update(spec.get("env") or {})
stdin = spec.get("stdin")
proc = subprocess.run(
    spec["command"],
    shell=True,
    cwd=cwd,
    env=env,
    input=base64.b64decode(stdin) if stdin is not None else None,
)
sys.exit(proc.returncode)
"""

# Files the runner itself puts in the guest workdir. They are never
# part of the staged workspace.
RESERVED = {"main.py", "main.js", "inputs.json"}


class SealedWorkspace:
    """A host directory staged into sealed Runseal runs."""

    def __init__(self, root, receipts_dir=None, strip_prefix=None):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self.receipts_dir = receipts_dir
        if receipts_dir:
            os.makedirs(receipts_dir, exist_ok=True)
        self.receipts = []
        self.strip_prefix = strip_prefix

    def resolve(self, path):
        """Map a sandbox path to a host path under the workspace
        root. When a strip prefix is set ("/work" for the Deep
        Agents backend, whose tools address files under the
        sandbox working directory), absolute paths must live under
        it and the prefix is stripped: the staged root IS the
        sandbox working directory, which is also where the guest
        sees it (/work is the guest's bound workdir). Relative
        paths resolve against the root. Paths outside the prefix,
        and paths that escape the root, are refused."""
        raw = str(path)
        if os.path.isabs(raw):
            if self.strip_prefix:
                prefix = self.strip_prefix.rstrip("/")
                if raw == prefix:
                    rel = ""
                elif raw.startswith(prefix + "/"):
                    rel = raw[len(prefix) + 1:]
                else:
                    raise ValueError(
                        "path is outside the sandbox working directory "
                        "%s: %r" % (self.strip_prefix, path)
                    )
            else:
                rel = raw.lstrip("/")
        else:
            rel = raw
        rel = os.path.normpath(rel) if rel else ""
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
        for dirpath, _dirnames, filenames in os.walk(self.root):
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, self.root)
                with open(full, "rb") as f:
                    files[rel] = base64.b64encode(f.read()).decode()
        return files

    def run(self, command, cwd=".", env=None, stdin=None, timeout=300):
        """Run one shell command as a sealed Runseal run and sync
        the workspace with the result. Returns a dict with stdout,
        stderr, exit_code, outcome and the receipt."""
        files = self._snapshot()
        spec = {
            "command": command,
            "cwd": cwd,
            "env": env or {},
            "files": files,
            "stdin": base64.b64encode(stdin).decode() if stdin is not None else None,
        }
        sbx = Sandbox.create(timeout=timeout)
        ex = sbx.run_code(GUEST_WRAPPER, inputs=spec, timeout=timeout)
        self._sync(ex, sent=set(files))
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
            "truncated": bool(
                ex.run.get("stdout_truncated") or ex.run.get("stderr_truncated")
            ),
        }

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
