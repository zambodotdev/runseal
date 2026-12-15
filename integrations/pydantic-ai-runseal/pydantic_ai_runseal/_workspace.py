"""A staged workspace whose every command execution is one sealed
Runseal run.

The workspace lives on the host as a plain directory. Before each
command, its files are snapshotted and bound into the run as inputs;
the command runs inside the Runseal guest (PID, mount and network
namespaces, egress deny-all) through a small wrapper program;
afterwards every file in the guest workdir is collected and synced
back, so files the command created or changed persist and files it
deleted are removed. Each execution produces a verifiable AER-1
receipt that binds the command, the workspace state going in, and
every file coming out.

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
data = base64.b64decode(spec["stdin"]) if spec.get("stdin") is not None else b""
if "argv" in spec:
    try:
        proc = subprocess.run(spec["argv"], cwd=cwd, env=env, input=data)
    except FileNotFoundError:
        sys.exit(127)
    except PermissionError:
        sys.exit(126)
else:
    proc = subprocess.run(spec["shell_command"], shell=True, cwd=cwd, env=env, input=data)
sys.exit(proc.returncode)
"""

# Files the runner itself puts in the guest workdir. They are never
# part of the staged workspace.
RESERVED = {"main.py", "main.js", "inputs.json"}


class SealedWorkspace:
    """A host directory staged into sealed Runseal runs."""

    def __init__(self, root, receipts_dir=None):
        self.root = os.path.expanduser(os.fspath(root))
        self.receipts_dir = (
            os.path.expanduser(os.fspath(receipts_dir)) if receipts_dir else None
        )
        self.receipts = []

    def prepare(self):
        os.makedirs(self.root, exist_ok=True)
        if self.receipts_dir:
            os.makedirs(self.receipts_dir, exist_ok=True)

    def _snapshot(self):
        files = {}
        for dirpath, _dirnames, filenames in os.walk(self.root):
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, self.root)
                with open(full, "rb") as f:
                    files[rel] = base64.b64encode(f.read()).decode()
        return files

    def run(self, command=None, argv=None, cwd=".", env=None, timeout=300):
        """Run one command as a sealed Runseal run and sync the
        workspace with the result. Exactly one of `command` (a shell
        string) or `argv` (a program and its arguments) is given.
        Returns a dict with stdout, stderr, exit_code, outcome,
        timed_out and the receipt."""
        files = self._snapshot()
        spec = {
            "cwd": cwd,
            "env": env or {},
            "files": files,
            # The workspace contract runs commands with stdin at EOF.
            "stdin": base64.b64encode(b"").decode(),
        }
        if argv is not None:
            spec["argv"] = list(argv)
        else:
            spec["shell_command"] = command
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
            "timed_out": bool((ex.run or {}).get("timed_out")),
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
            dest = os.path.join(self.root, name)
            parent = os.path.dirname(dest)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data)
        for name in sent - returned:
            path = os.path.join(self.root, name)
            if os.path.isfile(path):
                os.remove(path)

    @staticmethod
    def verify(receipt):
        """Verify a receipt from one of this workspace's runs.
        Returns (ok, reasons)."""
        return verify_receipt(receipt)
