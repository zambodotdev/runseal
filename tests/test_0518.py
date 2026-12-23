"""0.6.0: the notes tell the truth at the store moment (NEEDED-UPGRADE S1).

The publish and verify once-per-home notes now carry the two
facts that decide where a receipt belongs, in the exact wording
the needed-upgrade lane prepared:

1. A stored receipt is public and cannot be deleted; non-public
   work stays local or goes to a private namespace (Eval). The
   publish note states it after the store has happened; the
   verify note states it at the moment it routes the reader to
   `runseal publish`, so nobody is sent to the public store
   without the fact.
2. The publish note's plan sentence carries the accumulation
   fact: the monitoring record is dated from the day of
   enrollment and cannot be backdated.

Notes stay stderr-only, once per home, and RUNSEAL_NO_NOTES=1
silences exactly the notes. Stdout contracts are untouched.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _declared_version():
    """The version this tree's build metadata declares. The
    version assertions in this file compare the package, the
    CLI and the MCP server against it dynamically (0.6.11), so
    they verify the wiring instead of pinning one release's
    string and failing on every later release."""
    import re

    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
        return re.search(r'(?m)^version = "([^"]+)"', f.read()).group(1)

import runseal  # noqa: E402
from runseal import signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402

GRADER_47 = (
    "import json, sys\n"
    "with open('guest_result.json') as f:\n"
    "    result = json.load(f)\n"
    "sys.exit(0 if '47' in result['stdout'] else 1)\n"
)

PUBLIC_CLAUSE = (
    "a stored receipt is public and cannot be deleted; if a run "
    "is not public work, keep it local or store it in a private "
    "namespace (Eval)"
)
BACKDATE_CLAUSE = (
    "with the dated record kept from the day you enroll; "
    "it cannot be backdated"
)


class CliBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-0518-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-0518-work-")
        os.environ["RUNSEAL_HOME"] = self.home
        os.chdir(self.work)

    def tearDown(self):
        os.chdir(self._prev_cwd)
        try:
            signer.shutdown_signer(self.home)
        except Exception:
            pass
        if self._prev_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = self._prev_home
        if self._prev_no_notes is not None:
            os.environ["RUNSEAL_NO_NOTES"] = self._prev_no_notes

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _write(self, name, text):
        with open(name, "w") as f:
            f.write(text)
        return name

    def _graded_receipt(self, out_name="receipt.json"):
        self._write("candidate.py", 'print("47")\n')
        self._write("grade.py", GRADER_47)
        rc, out, err = self._run_cli(
            ["run", "candidate.py", "--grader", "grade.py", "--out", out_name]
        )
        self.assertEqual(rc, 0, err)
        with open(out_name) as f:
            return json.load(f)

    def _silent_receipt(self):
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        try:
            self._graded_receipt()
        finally:
            os.environ.pop("RUNSEAL_NO_NOTES", None)


class TestVersion(unittest.TestCase):
    def test_version_is_0518(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestVerifyNote(CliBase):
    def test_verify_note_carries_the_public_clause(self):
        self._silent_receipt()
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("VERDICT: PASS", out)
        self.assertIn("runseal publish receipt.json", err)
        self.assertIn(
            "A stored receipt is public and cannot be deleted; "
            "if a run is not public work, keep it local or store "
            "it in a private namespace (Eval)",
            err,
        )
        self.assertNotIn("hosted proof pages", err)
        self.assertNotIn("priority support", err)

    def test_verify_note_silenced_by_env(self):
        self._graded_receipt()
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("VERDICT: PASS", out)
        self.assertNotIn("A stored receipt is public", err)
        self.assertNotIn("verification is free and offline", err)


class _StubRegistry(BaseHTTPRequestHandler):
    store = {}

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        if self.path != "/receipts":
            self._send(404, {"error": "no such route"})
            return
        try:
            doc = json.loads(body)
        except Exception:
            self._send(400, {"stored": False, "reason": "not json"})
            return
        rid = doc["id"]
        if rid in self.store and self.store[rid] != body:
            self._send(409, {"stored": False, "reason": "different bytes already stored"})
            return
        self.store[rid] = body
        self._send(200, {"stored": True, "id": rid})

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestPublishNote(CliBase):
    def setUp(self):
        super().setUp()
        _StubRegistry.store = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubRegistry)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        self._prev_no_proxy = os.environ.get("no_proxy")
        os.environ["no_proxy"] = "127.0.0.1,localhost"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        if self._prev_no_proxy is None:
            os.environ.pop("no_proxy", None)
        else:
            os.environ["no_proxy"] = self._prev_no_proxy
        super().tearDown()

    def test_publish_note_carries_both_facts(self):
        self._silent_receipt()
        rc, out, err = self._run_cli(
            ["publish", "receipt.json", "--registry", self.base]
        )
        self.assertEqual(rc, 0, out + err)
        self.assertIn("PUBLISH: OK (1 receipt stored)", out)
        self.assertIn("those receipts now have proof pages anyone can open", err)
        self.assertIn(PUBLIC_CLAUSE, err)
        self.assertIn(BACKDATE_CLAUSE, err)
        self.assertIn(
            "Storing, verifying and looking up receipts in the "
            "registry costs nothing and needs no account",
            err,
        )
        self.assertNotIn("hosted proof pages", err)
        self.assertNotIn("priority support", err)
        # The notes ride stderr only: no note text on stdout.
        self.assertNotIn("cannot be deleted", out)
        self.assertNotIn("cannot be backdated", out)

    def test_publish_note_fires_once_per_home(self):
        self._silent_receipt()
        rc, out, err = self._run_cli(
            ["publish", "receipt.json", "--registry", self.base]
        )
        self.assertEqual(rc, 0, out + err)
        self.assertIn(PUBLIC_CLAUSE, err)
        rc, out, err = self._run_cli(
            ["publish", "receipt.json", "--registry", self.base]
        )
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(PUBLIC_CLAUSE, err)

    def test_publish_note_silenced_by_env(self):
        self._silent_receipt()
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        rc, out, err = self._run_cli(
            ["publish", "receipt.json", "--registry", self.base]
        )
        self.assertEqual(rc, 0, out + err)
        self.assertIn("PUBLISH: OK (1 receipt stored)", out)
        self.assertNotIn("cannot be deleted", err)
        self.assertNotIn("cannot be backdated", err)


if __name__ == "__main__":
    unittest.main()
