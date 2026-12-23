"""0.5.16: the persona-friction release.

PERSONA-AUDIT-2 recorded three frictions from real work on
0.5.14, all of the same shape: a step that existed as knowledge
but not as a command.

1. Pack-to-hosted-proof was a note, not an action (P1, P2):
   `runseal publish` takes receipt files and evidence packs,
   verifies each receipt locally, stores them in the free
   registry in one step and prints each proof page URL.
2. Re-grading was hand-assembly (P2): `runseal regrade` runs a
   grader host-side against the outputs sealed in a receipt (or
   every receipt in a pack) and reports whether the recomputed
   grade agrees with the sealed one, without re-running the
   guest.
3. verify-pack answered at pack level only (P5):
   `runseal verify-pack --tally` adds the per-receipt grade
   tally lines; the default output is byte-identical to before.

Stdout contracts of existing commands are untouched: the tally
is opt-in, and publish/regrade are new commands.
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
from runseal import publish as publish_mod  # noqa: E402
from runseal import signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.regrade import _materialize_outputs, _safe_relpath  # noqa: E402

GRADER_47 = (
    "import json, sys\n"
    "with open('guest_result.json') as f:\n"
    "    result = json.load(f)\n"
    "sys.exit(0 if '47' in result['stdout'] else 1)\n"
)
GRADER_48 = GRADER_47.replace("'47'", "'48'")
FILE_GRADER_47 = (
    "import sys\n"
    "with open('outputs/answer.txt') as f:\n"
    "    answer = f.read()\n"
    "sys.exit(0 if '47' in answer else 1)\n"
)
FILE_GRADER_48 = FILE_GRADER_47.replace("'47'", "'48'")


class CliBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-0516-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-0516-work-")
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


class TestVersion(unittest.TestCase):
    def test_version_is_0516(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestRegrade(CliBase):
    def test_same_grader_matches(self):
        self._graded_receipt()
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("sealed grade PASS (grader exit 0); recomputed grade PASS (grader exit 0)", out)
        self.assertIn("REGRADE: MATCH", out)

    def test_different_grader_diverges(self):
        self._graded_receipt()
        self._write("grade48.py", GRADER_48)
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade48.py"])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("recomputed grade FAIL (grader exit 1)", out)
        self.assertIn("REGRADE: DIVERGED", out)

    def test_ungraded_receipt_grades_fresh(self):
        self._write("candidate.py", 'print("47")\n')
        self._write("grade.py", GRADER_47)
        rc, out, err = self._run_cli(["run", "candidate.py", "--out", "plain.json"])
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(["regrade", "plain.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("sealed grade none; recomputed grade PASS (grader exit 0)", out)
        self.assertIn("REGRADE: GRADED", out)

    def test_sealed_output_files_reach_the_grader(self):
        self._write(
            "candidate.py",
            "with open('answer.txt', 'w') as f:\n    f.write('47')\nprint('done')\n",
        )
        self._write("fgrade.py", FILE_GRADER_47)
        rc, out, err = self._run_cli(
            ["run", "candidate.py", "--grader", "fgrade.py", "--out", "receipt.json"]
        )
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "fgrade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("REGRADE: MATCH", out)
        self._write("fgrade48.py", FILE_GRADER_48)
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "fgrade48.py"])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("REGRADE: DIVERGED", out)

    def test_tampered_receipt_is_never_graded(self):
        self._graded_receipt()
        with open("receipt.json") as f:
            doc = json.load(f)
        import base64

        payload = json.loads(base64.b64decode(doc["canonical_bytes"]))
        payload["outputs"]["stdout"] = "48"
        doc["canonical_bytes"] = base64.b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        with open("tampered.json", "w") as f:
            json.dump(doc, f)
        rc, out, err = self._run_cli(["regrade", "tampered.json", "--grader", "grade.py"])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("not graded (the receipt does not verify)", out)
        self.assertIn("REGRADE: FAIL", out)

    def test_pack_regrades_every_receipt(self):
        self._manifest_pack()
        rc, out, err = self._run_cli(["regrade", "pack.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn(
            "REGRADE: MATCH (2 match, 0 diverged, 0 graded fresh, 0 failed, "
            "0 no verdict of 2 receipts)",
            out,
        )

    def _manifest_pack(self):
        self._write("honest.py", 'print("47")\n')
        self._write("cheat.py", 'print("13")\n')
        self._write("grade.py", GRADER_47)
        self._write(
            "tasks.json",
            json.dumps(
                [
                    {"code_file": "honest.py", "id": "honest"},
                    {"code_file": "cheat.py", "id": "cheat"},
                ]
            ),
        )
        rc, out, err = self._run_cli(
            ["manifest", "create", "--tasks", "tasks.json", "--grader", "grade.py",
             "--out", "manifest.json"]
        )
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(
            ["run", "honest.py", "--manifest", "manifest.json", "--task", "0", "--out", "r0.json"]
        )
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(
            ["run", "cheat.py", "--manifest", "manifest.json", "--task", "1", "--out", "r1.json"]
        )
        self.assertEqual(rc, 1, err)  # the cheat's grade is the run's exit code
        rc, out, err = self._run_cli(
            ["evidence-pack", "r0.json", "r1.json", "--manifest", "manifest.json",
             "--out", "pack.json"]
        )
        self.assertEqual(rc, 0, err)


class TestMaterializeOutputs(unittest.TestCase):
    def test_safe_relpath(self):
        self.assertIsNone(_safe_relpath("../evil"))
        self.assertIsNone(_safe_relpath("/abs/path"))
        self.assertIsNone(_safe_relpath(""))
        self.assertEqual(_safe_relpath("a/b.txt"), os.path.join("a", "b.txt"))

    def test_missing_content_and_unsafe_names_are_named_not_followed(self):
        workdir = tempfile.mkdtemp(prefix="runseal-0516-mat-")
        supplied, missing = _materialize_outputs(
            [
                {"name": "a.txt", "content": "hi", "content_encoding": "utf-8"},
                {"name": "big.bin", "content": None, "content_encoding": None},
                {"name": "../evil.txt", "content": "x", "content_encoding": "utf-8"},
            ],
            workdir,
        )
        self.assertEqual(supplied, ["a.txt"])
        self.assertEqual(len(missing), 2)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(workdir), "evil.txt")))


class TestVerifyPackTally(CliBase):
    def test_tally_is_opt_in_and_names_each_grade(self):
        TestRegrade._manifest_pack(self)
        rc, out, err = self._run_cli(["verify-pack", "pack.json"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("TALLY", out)
        self.assertIn("VERDICT: PASS", out)
        rc, out, err = self._run_cli(["verify-pack", "pack.json", "--tally"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("task honest", out)
        self.assertIn("grade PASS (grader exit 0)", out)
        self.assertIn("task cheat", out)
        self.assertIn("grade FAIL (grader exit 1)", out)
        self.assertIn("TALLY: 1 PASS, 1 FAIL of 2 receipts", out)
        self.assertIn("VERDICT: PASS", out)

    def test_tally_marks_ungraded_receipts(self):
        self._write("candidate.py", 'print("47")\n')
        rc, out, err = self._run_cli(["run", "candidate.py", "--out", "plain.json"])
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(["evidence-pack", "plain.json", "--out", "pack.json"])
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(["verify-pack", "pack.json", "--tally"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("UNGRADED (no grader sealed in this receipt)", out)
        self.assertIn("TALLY: 1 ungraded of 1 receipts", out)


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
        if "canonical_bytes" not in doc or "id" not in doc:
            self._send(
                400,
                {
                    "stored": False,
                    "reason": "stub refusal",
                    "verification": {"checks": [{"name": "stub_check", "ok": False}]},
                },
            )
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


class TestPublish(CliBase):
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

    def test_publish_single_receipt_prints_proof_url(self):
        receipt = self._graded_receipt()
        rc, out, err = self._run_cli(
            ["publish", "receipt.json", "--registry", self.base]
        )
        self.assertEqual(rc, 0, out + err)
        self.assertIn("stored %s" % receipt["id"], out)
        self.assertIn(
            "proof page: https://runseal.tech/proof?r=%s/receipts/%s"
            % (self.base, receipt["id"]),
            out,
        )
        self.assertIn("PUBLISH: OK (1 receipt stored)", out)
        self.assertIn(receipt["id"], _StubRegistry.store)

    def test_publish_pack_stores_every_receipt(self):
        TestRegrade._manifest_pack(self)
        rc, out, err = self._run_cli(["publish", "pack.json", "--registry", self.base])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("PUBLISH: OK (2 receipts stored)", out)
        self.assertEqual(len(_StubRegistry.store), 2)

    def test_republish_is_idempotent(self):
        self._graded_receipt()
        rc, out, err = self._run_cli(["publish", "receipt.json", "--registry", self.base])
        self.assertEqual(rc, 0, out + err)
        rc, out, err = self._run_cli(["publish", "receipt.json", "--registry", self.base])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("PUBLISH: OK (1 receipt stored)", out)

    def test_conflict_names_the_first_write_wins_rule(self):
        receipt = self._graded_receipt()
        _StubRegistry.store[receipt["id"]] = b"{}"
        rc, out, err = self._run_cli(["publish", "receipt.json", "--registry", self.base])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("already stored with different bytes", out)
        self.assertIn("PUBLISH: FAIL (0 of 1 receipts stored)", out)

    def test_unverified_receipt_is_never_sent(self):
        receipt = self._graded_receipt()
        import base64

        payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
        payload["outputs"]["stdout"] = "48"
        receipt["canonical_bytes"] = base64.b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        with open("tampered.json", "w") as f:
            json.dump(receipt, f)
        rc, out, err = self._run_cli(["publish", "tampered.json", "--registry", self.base])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("does not verify, so it was not sent", out)
        self.assertEqual(_StubRegistry.store, {})

    def test_unreachable_registry_is_a_clean_failure(self):
        self._graded_receipt()
        rc, out, err = self._run_cli(
            ["publish", "receipt.json", "--registry", "http://127.0.0.1:1", "--timeout", "5"]
        )
        self.assertEqual(rc, 1, out + err)
        self.assertIn("could not reach the registry", out)
        self.assertIn("PUBLISH: FAIL", out)
        self.assertNotIn("Traceback", err)

    def test_registry_rejection_names_failed_checks(self):
        def refuse(url, body, timeout):
            return 400, json.dumps(
                {
                    "stored": False,
                    "reason": "stub refusal",
                    "verification": {"checks": [{"name": "stub_check", "ok": False}]},
                }
            ).encode()

        receipt = {"id": "anything"}
        real_verify = publish_mod.verify_receipt
        publish_mod.verify_receipt = lambda r: (True, [])
        try:
            result = publish_mod.publish_receipt(
                receipt, registry_url="http://127.0.0.1:9", transport=refuse
            )
        finally:
            publish_mod.verify_receipt = real_verify
        self.assertEqual(result["status"], "rejected")
        self.assertIn("stub refusal", result["detail"])
        self.assertIn("failed checks: stub_check", result["detail"])


if __name__ == "__main__":
    unittest.main()
