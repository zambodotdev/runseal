"""0.5.17: the funnel-perfection patch (FUNNEL-PERFECTION.md R1, R2).

R1: `runseal regrade` was the only real-work command shipped
without the once-per-home conversion note its siblings carry. It
now carries one, on MATCH and GRADED outcomes only: never on
DIVERGED, FAIL or NO VERDICT (the standing never-on-FAIL rule),
stderr only, stdout byte-identical, once per home per key,
RUNSEAL_NO_NOTES=1 silences.

R2: the run, verify and evidence-pack notes routed the registry
store step through the raw curl recipe. They now name the
one-step command the product ships, `runseal publish <file>`;
the scoped paid line and the free lines are byte-identical to
the forms the earlier verifiers passed. The curl stays
documented as the raw API form in the docs and the skill.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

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
GRADER_48 = GRADER_47.replace("'47'", "'48'")
GRADER_SLOW = "import time\ntime.sleep(30)\n"

SCOPED_PAID = (
    "a plan buys the watched layer on the runs you seal yourself: "
    "a named collection page where your enrolled receipts are "
    "re-verified every day, plus the verified badge for your own "
    "project (Starter $12/mo, Pro $49/mo, Eval $299/mo): "
    "https://runseal.tech/sandbox-pricing-compared"
)
REGRADE_NOTE = "this re-grade rechecked the sealed outputs"


class CliBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-0517-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-0517-work-")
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
    def test_version_is_0517(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestRegradeNote(CliBase):
    def test_note_fires_on_match_stderr_only(self):
        self._graded_receipt()
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("REGRADE: MATCH", out)
        self.assertIn(REGRADE_NOTE, err)
        self.assertIn("re-grading and verification are never capped", err)
        self.assertIn("runseal publish receipt.json", err)
        self.assertIn(SCOPED_PAID, err)
        self.assertNotIn("note:", out)

    def test_stdout_byte_identical_with_and_without_the_note(self):
        self._graded_receipt()
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        try:
            rc1, out1, err1 = self._run_cli(
                ["regrade", "receipt.json", "--grader", "grade.py"]
            )
        finally:
            os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.assertNotIn(REGRADE_NOTE, err1)
        rc2, out2, err2 = self._run_cli(["regrade", "receipt.json", "--grader", "grade.py"])
        self.assertEqual(rc1, rc2)
        self.assertEqual(out1, out2)
        self.assertIn(REGRADE_NOTE, err2)

    def test_note_fires_once_per_home(self):
        self._graded_receipt()
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade.py"])
        self.assertIn(REGRADE_NOTE, err)
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(REGRADE_NOTE, err)
        self.assertNotIn(SCOPED_PAID, err)

    def test_note_silenced_by_env(self):
        self._graded_receipt()
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        try:
            rc, out, err = self._run_cli(
                ["regrade", "receipt.json", "--grader", "grade.py"]
            )
        finally:
            os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(REGRADE_NOTE, err)
        self.assertNotIn(SCOPED_PAID, err)

    def test_no_note_on_diverged_and_marker_not_spent(self):
        self._graded_receipt()
        self._write("grade48.py", GRADER_48)
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade48.py"])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("REGRADE: DIVERGED", out)
        self.assertNotIn(REGRADE_NOTE, err)
        # The failed attempt did not spend the once-per-home marker:
        # the first successful regrade still carries the note.
        rc, out, err = self._run_cli(["regrade", "receipt.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn(REGRADE_NOTE, err)

    def test_no_note_on_fail(self):
        receipt = self._graded_receipt()
        import base64

        payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
        payload["outputs"]["stdout"] = "48"
        receipt["canonical_bytes"] = base64.b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        with open("tampered.json", "w") as f:
            json.dump(receipt, f)
        rc, out, err = self._run_cli(["regrade", "tampered.json", "--grader", "grade.py"])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("REGRADE: FAIL", out)
        self.assertNotIn(REGRADE_NOTE, err)

    def test_no_note_on_no_verdict(self):
        self._graded_receipt()
        self._write("slowgrade.py", GRADER_SLOW)
        rc, out, err = self._run_cli(
            ["regrade", "receipt.json", "--grader", "slowgrade.py", "--timeout", "1"]
        )
        self.assertEqual(rc, 3, out + err)
        self.assertIn("REGRADE: NO_VERDICT", out)
        self.assertNotIn(REGRADE_NOTE, err)

    def test_note_fires_on_graded(self):
        self._write("candidate.py", 'print("47")\n')
        self._write("grade.py", GRADER_47)
        rc, out, err = self._run_cli(["run", "candidate.py", "--out", "plain.json"])
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(["regrade", "plain.json", "--grader", "grade.py"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("REGRADE: GRADED", out)
        self.assertIn(REGRADE_NOTE, err)
        self.assertIn("runseal publish plain.json", err)
        self.assertIn(SCOPED_PAID, err)


class TestNotesNamePublish(CliBase):
    def _silent_receipt(self):
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        try:
            self._graded_receipt()
        finally:
            os.environ.pop("RUNSEAL_NO_NOTES", None)

    def test_run_note_names_publish(self):
        self._write("candidate.py", 'print("47")\n')
        rc, out, err = self._run_cli(["run", "candidate.py", "--out", "receipt.json"])
        self.assertEqual(rc, 0, err)
        self.assertIn("this receipt is the proof of the run", err)
        self.assertIn("runseal publish receipt.json", err)
        self.assertNotIn("curl -X POST", err)
        self.assertIn(SCOPED_PAID, err)

    def test_verify_note_names_publish(self):
        self._silent_receipt()
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("VERDICT: PASS", out)
        self.assertIn(
            "verification is free and offline, and it is never capped", err
        )
        self.assertIn("runseal publish receipt.json", err)
        self.assertNotIn("curl -X POST", err)
        self.assertIn(
            "a named collection page with daily re-verification "
            "monitoring and the verified badge are the paid layer "
            "(Starter $12/mo, Pro $49/mo, Eval $299/mo): "
            "https://runseal.tech/sandbox-pricing-compared",
            err,
        )

    def test_pack_note_names_publish(self):
        self._silent_receipt()
        rc, out, err = self._run_cli(
            ["evidence-pack", "receipt.json", "--out", "pack.json"]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("this pack is the set you hand over", err)
        self.assertIn("runseal verify-pack pack.json", err)
        self.assertIn("runseal publish pack.json", err)
        self.assertNotIn("curl -X POST", err)
        self.assertIn(SCOPED_PAID, err)


if __name__ == "__main__":
    unittest.main()
