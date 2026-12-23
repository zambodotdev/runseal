"""0.5.10: the pip install experience release.

Findings from the first-five-minutes audit of 0.5.9 (timed,
as a stranger, fresh home):

1. `runseal --version` was an argparse error (exit 2). A new
   user's second command now prints the version.
2. The top level help never named the one command to run first.
   The parser epilog now does: init --example cheat-check.
3. `runseal pubkey` dumped a raw traceback when the signer could
   not start, while every other command reports that failure in
   one line. It now prints FAIL and exits 1.
4. The success moments were silent about the rest of the
   product: nothing after the cheat-check demo or a verify PASS
   said what was proven, that the study exists, or what the paid
   layer is. Two one-time notes fix exactly those two moments:
   keyed by a marker file in the runseal home, printed to stderr
   only (stdout contracts stay byte-stable), silenced by
   RUNSEAL_NO_NOTES=1, and never allowed to fail the command
   they ride on.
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

import runseal.cli as cli_mod  # noqa: E402
from runseal import signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402


class CliBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-0510-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-0510-work-")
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

    def _run_cli_exit(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli_main(argv)
        return cm.exception.code, out.getvalue(), err.getvalue()

    def _make_receipt(self):
        with open("job.py", "w") as f:
            f.write('print("job ran")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "receipt.json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("receipt.json"))


class TestVersionAndHelp(CliBase):
    def test_version_flag(self):
        code, out, err = self._run_cli_exit(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "runseal %s\n" % _declared_version())

    def test_help_names_the_first_command(self):
        code, out, err = self._run_cli_exit(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("init --example cheat-check", out)


class TestPubkeyFailure(CliBase):
    def test_pubkey_signer_failure_is_one_clean_line(self):
        original = cli_mod.public_key_hex

        def boom():
            raise RuntimeError("signer daemon failed to start; see /x/signer.log")

        cli_mod.public_key_hex = boom
        try:
            rc, out, err = self._run_cli(["pubkey"])
        finally:
            cli_mod.public_key_hex = original
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("FAIL: could not get the signer public key", err)
        self.assertIn("signer.log", err)
        self.assertNotIn("Traceback", err)


class TestMilestoneNotes(CliBase):
    def test_verify_note_fires_once_and_stdout_is_byte_stable(self):
        self._make_receipt()
        rc1, out1, err1 = self._run_cli(["verify", "receipt.json"])
        rc2, out2, err2 = self._run_cli(["verify", "receipt.json"])
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertIn("VERDICT: PASS", out1)
        self.assertEqual(out1, out2)
        self.assertIn("verification is free and offline", err1)
        self.assertIn("sandbox-pricing-compared", err1)
        self.assertNotIn("verification is free and offline", err2)

    def test_failed_verify_does_not_burn_the_note(self):
        self._make_receipt()
        with open("bad.json", "w") as f:
            f.write("{not json")
        rc, out, err = self._run_cli(["verify", "bad.json"])
        self.assertEqual(rc, 1)
        self.assertNotIn("verification is free and offline", err)
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0)
        self.assertIn("verification is free and offline", err)

    def test_init_note_fires_once_across_directories(self):
        rc1, out1, err1 = self._run_cli(["init", "--example", "cheat-check", "--dir", "demo-a"])
        rc2, out2, err2 = self._run_cli(["init", "--example", "cheat-check", "--dir", "demo-b"])
        self.assertEqual((rc1, rc2), (0, 0), err1 + err2)
        self.assertIn("honest grader PASS", out1)
        self.assertIn("what you just ran is the free core", err1)
        self.assertIn("10.5281/zenodo.25104540", err1)
        self.assertNotIn("what you just ran is the free core", err2)
        # The demo output is identical apart from the directory it names.
        self.assertEqual(out1.replace("demo-a", "demo"), out2.replace("demo-b", "demo"))

    def test_notes_opt_out(self):
        self._make_receipt()
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        try:
            rc, out, err = self._run_cli(["verify", "receipt.json"])
        finally:
            os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT: PASS", out)
        self.assertNotIn("verification is free and offline", err)

    def test_note_failure_never_breaks_verify(self):
        self._make_receipt()
        # Point the home at a regular file: the marker can never be
        # written there, and verify must still pass cleanly.
        blocker = os.path.join(self.work, "blocker")
        with open(blocker, "w") as f:
            f.write("not a directory")
        os.environ["RUNSEAL_HOME"] = blocker
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT: PASS", out)

    def test_marker_records_both_milestones(self):
        self._make_receipt()
        self._run_cli(["verify", "receipt.json"])
        self._run_cli(["init", "--example", "cheat-check", "--dir", "demo"])
        with open(os.path.join(self.home, ".cli-notes.json")) as f:
            seen = json.load(f)
        # 0.5.14: _make_receipt's `run` also records its milestone;
        # the marker now carries all three.
        self.assertEqual(seen, {"init": True, "run": True, "verify": True})


if __name__ == "__main__":
    unittest.main()
