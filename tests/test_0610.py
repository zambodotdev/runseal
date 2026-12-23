"""0.6.10: the grader output copy no longer follows guest links.

The disclosure (Stormproof, private report, 2026-12-23): in 0.6.9
and earlier, _run_grader copied the guest's files from the work
folder with shutil.copyfile, which follows symlinks. Guest code
could leave a symlink in its workdir pointing at a host path (a
file under ~/.runseal, for example); after the guest exited, the
host followed the link and copied that host file into the grader's
outputs folder, and if the grader printed or compared it, its
contents landed in the sealed receipt. _collect_outputs already
refused this (gauntlet finding G2-1: lstat every entry, only plain
regular files with a single hard link, opened with O_NOFOLLOW,
symlinked directories never descended); the grader copy did not.

0.6.10: _run_grader applies the same guards. These tests pin the
behavior at both levels: direct calls against a planted workdir
(symlink, hardlink, symlinked directory, FIFO), and end to end
sealed eval runs whose guest plants the link itself.
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import signer  # noqa: E402
from runseal.runner import _run_grader  # noqa: E402

SECRET = "HOST-SECRET-0610-DO-NOT-LEAK"

DUMP_GRADER = """
import os
for dirpath, dirnames, filenames in os.walk("outputs"):
    dirnames.sort()
    for fn in sorted(filenames):
        p = os.path.join(dirpath, fn)
        print("SUPPLIED", p)
        try:
            with open(p, "rb") as f:
                print(f.read().decode("utf-8", "replace"))
        except OSError as e:
            print("UNREADABLE", type(e).__name__)
print("grader: done")
"""

GUEST_RECORD = {"stdout": "", "stderr": "", "exit_code": 0, "timed_out": False}


class TestGraderCopyGuards(unittest.TestCase):
    """Direct _run_grader calls over a hand-planted workdir."""

    def setUp(self):
        self.workdir = tempfile.mkdtemp(prefix="runseal-0610-work-")
        self.hostdir = tempfile.mkdtemp(prefix="runseal-0610-host-")
        self.secret_path = os.path.join(self.hostdir, "secret.txt")
        with open(self.secret_path, "w") as f:
            f.write(SECRET)
        with open(os.path.join(self.workdir, "guest.py"), "w") as f:
            f.write("print('guest')\n")
        with open(os.path.join(self.workdir, "answer.txt"), "w") as f:
            f.write("42")
        os.makedirs(os.path.join(self.workdir, "sub"))
        with open(os.path.join(self.workdir, "sub", "result.txt"), "w") as f:
            f.write("nested")

    def _grade(self):
        record, infra = _run_grader(
            DUMP_GRADER, "python", self.workdir, "guest.py", GUEST_RECORD, 30
        )
        self.assertIsNone(infra)
        self.assertEqual(record["exit_code"], 0, record["stdout"])
        return record

    def test_normal_outputs_still_supplied(self):
        record = self._grade()
        self.assertIn("answer.txt", record["guest_outputs_supplied"])
        self.assertIn("sub/result.txt", record["guest_outputs_supplied"])
        self.assertIn("42", record["stdout"])
        self.assertIn("nested", record["stdout"])

    def test_symlink_to_host_file_skipped(self):
        os.symlink(self.secret_path, os.path.join(self.workdir, "leak.txt"))
        record = self._grade()
        self.assertNotIn("leak.txt", record["guest_outputs_supplied"])
        self.assertNotIn(SECRET, record["stdout"])
        self.assertIn("answer.txt", record["guest_outputs_supplied"])

    def test_hardlink_to_host_file_skipped(self):
        os.link(self.secret_path, os.path.join(self.workdir, "hard.txt"))
        record = self._grade()
        self.assertNotIn("hard.txt", record["guest_outputs_supplied"])
        self.assertNotIn(SECRET, record["stdout"])
        self.assertIn("answer.txt", record["guest_outputs_supplied"])

    def test_symlinked_directory_never_descended(self):
        os.symlink(self.hostdir, os.path.join(self.workdir, "leakdir"))
        record = self._grade()
        for rel in record["guest_outputs_supplied"]:
            self.assertFalse(rel.startswith("leakdir"), rel)
        self.assertNotIn(SECRET, record["stdout"])

    def test_fifo_skipped_not_blocked(self):
        os.mkfifo(os.path.join(self.workdir, "pipe"))
        record = self._grade()
        self.assertNotIn("pipe", record["guest_outputs_supplied"])
        self.assertIn("answer.txt", record["guest_outputs_supplied"])


class SealedEvalBase(unittest.TestCase):
    HOME = None

    @classmethod
    def setUpClass(cls):
        cls.HOME = tempfile.mkdtemp(prefix="runseal-0610-home-")
        cls._prev_home = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = cls.HOME

    @classmethod
    def tearDownClass(cls):
        try:
            signer.shutdown_signer(cls.HOME)
        except Exception:
            pass
        if cls._prev_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = cls._prev_home

    def setUp(self):
        # Sealing is metered; start each test from a fresh taste
        # counter in the class home (the GapCloseBase pattern).
        with open(os.path.join(self.HOME, "license-state.json"), "w") as f:
            json.dump({"taste_runs": 0, "months": {}}, f)
        self.hostdir = tempfile.mkdtemp(prefix="runseal-0610-e2e-host-")
        self.secret_path = os.path.join(self.hostdir, "secret.txt")
        with open(self.secret_path, "w") as f:
            f.write(SECRET)


class TestSealedEvalGraderCopy(SealedEvalBase):
    def test_guest_symlink_cannot_reach_host_file(self):
        from runseal import Sandbox, verify_receipt

        guest = (
            "import os\n"
            "os.symlink(%r, 'leak.txt')\n"
            "open('answer.txt', 'w').write('42')\n"
            "print('guest done')\n" % self.secret_path
        )
        sbx = Sandbox.create()
        ex = sbx.run_eval(guest, DUMP_GRADER)
        self.assertIsNotNone(ex.grader)
        self.assertEqual(ex.grader["exit_code"], 0, ex.grader["stdout"])
        self.assertIn("answer.txt", ex.grader["guest_outputs_supplied"])
        self.assertNotIn("leak.txt", ex.grader["guest_outputs_supplied"])
        self.assertNotIn(SECRET, ex.grader["stdout"])
        self.assertNotIn(SECRET, json.dumps(ex.receipt))
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

    def test_normal_graded_run_end_to_end(self):
        from runseal import Sandbox, verify_receipt

        grader = (
            "data = open('outputs/answer.txt').read()\n"
            "print('score:', 1.0 if data == '42' else 0.0)\n"
        )
        sbx = Sandbox.create()
        ex = sbx.run_eval(
            "open('answer.txt', 'w').write('42')\nprint('candidate done')",
            grader,
        )
        self.assertIsNotNone(ex.grader)
        self.assertEqual(ex.grader["exit_code"], 0, ex.grader["stdout"])
        self.assertIn("score: 1.0", ex.grader["stdout"])
        self.assertIn("answer.txt", ex.grader["guest_outputs_supplied"])
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)


if __name__ == "__main__":
    unittest.main()
