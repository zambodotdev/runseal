"""0.5.14: the taste-and-upgrade release.

The download path converts at the moments real work finishes.
0.5.10 put once-per-home notes on init and verify; the two
moments that matter most had none:

1. `runseal run` (the first seal of the user's own code) printed
   only "receipt written to ...". It now carries a once-per-home
   note: the receipt checks offline free forever, storing it in
   the free registry gives it a public address, and a plan buys
   that proof layer on the runs you seal yourself (the scoped
   paid line, prices, plans link).
2. `runseal evidence-pack` (the bulk handoff artifact) printed
   only the pack line. It now carries the matching note, with
   verify-pack as the free check.
3. The MCP run_code result's next_step completed only half the
   loop (run, verify). It now also names the free registry store
   step, so the loop reaches the proof page. No pricing enters
   tool results; the order route stays in the tool descriptions.
4. --version prints 0.5.14.

Note semantics are the standing ones: stderr only, stdout
byte-identical, once per home per key, RUNSEAL_NO_NOTES=1
silences, never on a failure path.
"""
import contextlib
import io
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

from runseal import signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.mcp_server import NEXT_STEP  # noqa: E402

SCOPED_PAID = (
    "a plan buys the watched layer on the runs you seal yourself: "
    "a named collection page where your enrolled receipts are "
    "re-verified every day, plus the verified badge for your own "
    "project (Starter $12/mo, Pro $49/mo, Eval $299/mo): "
    "https://runseal.tech/sandbox-pricing-compared"
)
REGISTRY = "https://runseal-registry.netlify.app/receipts"


class CliBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-0514-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-0514-work-")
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

    def _make_receipt(self):
        with open("job.py", "w") as f:
            f.write('print("job ran")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "receipt.json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("receipt.json"))
        return out, err


class TestVersion(CliBase):
    def test_version_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestRunNote(CliBase):
    def test_run_note_fires_once_on_stderr_stdout_untouched(self):
        out, err = self._make_receipt()
        # stdout is the guest's output, byte for byte.
        self.assertEqual(out, "job ran\n")
        self.assertIn("this receipt is the proof of the run", err)
        # 0.5.17 (R2): the note names the one-step store command,
        # not the raw registry curl.
        self.assertIn("runseal publish receipt.json", err)
        self.assertNotIn("curl -X POST", err)
        self.assertIn(SCOPED_PAID, err)
        # Once per home: the second seal is silent.
        rc, out, err = self._run_cli(["run", "job.py", "--out", "receipt2.json"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn(SCOPED_PAID, err)

    def test_run_note_silenced_by_env(self):
        os.environ["RUNSEAL_NO_NOTES"] = "1"
        try:
            out, err = self._make_receipt()
        finally:
            os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.assertNotIn(SCOPED_PAID, err)


class TestPackNote(CliBase):
    def test_pack_note_fires_once(self):
        self._make_receipt()
        rc, out, err = self._run_cli(
            ["evidence-pack", "receipt.json", "--out", "pack.json"]
        )
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("pack.json"))
        self.assertIn("this pack is the set you hand over", err)
        self.assertIn("runseal verify-pack pack.json", err)
        self.assertIn(SCOPED_PAID, err)
        rc, out, err = self._run_cli(
            ["evidence-pack", "receipt.json", "--out", "pack2.json"]
        )
        self.assertEqual(rc, 0, err)
        self.assertNotIn(SCOPED_PAID, err)


class TestMcpNextStep(unittest.TestCase):
    def test_next_step_completes_the_loop_without_pricing(self):
        self.assertIn('"receipt" field', NEXT_STEP)
        self.assertIn(REGISTRY, NEXT_STEP)
        self.assertIn("storing and checking are free", NEXT_STEP)
        # No sales copy in tool results: no prices, no plan names,
        # no pricing page.
        self.assertNotIn("$", NEXT_STEP)
        self.assertNotIn("Starter", NEXT_STEP)
        self.assertNotIn("sandbox-pricing-compared", NEXT_STEP)


if __name__ == "__main__":
    unittest.main()
