"""0.5.11: the embedding release.

The surfaces agents and workflows meet Runseal through now
carry the whole purchase:

1. The MCP tool descriptions state the complete buy route.
   run_code's order item list gains "verdict" in its qualified
   form (the cheat-corpus verdict run, $49 once, not a plan),
   and both descriptions state that creating an order is not
   a purchase and give the claim step in its split form
   (updated in 0.6.6): a plan buyer claims on the claim page
   with the plan, the email they paid with, the amount and
   the transaction ID; the verdict buyer emails, quoting
   verdict and the $49 amount.
2. The two once-per-home CLI notes gain the price line
   "(Starter $12/mo, Pro $49/mo, Eval $299/mo)" beside the
   paid layer. Marker semantics, stderr-only delivery and the
   RUNSEAL_NO_NOTES opt-out are unchanged from 0.5.10.
3. --version prints 0.5.11.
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
from runseal.mcp_server import TOOLS  # noqa: E402

PRICE_LINE = "(Starter $12/mo, Pro $49/mo, Eval $299/mo)"
CLAIM_SENTENCE = (
    "Creating an order is not a purchase. After paying at the "
    "PayPal URL it returns, claim a plan on the claim page at "
    "https://runseal.tech/claim: enter the plan, the email you "
    "paid with, the amount and the transaction ID on the PayPal "
    "receipt, and the license file downloads in the same visit; "
    "if the claim page cannot complete the claim, email "
    "rambozambo@muse.ai with the plan name and the PayPal "
    "receipt and support completes it. For the verdict run, "
    "email rambozambo@muse.ai: quote verdict and the $49 amount "
    "and include your grader code, your reference solution, the "
    "PayPal transaction ID and the date on the PayPal receipt."
)
VERDICT_ITEM = "The verdict item is the cheat-corpus verdict run, $49 once, not a plan."


class CliBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-0511-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-0511-work-")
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


class TestVersion(CliBase):
    def test_version_flag(self):
        code, out, err = self._run_cli_exit(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "runseal %s\n" % _declared_version())


class TestNotePrices(CliBase):
    def test_verify_note_carries_the_price_line(self):
        self._make_receipt()
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT: PASS", out)
        self.assertIn(PRICE_LINE, err)
        # Once per home: the repeat verify is silent.
        rc, out, err = self._run_cli(["verify", "receipt.json"])
        self.assertEqual(rc, 0)
        self.assertNotIn(PRICE_LINE, err)

    def test_init_note_carries_the_price_line(self):
        rc, out, err = self._run_cli(["init", "--example", "cheat-check", "--dir", "demo"])
        self.assertEqual(rc, 0, err)
        self.assertIn(PRICE_LINE, err)
        self.assertIn("sandbox-pricing-compared", err)


class TestMcpDescriptions(unittest.TestCase):
    def _desc(self, name):
        for tool in TOOLS:
            if tool["name"] == name:
                return tool["description"]
        self.fail("no tool named %s" % name)

    # 0.6.9 (F-MCP-SURFACE) reverses the 0.5.11 contract above:
    # the tool descriptions are trimmed to function. The buy route
    # and the claim step no longer ride inside a tool definition,
    # where a client agent would read a pitch as tool data. The
    # purchase lives on the pricing and claim pages; the CLI notes
    # above still carry the price line.
    def test_both_descriptions_state_function_only(self):
        self.assertIn("sealed verifiable receipt", self._desc("run_code"))
        self.assertIn("first 25 sealed runs are free", self._desc("run_code"))
        self.assertIn("Verify a Runseal AER-1 receipt", self._desc("verify_receipt"))
        self.assertIn("Verification is free", self._desc("verify_receipt"))

    def test_both_descriptions_carry_no_sales_text(self):
        for name in ("run_code", "verify_receipt"):
            desc = self._desc(name)
            self.assertNotIn(VERDICT_ITEM, desc)
            self.assertNotIn(CLAIM_SENTENCE, desc)
            self.assertNotIn("PayPal", desc)
            for item in ("starter_once", "pro_once", "pro_annual_once", "eval_once", "verdict"):
                self.assertNotIn('"%s"' % item, desc)


if __name__ == "__main__":
    unittest.main()
