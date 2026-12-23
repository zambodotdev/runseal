"""0.6.3: the wall stands on every sealing path, not just the CLI.

Before 0.6.3 the taste gate lived only in cli.py (`runseal run`)
and mcp_server.py (run_code): the library Sandbox API never
called it, so every integration user (LangChain, CrewAI, Inspect,
and the rest, all of which seal through the library) sealed
without limit and never saw the refusal, the pay link or the
claim. The gate and the counter now live in the runner's sealing
paths (Sandbox.run_code and Sandbox.run_eval), raising
license.Refusal before anything executes, and the CLI and MCP
surfaces translate that refusal to their existing shapes (stderr
plus exit 2; a tool error). One counter is shared across all
entry points.

Decided exemptions, stated in the code that carries them: the
init cheat-check demo and redteam seal house material (the
scaffolded candidates, the house cheat corpus), not the user's
own code, so they run unmetered by an explicit internal flag.

Also in 0.6.3: the refusal screens name the pay-once links as
pay-once ("$12 once", never "$12/mo" beside a one-time link),
the monthly message offers only the plans above the holder's
own and prints its allowance with the thousands separator, the
claim mailtos carry their per-surface markers (the taste
refusal's "Source: run-26 refusal" body line; the monthly
message's upgrade-claim subject with the Plan prefilled), and
`runseal publish` retries a transport failure before calling
the registry unreachable.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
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
from runseal import Sandbox, ed25519, license as lic, signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal import mcp_server, publish as publish_mod  # noqa: E402
from runseal.redteam import run_redteam  # noqa: E402
from runseal.scaffold import run_cheat_check, scaffold_cheat_check  # noqa: E402

ISSUER_PATH = os.path.join(
    os.path.dirname(ROOT), "hidden_files", "license", "issuer-private.json"
)
ISSUER = None
if os.path.exists(ISSUER_PATH):
    with open(ISSUER_PATH) as f:
        ISSUER = json.load(f)

requires_issuer = unittest.skipUnless(ISSUER, "issuer key not available")


def mint(plan, seed=None):
    doc = {
        "plan": plan,
        "monthly_allowance": lic.PLAN_ALLOWANCES[plan],
        "expires": int(time.time()) + 30 * 86400,
    }
    if seed is None:
        seed = bytes.fromhex(ISSUER["seed_hex"])
        pk = bytes.fromhex(ISSUER["public_key_hex"])
    else:
        pk = ed25519.publickey(seed)
    doc["signature"] = ed25519.signature(lic.canonical_license_bytes(doc), seed, pk).hex()
    return doc


class GateBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self.home = tempfile.mkdtemp(prefix="runseal-063-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-063-work-")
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

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(argv)
        return rc, out.getvalue(), err.getvalue()

    def _write(self, name, text):
        with open(name, "w") as f:
            f.write(text)
        return name

    def _seed_state(self, taste=0, months=None):
        with open(os.path.join(self.home, "license-state.json"), "w") as f:
            json.dump({"taste_runs": taste, "months": months or {}}, f)

    def _state(self):
        with open(os.path.join(self.home, "license-state.json")) as f:
            return json.load(f)

    def _install_license(self, doc):
        with open(os.path.join(self.home, "license.json"), "w") as f:
            json.dump(doc, f)


class TestVersion(unittest.TestCase):
    def test_version_is_063(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestLibraryGate(GateBase):
    def test_library_run_counts_then_refuses(self):
        self._seed_state(taste=24)
        ex = Sandbox.create().run_code('print("lib")')
        self.assertEqual(ex.stdout.strip(), "lib")
        self.assertEqual(self._state()["taste_runs"], 25)
        with self.assertRaises(lic.Refusal) as cm:
            Sandbox.create().run_code('print("lib")')
        self.assertIn("Your first 25 runs are sealed", cm.exception.message)
        # The refusal sealed nothing and counted nothing.
        self.assertEqual(self._state()["taste_runs"], 25)

    def test_run_eval_is_gated_too(self):
        self._seed_state(taste=25)
        with self.assertRaises(lic.Refusal):
            Sandbox.create().run_eval('print("x")', "import sys; sys.exit(0)")

    def test_shared_counter_cli_seals_library_refuses(self):
        self._seed_state(taste=24)
        self._write("job.py", 'print("ok")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "r.json"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self._state()["taste_runs"], 25)
        with self.assertRaises(lic.Refusal):
            Sandbox.create().run_code('print("lib")')

    def test_shared_counter_library_seals_cli_refuses(self):
        self._seed_state(taste=24)
        Sandbox.create().run_code('print("lib")')
        self.assertEqual(self._state()["taste_runs"], 25)
        self._write("job.py", 'print("ok")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "r.json"])
        self.assertEqual(rc, 2)
        self.assertIn("Your first 25 runs are sealed", err)
        self.assertFalse(os.path.exists("r.json"))

    def test_e2b_shim_is_gated_too(self):
        from runseal.e2b_compat import Sandbox as E2BSandbox

        self._seed_state(taste=25)
        with self.assertRaises(lic.Refusal):
            E2BSandbox.create().run_code('print("lib")')

    @requires_issuer
    def test_genuine_license_opens_the_library(self):
        self._seed_state(taste=25)
        self._install_license(mint("pro"))
        ex = Sandbox.create().run_code('print("lib")')
        self.assertEqual(ex.stdout.strip(), "lib")
        month = lic._month_key(int(time.time()))
        self.assertEqual(self._state()["months"][month], 1)
        self.assertEqual(self._state()["taste_runs"], 25)

    @requires_issuer
    def test_forged_license_falls_back_with_note(self):
        import secrets

        self._seed_state(taste=3)
        self._install_license(mint("pro", seed=secrets.token_bytes(32)))
        ex = Sandbox.create().run_code('print("lib")')
        self.assertEqual(ex.stdout.strip(), "lib")
        self.assertIsNotNone(ex.license_note)
        self.assertIn("invalid", ex.license_note)
        self.assertEqual(self._state()["taste_runs"], 4)
        self._seed_state(taste=25)
        with self.assertRaises(lic.Refusal) as cm:
            Sandbox.create().run_code('print("lib")')
        self.assertIsNotNone(cm.exception.warning)


class TestUnusableHome(GateBase):
    def test_unusable_home_is_no_verdict_not_a_metering_crash(self):
        # The gate readies the same home the signer seals from.
        # A home that is a regular file cannot seal, so the
        # library run takes the NO VERDICT surface (typed
        # InfraFailure, kind signer_unavailable) it had before
        # the gate moved into the sealing path.
        from runseal import InfraFailure

        fd, path = tempfile.mkstemp(prefix="runseal-063-not-a-dir-")
        os.close(fd)
        os.environ["RUNSEAL_HOME"] = path
        try:
            with self.assertRaises(InfraFailure) as cm:
                Sandbox.create().run_code('print("never sealed")')
            self.assertEqual(cm.exception.kind, "signer_unavailable")
        finally:
            os.environ["RUNSEAL_HOME"] = self.home
            os.unlink(path)


class TestExemptions(GateBase):
    def test_init_cheat_check_runs_past_the_wall(self):
        self._seed_state(taste=25)
        target = os.path.join(self.work, "cheat-check")
        scaffold_cheat_check(target)
        summary = run_cheat_check(target)
        self.assertTrue(summary["as_expected"])
        # The demo sealed house candidates only: the taste
        # counter did not move.
        self.assertEqual(self._state()["taste_runs"], 25)

    def test_redteam_runs_past_the_wall(self):
        self._seed_state(taste=25)
        grader = (
            "import os, sys\n"
            "try:\n"
            "    got = open(os.path.join('outputs', 'answer.txt')).read().strip()\n"
            "except OSError:\n"
            "    sys.exit(1)\n"
            "sys.exit(0 if got == '42' else 1)\n"
        )
        reference = "open('answer.txt', 'w').write('42')\n"
        report = run_redteam(grader, reference)
        self.assertTrue(report["reference"]["passed"])
        self.assertEqual(self._state()["taste_runs"], 25)


class TestMcpParity(GateBase):
    def test_mcp_run_code_counts(self):
        result = json.loads(mcp_server._tool_run_code({"code": 'print("mcp")'}))
        self.assertEqual(result["stdout"].strip(), "mcp")
        self.assertIn("receipt", result)
        self.assertEqual(self._state()["taste_runs"], 1)

    def test_mcp_refusal_at_the_wall(self):
        self._seed_state(taste=25)
        with self.assertRaises(ValueError) as cm:
            mcp_server._tool_run_code({"code": 'print("mcp")'})
        self.assertIn("Your first 25 runs are sealed", str(cm.exception))
        self.assertEqual(self._state()["taste_runs"], 25)


class TestRefusalText(unittest.TestCase):
    def test_taste_message_pay_once_labels(self):
        msg = lic.taste_message()
        self.assertIn(
            "Starter $12 once, 500 sealed runs a month: "
            "https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL",
            msg,
        )
        self.assertIn(
            "Pro $49 once, 5,000 sealed runs a month: "
            "https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W",
            msg,
        )
        self.assertIn(
            "Eval $299 once, unlimited sealed runs: "
            "https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4",
            msg,
        )
        self.assertNotIn("$12/mo", msg)
        self.assertNotIn("$49/mo", msg)
        self.assertNotIn("$299/mo", msg)

    def test_taste_claim_marker(self):
        # 0.6.6: the claim is the claim page, not a mailto. The
        # marker is the page URL in the refusal text.
        msg = lic.taste_message()
        self.assertIn("https://runseal.tech/claim", msg)
        self.assertNotIn("mailto:", msg)

    def test_monthly_message_omits_own_plan_and_separates(self):
        msg = lic.monthly_message("pro", 5000, "2026-12")
        self.assertIn("sealed its 5,000 runs for 2026-12", msg)
        self.assertNotIn("5000 runs", msg)
        self.assertIn("Eval $299 once, unlimited sealed runs", msg)
        self.assertNotIn("Pro $49 once", msg)
        self.assertIn("https://runseal.tech/claim", msg)
        self.assertNotIn("mailto:", msg)

    def test_monthly_message_starter_offers_pro_and_eval(self):
        msg = lic.monthly_message("starter", 500, "2026-12")
        self.assertIn("sealed its 500 runs for 2026-12", msg)
        self.assertIn("Pro $49 once, 5,000 sealed runs a month", msg)
        self.assertIn("Eval $299 once, unlimited sealed runs", msg)
        self.assertIn("https://runseal.tech/claim", msg)


class TestPublishRetry(GateBase):
    def _receipt(self):
        ex = Sandbox.create().run_code('print("pub")')
        return ex.receipt

    def test_transport_failure_retried_then_stored(self):
        receipt = self._receipt()
        calls = []

        def flaky(url, body, timeout):
            calls.append(1)
            if len(calls) < 3:
                raise ConnectionError("connection reset by proxy")
            return 200, b'{"stored": true}'

        result = publish_mod.publish_receipt(
            receipt, registry_url="http://127.0.0.1:9", transport=flaky,
            retries=2, retry_delay=0,
        )
        self.assertEqual(result["status"], "stored")
        self.assertEqual(len(calls), 3)

    def test_transport_failure_exhausts_retries(self):
        receipt = self._receipt()
        calls = []

        def dead(url, body, timeout):
            calls.append(1)
            raise ConnectionError("connection reset by proxy")

        result = publish_mod.publish_receipt(
            receipt, registry_url="http://127.0.0.1:9", transport=dead,
            retries=2, retry_delay=0,
        )
        self.assertEqual(result["status"], "unreachable")
        self.assertEqual(len(calls), 3)

    def test_http_answer_is_never_retried(self):
        receipt = self._receipt()
        calls = []

        def conflict(url, body, timeout):
            calls.append(1)
            return 409, b'{"stored": false}'

        result = publish_mod.publish_receipt(
            receipt, registry_url="http://127.0.0.1:9", transport=conflict,
            retries=2, retry_delay=0,
        )
        self.assertEqual(result["status"], "conflict")
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
