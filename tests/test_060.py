"""0.6.0: the free taste is 25 sealed runs, then a license.

Sealing is the one metered action. The taste counts `runseal run`
invocations that produce a sealed receipt, per RUNSEAL_HOME, and
the 26th run refuses before executing with the full upgrade screen
(direct pay links, the claim page, the activate command).
A license is an Ed25519-signed JSON file verified offline against
the embedded issuer public key: starter 500 sealed runs a month,
pro 5000, eval unlimited. A forged, expired or plan-inconsistent
license is treated as no license. Verification is never capped.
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
from runseal import ed25519, license as lic, signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402

ISSUER_PATH = os.path.join(
    os.path.dirname(ROOT), "hidden_files", "license", "issuer-private.json"
)
ISSUER = None
if os.path.exists(ISSUER_PATH):
    with open(ISSUER_PATH) as f:
        ISSUER = json.load(f)

requires_issuer = unittest.skipUnless(ISSUER, "issuer key not available")


def mint(plan, expires=None, seed=None, allowance="canon"):
    doc = {
        "plan": plan,
        "monthly_allowance": lic.PLAN_ALLOWANCES[plan] if allowance == "canon" else allowance,
        "expires": expires if expires is not None else int(time.time()) + 30 * 86400,
    }
    if seed is None:
        seed = bytes.fromhex(ISSUER["seed_hex"])
        pk = bytes.fromhex(ISSUER["public_key_hex"])
    else:
        pk = ed25519.publickey(seed)
    doc["signature"] = ed25519.signature(lic.canonical_license_bytes(doc), seed, pk).hex()
    return doc


class LicenseBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home = tempfile.mkdtemp(prefix="runseal-060-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-060-work-")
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
    def test_version_is_060(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestTasteGate(LicenseBase):
    def test_gate_allows_first_25_and_refuses_26th(self):
        self._seed_state(taste=24)
        allowed, refusal, warning = lic.gate(self.home)
        self.assertTrue(allowed)
        self.assertIsNone(refusal)
        self._seed_state(taste=25)
        allowed, refusal, warning = lic.gate(self.home)
        self.assertFalse(allowed)
        self.assertIn("Your first 25 runs are sealed", refusal)
        self.assertIn("https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL", refusal)
        self.assertIn("https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W", refusal)
        self.assertIn("https://runseal.tech/claim", refusal)
        self.assertIn("rambozambo@muse.ai", refusal)
        self.assertIn("runseal activate license.json", refusal)
        self.assertIn("first response within one business day", refusal)
        self.assertNotIn("instant", refusal)

    def test_record_counts_only_taste_without_license(self):
        self._seed_state(taste=0)
        lic.record_sealed_run(self.home)
        lic.record_sealed_run(self.home)
        self.assertEqual(self._state()["taste_runs"], 2)

    def test_cli_run_25_seals_and_26_refuses(self):
        self._seed_state(taste=24)
        self._write("job.py", 'print("ok")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "r25.json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("r25.json"))
        self.assertEqual(self._state()["taste_runs"], 25)
        rc, out, err = self._run_cli(["run", "job.py", "--out", "r26.json"])
        self.assertEqual(rc, 2)
        self.assertIn("Your first 25 runs are sealed", err)
        self.assertIn("U6YN2QC4BE4TL", err)
        self.assertFalse(os.path.exists("r26.json"))

    def test_run_out_creates_missing_parent_directories(self):
        # Regression (runseal-action live CI proof): the gate
        # example's first run writes receipts/score-receipt.json
        # into a directory that does not exist yet, and a bare
        # open() died with FileNotFoundError.
        self._write("job.py", 'print("ok")\n')
        rc, out, err = self._run_cli(
            ["run", "job.py", "--out", "receipts/nested/score-receipt.json"]
        )
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("receipts/nested/score-receipt.json"))
        rc, out, err = self._run_cli(
            [
                "evidence-pack",
                "receipts/nested/score-receipt.json",
                "--out",
                "packs/deep/evidence-pack.json",
            ]
        )
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("packs/deep/evidence-pack.json"))

    def test_verify_uncapped_past_the_cap(self):
        self._seed_state(taste=24)
        self._write("job.py", 'print("ok")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "r25.json"])
        self.assertEqual(rc, 0, err)
        self._seed_state(taste=25)
        rc, out, err = self._run_cli(["verify", "r25.json"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("VERDICT: PASS", out)


@requires_issuer
class TestLicense(LicenseBase):
    def test_genuine_license_verifies_offline(self):
        status, detail = lic.check_license(mint("pro"))
        self.assertEqual(status, "ok", detail)

    def test_forged_license_refused(self):
        import secrets

        forged = mint("pro", seed=secrets.token_bytes(32))
        status, detail = lic.check_license(forged)
        self.assertEqual(status, "invalid")
        # A tampered field breaks the genuine signature too.
        doc = mint("starter")
        doc["monthly_allowance"] = 5000
        status, detail = lic.check_license(doc)
        self.assertEqual(status, "invalid")

    def test_expired_license_refused(self):
        doc = mint("pro", expires=int(time.time()) - 60)
        status, detail = lic.check_license(doc)
        self.assertEqual(status, "expired")

    def test_license_overrides_exhausted_taste(self):
        self._seed_state(taste=25)
        self._install_license(mint("starter"))
        allowed, refusal, warning = lic.gate(self.home)
        self.assertTrue(allowed)
        self.assertIsNone(refusal)

    def test_per_plan_allowance_enforced(self):
        month = lic._month_key(int(time.time()))
        self._install_license(mint("starter"))
        self._seed_state(taste=0, months={month: 500})
        allowed, refusal, warning = lic.gate(self.home)
        self.assertFalse(allowed)
        self.assertIn("500 runs", refusal)
        self._install_license(mint("pro"))
        allowed, refusal, warning = lic.gate(self.home)
        self.assertTrue(allowed)

    def test_monthly_counter_resets_with_the_month(self):
        now = int(time.time())
        prev = lic._month_key(now - 40 * 86400)
        self._install_license(mint("starter"))
        self._seed_state(taste=0, months={prev: 500})
        allowed, refusal, warning = lic.gate(self.home)
        self.assertTrue(allowed)
        lic.record_sealed_run(self.home, now=now)
        state = self._state()
        self.assertEqual(state["months"][lic._month_key(now)], 1)
        self.assertEqual(state["months"][prev], 500)

    def test_eval_is_unlimited(self):
        month = lic._month_key(int(time.time()))
        self._install_license(mint("eval"))
        self._seed_state(taste=25, months={month: 10 ** 9})
        allowed, refusal, warning = lic.gate(self.home)
        self.assertTrue(allowed)

    def test_forged_license_falls_back_to_taste_with_warning(self):
        import secrets

        self._seed_state(taste=3)
        self._install_license(mint("pro", seed=secrets.token_bytes(32)))
        allowed, refusal, warning = lic.gate(self.home)
        self.assertTrue(allowed)
        self.assertIsNotNone(warning)
        self.assertIn("invalid", warning)
        self._seed_state(taste=25)
        allowed, refusal, warning = lic.gate(self.home)
        self.assertFalse(allowed)
        self.assertIn("Your first 25 runs are sealed", refusal)


@requires_issuer
class TestActivate(LicenseBase):
    def test_activate_then_run_seals_immediately(self):
        self._seed_state(taste=25)
        self._write("job.py", 'print("ok")\n')
        rc, out, err = self._run_cli(["run", "job.py", "--out", "nope.json"])
        self.assertEqual(rc, 2)
        path = self._write("license.json", json.dumps(mint("pro")))
        rc, out, err = self._run_cli(["activate", path])
        self.assertEqual(rc, 0, err)
        self.assertIn("plan pro", out)
        self.assertIn("5,000 sealed runs a month", out)
        rc, out, err = self._run_cli(["run", "job.py", "--out", "after.json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("after.json"))

    def test_activate_pasted_json(self):
        rc, out, err = self._run_cli(["activate", json.dumps(mint("starter"))])
        self.assertEqual(rc, 0, err)
        self.assertIn("plan starter", out)
        self.assertIn("500 sealed runs a month", out)

    def test_activate_refuses_forged_and_expired(self):
        import secrets

        forged = self._write("forged.json", json.dumps(mint("pro", seed=secrets.token_bytes(32))))
        rc, out, err = self._run_cli(["activate", forged])
        self.assertEqual(rc, 1)
        self.assertIn("invalid", err)
        self.assertFalse(os.path.exists(os.path.join(self.home, "license.json")))
        expired = self._write(
            "expired.json", json.dumps(mint("pro", expires=int(time.time()) - 60))
        )
        rc, out, err = self._run_cli(["activate", expired])
        self.assertEqual(rc, 1)
        self.assertIn("expired", err)


if __name__ == "__main__":
    unittest.main()
