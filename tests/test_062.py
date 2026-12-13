"""0.6.2: one artifact provisioning, and the legal block facts.

The bulk verify enrollment token rides inside the license file:
it is provisioned when the license is minted and carried as an
optional signed field, so it cannot be swapped without breaking
the signature. `runseal activate` installs the license and the
token together (the token lands at $RUNSEAL_HOME/bulk-token,
0600), and its output states the plan, the run allowance, and
that bulk verify is active at the plan cap with the endpoint.
Licenses without the field (every license issued before 0.6.2)
stay valid and activate exactly as before.
"""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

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

TOKEN_A = "a" * 64
TOKEN_B = "b" * 64


def mint(plan, bulk_token=None, expires=None, seed=None):
    doc = {
        "plan": plan,
        "monthly_allowance": lic.PLAN_ALLOWANCES[plan],
        "expires": expires if expires is not None else int(time.time()) + 30 * 86400,
    }
    if bulk_token is not None:
        doc["bulk_token"] = bulk_token
    if seed is None:
        seed = bytes.fromhex(ISSUER["seed_hex"])
        pk = bytes.fromhex(ISSUER["public_key_hex"])
    else:
        pk = ed25519.publickey(seed)
    doc["signature"] = ed25519.signature(lic.canonical_license_bytes(doc), seed, pk).hex()
    return doc


class BulkBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self.home = tempfile.mkdtemp(prefix="runseal-062-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-062-work-")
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


@requires_issuer
class TestBulkTokenField(BulkBase):
    def test_license_with_bulk_token_verifies(self):
        status, detail = lic.check_license(mint("pro", bulk_token=TOKEN_A))
        self.assertEqual(status, "ok", detail)

    def test_swapped_bulk_token_breaks_signature(self):
        doc = mint("pro", bulk_token=TOKEN_A)
        doc["bulk_token"] = TOKEN_B
        status, detail = lic.check_license(doc)
        self.assertEqual(status, "invalid")
        # Adding a token to a license minted without one also breaks it.
        doc2 = mint("pro")
        doc2["bulk_token"] = TOKEN_A
        status, detail = lic.check_license(doc2)
        self.assertEqual(status, "invalid")
        # And stripping the token from a with-token license breaks it.
        doc3 = mint("pro", bulk_token=TOKEN_A)
        del doc3["bulk_token"]
        status, detail = lic.check_license(doc3)
        self.assertEqual(status, "invalid")

    def test_old_license_without_field_still_verifies(self):
        status, detail = lic.check_license(mint("starter"))
        self.assertEqual(status, "ok", detail)
        # Canonical bytes for a field-less license are unchanged.
        doc = mint("eval")
        payload = {
            k: doc[k] for k in ("plan", "monthly_allowance", "expires")
        }
        self.assertEqual(
            lic.canonical_license_bytes(doc),
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(),
        )

    def test_malformed_bulk_token_is_invalid(self):
        doc = mint("pro", bulk_token=TOKEN_A)
        doc["bulk_token"] = 12345
        # Recompute nothing: the field shape check fires before the
        # signature check would matter, and either way it is invalid.
        status, detail = lic.check_license(doc)
        self.assertEqual(status, "invalid")
        doc2 = mint("pro", bulk_token="short")
        status, detail = lic.check_license(doc2)
        self.assertEqual(status, "invalid")

    def test_forged_with_token_license_refused(self):
        import secrets

        forged = mint("eval", bulk_token=TOKEN_A, seed=secrets.token_bytes(32))
        status, detail = lic.check_license(forged)
        self.assertEqual(status, "invalid")


@requires_issuer
class TestActivateBulk(BulkBase):
    def test_activate_installs_token_and_states_bulk(self):
        path = self._write("license.json", json.dumps(mint("pro", bulk_token=TOKEN_A)))
        rc, out, err = self._run_cli(["activate", path])
        self.assertEqual(rc, 0, err)
        self.assertIn("plan pro", out)
        self.assertIn("5,000 sealed runs a month", out)
        self.assertIn("bulk verify is active at the pro cap", out)
        self.assertIn("500 receipts per call", out)
        self.assertIn(lic.BULK_VERIFY_URL, out)
        token_path = os.path.join(self.home, "bulk-token")
        self.assertTrue(os.path.exists(token_path))
        with open(token_path) as f:
            self.assertEqual(f.read().strip(), TOKEN_A)
        self.assertEqual(stat.S_IMODE(os.stat(token_path).st_mode), 0o600)
        self.assertEqual(lic.load_bulk_token(self.home), TOKEN_A)

    def test_activate_without_token_installs_no_bulk_file(self):
        path = self._write("license.json", json.dumps(mint("starter")))
        rc, out, err = self._run_cli(["activate", path])
        self.assertEqual(rc, 0, err)
        self.assertIn("plan starter", out)
        self.assertNotIn("bulk verify is active", out)
        self.assertFalse(os.path.exists(os.path.join(self.home, "bulk-token")))
        self.assertIsNone(lic.load_bulk_token(self.home))

    def test_activate_then_run_seals_with_token_license(self):
        with open(os.path.join(self.home, "license-state.json"), "w") as f:
            json.dump({"taste_runs": 25, "months": {}}, f)
        self._write("job.py", 'print("ok")\n')
        path = self._write("license.json", json.dumps(mint("pro", bulk_token=TOKEN_A)))
        rc, out, err = self._run_cli(["activate", path])
        self.assertEqual(rc, 0, err)
        rc, out, err = self._run_cli(["run", "job.py", "--out", "after.json"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("after.json"))

    def test_caps_match_the_live_service(self):
        self.assertEqual(
            lic.BULK_CAPS, {"starter": 25, "pro": 500, "eval": 10000}
        )
        self.assertEqual(
            lic.BULK_VERIFY_URL,
            "https://runseal-bulkverify.rambo-ops.workers.dev/verify-bulk",
        )


if __name__ == "__main__":
    unittest.main()
