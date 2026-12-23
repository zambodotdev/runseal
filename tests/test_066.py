"""0.6.6: the instant claim release.

The license claim stops being an email. Two changes carry it:

1. A second trusted issuer key. The claim service
   (runseal-claim.rambozambo.workers.dev) mints with its own
   claim mint key, whose private half lives only as a secret on
   that service; the primary issuer key stays offline in the
   mint tool. check_license accepts a signature from either
   trusted key and from no other. A claim-key license is bound
   by the same rules as a primary-key one: the plan allowance
   must match the plan, the bulk token is covered by the
   signature, and expiry is enforced.

2. The refusal screens point at the claim page
   (https://runseal.tech/claim), where the buyer enters the
   plan, the email they paid with and the transaction ID on
   their PayPal receipt and downloads the license in the same
   visit. The support email survives only as the fallback when
   the page cannot complete a claim. No mailto claim link
   remains in either refusal message.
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
from runseal import ed25519, license as lic  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402

_LICENSE_DIR = os.path.join(
    os.path.dirname(ROOT), "hidden_files", "license"
)
ISSUER_PATH = os.path.join(_LICENSE_DIR, "issuer-private.json")
CLAIM_PATH = os.path.join(_LICENSE_DIR, "claim-mint-private.json")


def _load(path):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


ISSUER = _load(ISSUER_PATH)
CLAIM = _load(CLAIM_PATH)

requires_issuer = unittest.skipUnless(ISSUER, "issuer key not available")
requires_claim = unittest.skipUnless(CLAIM, "claim mint key not available")


def mint(plan, seed, expires=None, bulk_token=None, allowance="canon"):
    doc = {
        "plan": plan,
        "monthly_allowance": (
            lic.PLAN_ALLOWANCES[plan] if allowance == "canon" else allowance
        ),
        "expires": (
            expires if expires is not None else int(time.time()) + 30 * 86400
        ),
    }
    if bulk_token is not None:
        doc["bulk_token"] = bulk_token
    pk = ed25519.publickey(seed)
    doc["signature"] = ed25519.signature(
        lic.canonical_license_bytes(doc), seed, pk
    ).hex()
    return doc


class TestVersion066(unittest.TestCase):
    def test_version_is_066(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestClaimKeyTrust(unittest.TestCase):
    @requires_claim
    def test_claim_key_license_verifies(self):
        seed = bytes.fromhex(CLAIM["seed_hex"])
        doc = mint("pro", seed)
        status, _detail = lic.check_license(doc)
        self.assertEqual(status, "ok")

    @requires_issuer
    def test_primary_key_license_still_verifies(self):
        seed = bytes.fromhex(ISSUER["seed_hex"])
        doc = mint("pro", seed)
        status, _detail = lic.check_license(doc)
        self.assertEqual(status, "ok")

    def test_untrusted_key_license_is_invalid(self):
        seed = bytes(range(32))
        doc = mint("pro", seed)
        status, detail = lic.check_license(doc)
        self.assertEqual(status, "invalid")
        self.assertIn("signature does not verify", detail)

    @requires_claim
    def test_claim_key_swapped_bulk_token_is_invalid(self):
        seed = bytes.fromhex(CLAIM["seed_hex"])
        doc = mint("pro", seed, bulk_token="a" * 64)
        doc["bulk_token"] = "b" * 64
        status, _detail = lic.check_license(doc)
        self.assertEqual(status, "invalid")

    @requires_claim
    def test_claim_key_wrong_allowance_is_invalid(self):
        seed = bytes.fromhex(CLAIM["seed_hex"])
        doc = mint("pro", seed, allowance=500)
        status, detail = lic.check_license(doc)
        self.assertEqual(status, "invalid")
        self.assertIn("does not match", detail)

    @requires_claim
    def test_claim_key_expired_is_expired(self):
        seed = bytes.fromhex(CLAIM["seed_hex"])
        doc = mint("starter", seed, expires=int(time.time()) - 60)
        status, _detail = lic.check_license(doc)
        self.assertEqual(status, "expired")

    @requires_claim
    def test_claim_key_license_opens_the_gate(self):
        seed = bytes.fromhex(CLAIM["seed_hex"])
        home = tempfile.mkdtemp(prefix="runseal-066-home-")
        doc = mint("pro", seed, bulk_token="c" * 64)
        with open(os.path.join(home, "license.json"), "w") as f:
            json.dump(doc, f)
        allowed, message, warning = lic.gate(home)
        self.assertTrue(allowed)
        self.assertIsNone(message)
        status, loaded, _detail = lic.load_license(home)
        self.assertEqual(status, "ok")
        self.assertEqual(loaded["bulk_token"], "c" * 64)


class TestClaimWording(unittest.TestCase):
    def test_claim_url_constant(self):
        self.assertEqual(lic.CLAIM_URL, "https://runseal.tech/claim")

    def test_taste_message_points_at_claim_page(self):
        msg = lic.taste_message()
        self.assertIn("https://runseal.tech/claim", msg)
        self.assertNotIn("mailto:", msg)
        self.assertIn("downloads on the", msg)
        # The support email survives only as the fallback.
        self.assertIn("If the claim page cannot complete your claim", msg)
        self.assertIn("rambozambo@muse.ai", msg)

    def test_monthly_message_points_at_claim_page(self):
        msg = lic.monthly_message("pro", 5000, "2026-12")
        self.assertIn("https://runseal.tech/claim", msg)
        self.assertNotIn("mailto:", msg)
        self.assertIn("If the claim page cannot complete your claim", msg)


if __name__ == "__main__":
    unittest.main()
