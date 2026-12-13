"""AER-1 conformance regression tests (runsealtech 0.3.0).

Runseal receipts are AER-1 receipts (draft-zambo-aer1-26). These
tests prove it against Brennan Zambo's own reference material, not
just against Runseal's own verifier:

- the standalone reference verifier (~/workspace/aer1-verify/
  aer1_verify.py) must PASS a Runseal-minted receipt;
- the reference corpus runner's own check functions
  (~/workspace/gitlab-zambo/aer-1/conformance.py: check,
  check_version_and_binding, check_reference_profile) must report
  zero failures on it;
- the receipt must carry the Section 3.1 metadata_hash and the
  Section 3.3 input_hash, both recomputed here from the spec text;
- the Ed25519 signature must verify under the AER-1 signature
  profile's algorithm (signature over the raw canonical bytes);
- a pre-AER-1 receipt (the retired 0.2.x in-toto/DSSE envelope)
  must FAIL with the plain explanation, never a traceback and
  never a PASS.

The reference-material tests skip when the materials are not on
this machine (they live outside the package); everything else runs
anywhere.
"""
import base64
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-aer1-home-")

from runseal import Sandbox, verify_receipt  # noqa: E402
from runseal.canonical import canonical_bytes  # noqa: E402

AER1_VERIFY = os.path.expanduser("~/workspace/aer1-verify/aer1_verify.py")
AER1_REPO = os.path.expanduser("~/workspace/gitlab-zambo/aer-1")


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _mint():
    sbx = Sandbox.create()
    return sbx.run_code("print(6 * 7)", inputs={"q": "aer1"})


class _MeteredBase(unittest.TestCase):
    """Sealing is metered since 0.6.3: the taste counter lives in
    the ambient home's license-state.json and every library seal
    counts. These tests seal as the behavior under test, not as
    customers, so each test starts from a fresh taste counter;
    the home, its signer and its logs are untouched."""

    def setUp(self):
        super().setUp()
        home = os.environ.get("RUNSEAL_HOME")
        if home:
            try:
                with open(os.path.join(home, "license-state.json"), "w") as f:
                    json.dump({"taste_runs": 0, "months": {}}, f)
            except OSError:
                pass


class TestAER1Shape(_MeteredBase):
    def test_core_members_and_binding(self):
        ex = _mint()
        r = ex.receipt
        for member in (
            "id",
            "receipt_schema_version",
            "created_at",
            "tool",
            "provenance_class",
            "canonical_bytes",
            "output_hash",
            "metadata_hash",
            "input_hash",
            "verification_status",
        ):
            self.assertIn(member, r)
        self.assertEqual(r["receipt_schema_version"], "0.4")
        self.assertEqual(r["provenance_class"], "EXECUTED BY RUNSEAL")
        self.assertEqual(r["tool"]["name"], "runseal")
        self.assertEqual(r["verification_status"], "verified")
        raw = base64.b64decode(r["canonical_bytes"])
        self.assertEqual("sha256:" + hashlib.sha256(raw).hexdigest(), r["output_hash"])
        self.assertEqual(len(raw), r["canonical_byte_length"])
        inner = json.loads(raw)
        self.assertEqual(inner["receipt_schema_version"], "0.4")
        self.assertEqual(
            inner["issuer_claims"]["provenance_class"], "EXECUTED BY RUNSEAL"
        )
        self.assertEqual(inner["tool"], "runseal")
        self.assertIn("runseal", inner)
        # Section 3.3 layout: sha256 of the canonical JSON of the
        # recorded inputs member.
        blob = json.dumps(inner["inputs"], sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual("sha256:" + hashlib.sha256(blob).hexdigest(), r["input_hash"])
        # Section 3.1 metadata block.
        block = {
            "created_at": r["created_at"],
            "id": r["id"],
            "output_hash": r["output_hash"],
            "provenance_class": r["provenance_class"],
            "receipt_schema_version": r["receipt_schema_version"],
            "tool": {
                "name": r["tool"]["name"],
                "scope": r["tool"]["scope"],
                "version": r["tool"]["version"],
            },
        }
        blob = json.dumps(block, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual("sha256:" + hashlib.sha256(blob).hexdigest(), r["metadata_hash"])
        ok, reasons = verify_receipt(r)
        self.assertTrue(ok, reasons)

    def test_signature_profile(self):
        from runseal import ed25519

        ex = _mint()
        r = ex.receipt
        raw = base64.b64decode(r["canonical_bytes"])
        self.assertEqual(len(r["signatures"]), 1)
        entry = r["signatures"][0]
        self.assertEqual(set(entry), {"algorithm", "public_key", "signature"})
        self.assertEqual(entry["algorithm"], "Ed25519")
        pk = base64.b64decode(entry["public_key"])
        sig = base64.b64decode(entry["signature"])
        self.assertEqual(len(pk), 32)
        self.assertEqual(len(sig), 64)
        self.assertTrue(ed25519.checkvalid(sig, raw, pk))
        self.assertFalse(ed25519.checkvalid(sig, raw + b"x", pk))

    def test_old_envelope_fails_with_plain_explanation(self):
        old = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(canonical_bytes({"_type": "x"})).decode(),
            "signatures": [{"keyid": "00" * 32, "sig": base64.b64encode(b"x" * 64).decode()}],
        }
        ok, reasons = verify_receipt(old)
        self.assertFalse(ok)
        self.assertTrue(any("pre-AER-1" in r for r in reasons), reasons)


@unittest.skipUnless(os.path.exists(AER1_VERIFY), "AER-1 reference verifier not on this machine")
class TestReferenceVerifier(_MeteredBase):
    def test_aer1_verify_passes_a_runseal_receipt(self):
        mod = _load_module("aer1_verify_ref", AER1_VERIFY)
        ex = _mint()
        passed, checks = mod.verify(ex.receipt)
        failed = [c for c in checks if not c["ok"]]
        self.assertTrue(passed, failed)

    def test_aer1_verify_passes_a_sealed_eval_receipt(self):
        mod = _load_module("aer1_verify_ref2", AER1_VERIFY)
        sbx = Sandbox.create()
        ex = sbx.run_eval(
            "open('answer.txt', 'w').write('42')",
            "print('score:', 1.0 if open('outputs/answer.txt').read() == '42' else 0.0)",
        )
        passed, checks = mod.verify(ex.receipt)
        failed = [c for c in checks if not c["ok"]]
        self.assertTrue(passed, failed)


@unittest.skipUnless(
    os.path.exists(os.path.join(AER1_REPO, "conformance.py")),
    "AER-1 spec repo not on this machine",
)
class TestReferenceConformance(_MeteredBase):
    def test_conformance_check_functions_report_zero_failures(self):
        mod = _load_module("aer1_conformance_ref", os.path.join(AER1_REPO, "conformance.py"))
        ex = _mint()
        self.assertEqual(mod.check(ex.receipt), [])
        is_legacy, failures = mod.check_version_and_binding(ex.receipt)
        self.assertFalse(is_legacy)
        self.assertEqual(failures, [])
        self.assertEqual(mod.check_reference_profile(ex.receipt), [])

    def test_full_corpus_agreement(self):
        """The 126-vector evaluated corpus, run in this suite: every
        test-vector the reference runner accepts, Runseal's AER-1
        core accepts; every one it rejects, the core rejects. The
        invalid-profile and anchored directories test optional
        profiles (strict id tier, anchor proofs) that the core layer
        does not adjudicate; they are counted and named, not run."""
        mod = _load_module("aer1_conformance_ref2", os.path.join(AER1_REPO, "conformance.py"))
        from runseal.aer1 import verify_aer1_core

        vec_root = os.path.join(AER1_REPO, "test-vectors")
        counts = {}
        disagreements = []
        for tier in ("valid", "invalid"):
            d = os.path.join(vec_root, tier)
            for name in sorted(os.listdir(d)):
                if not name.endswith(".json"):
                    continue
                with open(os.path.join(d, name)) as f:
                    doc = json.load(f)
                receipt = doc.get("receipt", doc) if isinstance(doc, dict) else doc
                ref_fails = mod.check(receipt)
                _legacy, bind_fails = mod.check_version_and_binding(receipt)
                ref_ok = not ref_fails and not bind_fails
                core_ok, core_reasons, _raw, _payload = verify_aer1_core(receipt)
                counts[tier] = counts.get(tier, 0) + 1
                if ref_ok != core_ok:
                    disagreements.append(
                        "%s/%s: reference %s, runseal core %s (%s)"
                        % (tier, name, "PASS" if ref_ok else "FAIL",
                           "PASS" if core_ok else "FAIL", core_reasons)
                    )
        # The directories hold 13 valid and 32 invalid vectors at
        # kit 1.5.7 (the evening-verifier subset is 10 and 30 of
        # them); every file present is adjudicated.
        self.assertEqual(counts.get("valid"), 13, counts)
        self.assertEqual(counts.get("invalid"), 32, counts)
        self.assertEqual(disagreements, [])
        # The full reference run (all 126 vectors incl. workflow and
        # anchored profiles) must still print CONFORMANCE OK.
        import subprocess
        import sys as _sys

        proc = subprocess.run(
            [_sys.executable, "conformance.py"],
            cwd=AER1_REPO, capture_output=True, text=True, timeout=900,
        )
        self.assertIn("CONFORMANCE OK: 126 vectors", proc.stdout, proc.stdout[-500:] + proc.stderr[-500:])


class TestSignerDID(_MeteredBase):
    def test_receipt_carries_signer_did_key(self):
        from runseal.receipt import did_key_for, pubkey_from_did_key

        ex = _mint()
        inner = json.loads(base64.b64decode(ex.receipt["canonical_bytes"]))
        signer = inner["runseal"]["signer"]
        pk = base64.b64decode(ex.receipt["signatures"][0]["public_key"])
        self.assertEqual(signer["public_key_hex"], pk.hex())
        self.assertEqual(signer["did"], did_key_for(pk))
        self.assertTrue(signer["did"].startswith("did:key:z6Mk"))
        self.assertEqual(pubkey_from_did_key(signer["did"]), pk)
        # Pinning by DID verifies; pinning by a different DID fails.
        ok, _ = verify_receipt(ex.receipt, pinned_pubkey=signer["did"])
        self.assertTrue(ok)
        other = did_key_for(bytes([7]) * 32)
        ok, _ = verify_receipt(ex.receipt, pinned_pubkey=other)
        self.assertFalse(ok)


class TestSignedCheckpoints(unittest.TestCase):
    def setUp(self):
        # A fresh signer home: the checkpoint interval is read by
        # the signer daemon at seal time, so the daemon for this
        # home must start with the knob set.
        self._old_home = os.environ.get("RUNSEAL_HOME")
        self._old_every = os.environ.get("RUNSEAL_CHECKPOINT_EVERY")
        os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-ckpt-home-")
        os.environ["RUNSEAL_CHECKPOINT_EVERY"] = "3"

    def tearDown(self):
        from runseal.signer import shutdown_signer

        shutdown_signer(os.environ["RUNSEAL_HOME"])
        if self._old_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = self._old_home
        if self._old_every is None:
            os.environ.pop("RUNSEAL_CHECKPOINT_EVERY", None)
        else:
            os.environ["RUNSEAL_CHECKPOINT_EVERY"] = self._old_every

    def test_chain_verifies_from_checkpoint(self):
        import runseal.receipt as receipt_mod
        from runseal.receipt import TransparencyLog

        sbx = Sandbox.create()
        last = None
        for i in range(7):
            last = sbx.run_code("print(%d)" % i)
        log = TransparencyLog()
        entries = log.entries()
        checkpoints = log.checkpoints()
        self.assertGreaterEqual(len(entries), 7)
        self.assertGreaterEqual(len(checkpoints), 2)  # at index 2 and 5
        ok, reasons = verify_receipt(
            last.receipt, log_entries=entries, checkpoints=checkpoints
        )
        self.assertTrue(ok, reasons)
        self.assertTrue(any("signed checkpoint" in r for r in reasons), reasons)
        # A forged checkpoint must fail the verification.
        forged = [dict(c) for c in checkpoints]
        forged[-1]["entry_hash"] = "0" * 64
        ok, _ = verify_receipt(last.receipt, log_entries=entries, checkpoints=forged)
        self.assertFalse(ok)
        self.assertIsNotNone(receipt_mod)


class TestCoreCLI(unittest.TestCase):
    def test_core_mode_verifies_a_generic_aer1_receipt(self):
        import contextlib
        import io

        from runseal.cli import main as cli_main

        # A reference corpus vector: a genuine AER-1 receipt that is
        # NOT a Runseal receipt. --core must pass it; the full
        # Runseal verify must refuse it (no Runseal run record).
        path = os.path.join(AER1_REPO, "test-vectors", "valid", "real-04.json")
        if not os.path.exists(path):
            self.skipTest("reference vectors not on this machine")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(["verify", path, "--core"])
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("AER-1 core verified", buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(["verify", path])
        self.assertEqual(rc, 1, buf.getvalue())


def tearDownModule():
    from runseal.signer import shutdown_signer

    shutdown_signer()


if __name__ == "__main__":
    unittest.main(verbosity=2)
