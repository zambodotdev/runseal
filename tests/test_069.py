"""0.6.9: verify-pack names its signer and takes a pin, plus the
small-print batch.

The pack gap (found by bi on Waystation, 2026-12-17): a pack
rebuilt under a fresh key with a rubber-stamped grade verified
VERDICT: PASS on 0.6.8, because verify-pack had no pin and
printed no signer line: the pack was internally consistent under
a key nobody had bound to an operator, and nothing on the verdict
said whose key it was. 0.6.9: verify_evidence_pack takes
pinned_pubkey (hex or did:key, the same pin runseal verify
takes); every receipt whose signer is not the pin fails by name.
The success lines carry the pack signer, the CLI prints a signer
line on every verdict, PASS or FAIL, and an unpinned PASS prints
the honesty note: authentic for the signer it carries, not bound
to a specific operator.

Small print riding along:
- F-RECEIPT-ID: the run success line and the NO VERDICT line
  carry the receipt id.
- F-WALL-WARNING: license.taste_remaining() backs a run note
  once 5 or fewer free sealed runs remain, so the taste wall
  never arrives unannounced.
- F-MANIFEST: a code or grader mismatch against a manifest that
  differs only by a trailing newline prints a COVERAGE FAILURE
  warning naming the exact byte, instead of the plain hash
  warning.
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
from runseal import license as lic, signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.evidence import pack_signers, verify_evidence_pack  # noqa: E402
from runseal.manifest import build_manifest  # noqa: E402
from runseal import Sandbox  # noqa: E402
from runseal.receipt import did_key_for  # noqa: E402


class TwoHomeBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self._prev_no_notes = os.environ.pop("RUNSEAL_NO_NOTES", None)
        self.home_a = tempfile.mkdtemp(prefix="runseal-069-home-a-")
        self.home_b = tempfile.mkdtemp(prefix="runseal-069-home-b-")
        self.work = tempfile.mkdtemp(prefix="runseal-069-work-")
        os.chdir(self.work)
        self.addCleanup(self._restore)

    def _restore(self):
        os.chdir(self._prev_cwd)
        for home in (self.home_a, self.home_b):
            try:
                signer.shutdown_signer(home)
            except Exception:
                pass
        if self._prev_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = self._prev_home
        if self._prev_no_notes is not None:
            os.environ["RUNSEAL_NO_NOTES"] = self._prev_no_notes

    def _use_home(self, home):
        os.environ["RUNSEAL_HOME"] = home

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(argv)
        return rc, out.getvalue() + err.getvalue()

    def _seal(self, code):
        ex = Sandbox.create(timeout=15).run_code(code)
        self.assertEqual(ex.exit_code, 0)
        return ex.receipt

    def _pack(self, home, tag, codes):
        self._use_home(home)
        paths = []
        for i, code in enumerate(codes):
            rcpt = self._seal(code)
            path = os.path.join(self.work, "%s-r%d.json" % (tag, i))
            with open(path, "w") as f:
                f.write(json.dumps(rcpt))
            paths.append(path)
        out = os.path.join(self.work, "%s-pack.json" % tag)
        rc, txt = self._run_cli(["evidence-pack"] + paths + ["--out", out])
        self.assertEqual(rc, 0, txt)
        with open(out) as f:
            return json.load(f), out


class TestPackSignerAndPin(TwoHomeBase):
    def test_foreign_pack_passes_unpinned_and_fails_under_pin(self):
        pack_a, _ = self._pack(self.home_a, "a", ["print('a0')", "print('a1')"])
        pack_b, pack_b_path = self._pack(self.home_b, "b", ["print('b0')", "print('b1')"])
        key_a = pack_signers(pack_a)[0]
        key_b = pack_signers(pack_b)[0]
        self.assertNotEqual(key_a, key_b)

        # Unpinned: the foreign pack verifies, and the verdict
        # names the signer it carries (bi's pack on 0.6.8 passed
        # with no signer named anywhere).
        ok, reasons = verify_evidence_pack(pack_b)
        self.assertTrue(ok, reasons)
        self.assertTrue(
            any(("pack signer: %s" % key_b) in r for r in reasons), reasons
        )

        # Pinned to the other operator's key: fails by name.
        ok, reasons = verify_evidence_pack(pack_b, pinned_pubkey=key_a)
        self.assertFalse(ok)
        self.assertTrue(
            any(
                "does not match pinned public key" in r and key_b in r and key_a in r
                for r in reasons
            ),
            reasons,
        )

        # Pinned to its own key, hex and did:key forms: passes,
        # with the pin-match line.
        for pin in (key_b, did_key_for(bytes.fromhex(key_b))):
            ok, reasons = verify_evidence_pack(pack_b, pinned_pubkey=pin)
            self.assertTrue(ok, reasons)
            self.assertTrue(
                any("matches the pinned public key" in r for r in reasons),
                reasons,
            )

        # CLI: unpinned PASS prints the signer line and the
        # honesty note; the foreign pin fails the verdict.
        rc, txt = self._run_cli(["verify-pack", pack_b_path])
        self.assertEqual(rc, 0, txt)
        self.assertIn("signer: %s" % key_b, txt)
        self.assertIn("VERDICT: PASS", txt)
        self.assertIn("no key was pinned", txt)

        rc, txt = self._run_cli(["verify-pack", pack_b_path, "--pubkey", key_a])
        self.assertEqual(rc, 1, txt)
        self.assertIn("VERDICT: FAIL", txt)
        self.assertIn("does not match pinned public key", txt)
        self.assertIn("signer: %s" % key_b, txt)

        rc, txt = self._run_cli(["verify-pack", pack_b_path, "--pubkey", key_b])
        self.assertEqual(rc, 0, txt)
        self.assertIn("VERDICT: PASS", txt)
        self.assertNotIn("no key was pinned", txt)


class TestReceiptIdLine(TwoHomeBase):
    def test_run_line_carries_receipt_id(self):
        self._use_home(self.home_a)
        job = os.path.join(self.work, "job.py")
        with open(job, "w") as f:
            f.write("print('job 0.6.9')\n")
        out_path = os.path.join(self.work, "r.json")
        rc, txt = self._run_cli(["run", job, "--out", out_path])
        self.assertEqual(rc, 0, txt)
        with open(out_path) as f:
            rid = json.load(f)["id"]
        self.assertIn("(receipt id %s, exit code 0)" % rid, txt)


class TestTasteWarning(TwoHomeBase):
    def _seed_state(self, home, taste):
        with open(os.path.join(home, "license-state.json"), "w") as f:
            json.dump({"taste_runs": taste, "months": {}}, f)

    def test_taste_remaining_counts_down(self):
        self._use_home(self.home_a)
        self.assertEqual(lic.taste_remaining(), lic.TASTE_RUNS)
        self._seed_state(self.home_a, 21)
        self.assertEqual(lic.taste_remaining(), 4)

    def test_run_note_names_remaining_at_five_or_fewer(self):
        self._use_home(self.home_a)
        self._seed_state(self.home_a, 20)
        job = os.path.join(self.work, "job.py")
        with open(job, "w") as f:
            f.write("print('taste')\n")
        rc, txt = self._run_cli(
            ["run", job, "--out", os.path.join(self.work, "r.json")]
        )
        self.assertEqual(rc, 0, txt)
        self.assertIn("note: 4 of your 25 free sealed runs remain", txt)

    def test_run_note_silent_while_taste_is_plentiful(self):
        self._use_home(self.home_a)
        self._seed_state(self.home_a, 10)
        job = os.path.join(self.work, "job.py")
        with open(job, "w") as f:
            f.write("print('taste')\n")
        rc, txt = self._run_cli(
            ["run", job, "--out", os.path.join(self.work, "r.json")]
        )
        self.assertEqual(rc, 0, txt)
        self.assertNotIn("free sealed runs remain", txt)


class TestManifestNewlineWarning(TwoHomeBase):
    def test_trailing_newline_mismatch_names_the_byte(self):
        self._use_home(self.home_a)
        manifest = build_manifest([{"code": "print('task zero')"}])
        mpath = os.path.join(self.work, "m.json")
        with open(mpath, "w") as f:
            json.dump(manifest, f)
        # The same code from a file, with the editor's trailing
        # newline: different bytes, different hash.
        job = os.path.join(self.work, "task0.py")
        with open(job, "w") as f:
            f.write("print('task zero')\n")
        rc, txt = self._run_cli(
            ["run", job, "--manifest", mpath, "--task", "0",
             "--out", os.path.join(self.work, "r.json")]
        )
        self.assertEqual(rc, 0, txt)
        self.assertIn("COVERAGE FAILURE", txt)
        self.assertIn("trailing newline", txt)

        # The exact pre-registered bytes: no coverage warning.
        with open(job, "w") as f:
            f.write("print('task zero')")
        rc, txt = self._run_cli(
            ["run", job, "--manifest", mpath, "--task", "0",
             "--out", os.path.join(self.work, "r2.json")]
        )
        self.assertEqual(rc, 0, txt)
        self.assertNotIn("COVERAGE FAILURE", txt)


class TestVersion(unittest.TestCase):
    def test_version_is_069(self):
        self.assertEqual(runseal.__version__, _declared_version())


if __name__ == "__main__":
    unittest.main()
