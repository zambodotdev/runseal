"""0.5.8: three closes.

1. The verify verdict line also prints read_sha256, the sha256 of
   the exact file bytes the checker read, alongside output_hash.
   output_hash commits to the sealed payload; read_sha256 commits
   to the copy actually read. Reformatting the file (whitespace,
   key order) leaves the verdict and output_hash standing while
   read_sha256 changes: the two hashes bind different things, and
   both are on the line.

2. MANIFEST.in grafts examples/, so the sdist carries the example
   fixtures the suite reads (tests/test_050.py runs the redteam
   demo out of examples/redteam; from the 0.5.7 sdist that one
   test errored on the missing directory).

3. evidence-pack against a transparency log whose chain is broken
   names the broken entry (index and receipt id) and the remedy,
   instead of refusing with a message that blamed the receipt.
   Reproduced against a deliberately broken log in a scratch home
   before the fix: "refusing to pack a receipt that does not
   verify: FAIL: transparency chain broken at index 1".
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import signer  # noqa: E402
from runseal import Sandbox  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402


def _read_sha256_of(path):
    with open(path, "rb") as f:
        return "sha256:" + hashlib.sha256(f.read()).hexdigest()


class HomeBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-058-home-")
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = self.home
        self.addCleanup(self._restore)

    def _restore(self):
        try:
            signer.shutdown_signer(self.home)
        except Exception:
            pass
        if self._prev_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = self._prev_home

    def _seal_to_file(self, code="print('hello 0.5.8')"):
        ex = Sandbox.create(timeout=15).run_code(code)
        self.assertEqual(ex.exit_code, 0)
        fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-058-")
        with os.fdopen(fd, "w") as f:
            f.write(ex.receipt_json())
        self.addCleanup(os.unlink, path)
        return ex.receipt, path

    def _run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(argv)
        return rc, buf.getvalue()

    def _verdict_lines(self, out):
        return [ln for ln in out.splitlines() if ln.startswith("VERDICT:")]


class TestVerifyPrintsReadDigest(HomeBase):
    def test_pass_line_carries_output_hash_and_read_digest(self):
        receipt, path = self._seal_to_file()
        rc, out = self._run_cli(["verify", path])
        self.assertEqual(rc, 0, out)
        lines = self._verdict_lines(out)
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("VERDICT: PASS"), lines)
        self.assertIn("output_hash=" + receipt["output_hash"], lines[0])
        self.assertIn("read_sha256=" + _read_sha256_of(path), lines[0])

    def test_reformat_changes_read_digest_not_output_hash(self):
        receipt, path = self._seal_to_file()
        before = _read_sha256_of(path)
        with open(path) as f:
            parsed = json.load(f)
        with open(path, "w") as f:
            json.dump(parsed, f, indent=3, sort_keys=True)
        after = _read_sha256_of(path)
        self.assertNotEqual(before, after)
        rc, out = self._run_cli(["verify", path])
        self.assertEqual(rc, 0, out)
        lines = self._verdict_lines(out)
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("VERDICT: PASS"), lines)
        self.assertIn("output_hash=" + receipt["output_hash"], lines[0])
        self.assertIn("read_sha256=" + after, lines[0])
        self.assertNotIn("read_sha256=" + before, lines[0])

    def test_core_line_carries_both_hashes(self):
        receipt, path = self._seal_to_file()
        rc, out = self._run_cli(["verify", path, "--core"])
        self.assertEqual(rc, 0, out)
        lines = self._verdict_lines(out)
        self.assertEqual(len(lines), 1, out)
        self.assertIn("output_hash=" + receipt["output_hash"], lines[0])
        self.assertIn("read_sha256=" + _read_sha256_of(path), lines[0])

    def test_fail_line_carries_both_hashes(self):
        receipt, path = self._seal_to_file()
        import base64

        tampered = copy.deepcopy(receipt)
        payload = json.loads(base64.b64decode(tampered["canonical_bytes"]))
        payload["outputs"]["stdout"] = "forged stdout\n"
        tampered["canonical_bytes"] = base64.b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        ).decode()
        with open(path, "w") as f:
            json.dump(tampered, f)
        rc, out = self._run_cli(["verify", path])
        self.assertEqual(rc, 1, out)
        lines = self._verdict_lines(out)
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("VERDICT: FAIL"), lines)
        self.assertIn("output_hash=" + tampered["output_hash"], lines[0])
        self.assertIn("read_sha256=" + _read_sha256_of(path), lines[0])


class TestSdistCarriesExamples(unittest.TestCase):
    def test_manifest_grafts_examples(self):
        with open(os.path.join(ROOT, "MANIFEST.in")) as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        self.assertTrue(
            any(
                ln == "graft examples" or ln.startswith("recursive-include examples")
                for ln in lines
            ),
            "MANIFEST.in must graft examples/ into the sdist: %r" % lines,
        )

    def test_redteam_fixture_files_exist(self):
        for name in ("weak_grader.py", "strong_grader.py", "reference_solution.py"):
            p = os.path.join(ROOT, "examples", "redteam", name)
            self.assertTrue(os.path.isfile(p), p)


class TestBrokenLogPackError(HomeBase):
    def _log_entries(self):
        log = os.path.join(self.home, "transparency.jsonl")
        with open(log) as f:
            return log, [json.loads(ln) for ln in f if ln.strip()]

    def test_intact_log_packs(self):
        _r1, p1 = self._seal_to_file("print('one')")
        _r2, p2 = self._seal_to_file("print('two')")
        out = os.path.join(self.home, "pack.json")
        rc, txt = self._run_cli(["evidence-pack", p1, p2, "--out", out])
        self.assertEqual(rc, 0, txt)
        self.assertTrue(os.path.isfile(out))

    def test_broken_log_error_names_entry_and_remedy(self):
        _r1, p1 = self._seal_to_file("print('one')")
        _r2, p2 = self._seal_to_file("print('two')")
        log, entries = self._log_entries()
        self.assertGreaterEqual(len(entries), 2)
        victim = entries[1]
        rid = victim["receipt_id"]
        orig = victim["entry_hash"]
        victim["entry_hash"] = ("0" if orig[0] != "0" else "1") + orig[1:]
        with open(log, "w") as f:
            for e in entries:
                f.write(json.dumps(e, sort_keys=True) + "\n")
        out = os.path.join(self.home, "pack.json")
        rc, txt = self._run_cli(["evidence-pack", p1, p2, "--out", out])
        self.assertEqual(rc, 1, txt)
        self.assertIn("transparency log chain is broken at index 1", txt)
        self.assertIn(rid, txt)
        self.assertIn("fresh RUNSEAL_HOME", txt)
        self.assertIn("cannot be repaired in place", txt)
        self.assertNotIn("refusing to pack a receipt that does not verify", txt)
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
