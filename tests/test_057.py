"""0.5.7: the CLI verify verdict line prints the receipt's output_hash.

The verify path used to print a bare verdict, so a reader could not
pin the exact copy that was checked from the output alone. The
verdict line now carries the receipt's own output_hash (the
top-level AER-1 output commitment, verbatim) on the same line:

- the main verify verdict (PASS, and FAIL when a receipt parsed);
- the --core verdict (the core payload exposes the same field);
- the AUTHENTIC no-verdict verdict;
- verify-pack carries the pack's merkle_root the same way;
- a file that does not parse into a receipt has no hash, and its
  verdict prints alone.
"""
import contextlib
import copy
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


class HomeBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-057-home-")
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

    def _seal_to_file(self):
        ex = Sandbox.create(timeout=15).run_code("print('hello 0.5.7')")
        self.assertEqual(ex.exit_code, 0)
        fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-057-")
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


class TestVerifyPrintsOutputHash(HomeBase):
    def test_verify_pass_line_carries_the_receipts_own_output_hash(self):
        receipt, path = self._seal_to_file()
        rc, out = self._run_cli(["verify", path])
        self.assertEqual(rc, 0, out)
        lines = self._verdict_lines(out)
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("VERDICT: PASS"), lines)
        self.assertIn("output_hash=" + receipt["output_hash"], lines[0])

    def test_verify_fail_line_still_carries_the_parsed_receipts_hash(self):
        receipt, path = self._seal_to_file()
        tampered = copy.deepcopy(receipt)
        payload = json.loads(
            __import__("base64").b64decode(tampered["canonical_bytes"])
        )
        payload["outputs"]["stdout"] = "forged stdout\n"
        import base64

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

    def test_core_verdict_line_carries_output_hash(self):
        receipt, path = self._seal_to_file()
        rc, out = self._run_cli(["verify", path, "--core"])
        self.assertEqual(rc, 0, out)
        lines = self._verdict_lines(out)
        self.assertEqual(len(lines), 1, out)
        self.assertTrue(lines[0].startswith("VERDICT: PASS"), lines)
        self.assertIn("output_hash=" + receipt["output_hash"], lines[0])

    def test_unparseable_file_verdict_prints_no_hash(self):
        fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-057-bad-")
        with os.fdopen(fd, "w") as f:
            f.write("this is not json")
        self.addCleanup(os.unlink, path)
        rc, out = self._run_cli(["verify", path])
        self.assertEqual(rc, 1, out)
        lines = self._verdict_lines(out)
        self.assertEqual(lines, ["VERDICT: FAIL"], out)


if __name__ == "__main__":
    unittest.main()
