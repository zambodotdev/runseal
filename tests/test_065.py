"""0.6.5: the no-brainer value release.

1. Every seal keeps a copy of its receipt in the install's own
   store ($RUNSEAL_HOME/receipts), so the install can report on
   its own runs without depending on wherever --out files landed.

2. `runseal report` renders those stored receipts as one
   self-contained HTML page: every run listed with its time, its
   command and a verdict recomputed at generation time. A stored
   receipt whose bytes were edited after sealing shows FAIL on
   the page, with the failed check named in its verify detail.

3. The taste refusal at the wall makes the value plain in the
   user's own numbers, and names the two doors in order: the
   watched-record trial first (72 hours, first 25 receipts, no
   card), then a plan, ending with the pricing link.

4. --version prints 0.6.5.
"""
import base64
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
from runseal import Sandbox, license as lic, signer  # noqa: E402
from runseal.canonical import canonical_bytes  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.receipt import receipts_dir, store_receipt_copy  # noqa: E402
from runseal.report import PRICING_URL, collect_rows, render_report  # noqa: E402


class HomeBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self.home = tempfile.mkdtemp(prefix="runseal-065-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-065-work-")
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

    def _seed_state(self, taste=0, months=None):
        with open(os.path.join(self.home, "license-state.json"), "w") as f:
            json.dump({"taste_runs": taste, "months": months or {}}, f)

    def _seal(self, code='print("walk")'):
        return Sandbox.create().run_code(code)


class TestVersion(unittest.TestCase):
    def test_version_is_065(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestStoredCopies(HomeBase):
    def test_seal_stores_a_copy(self):
        ex = self._seal()
        path = os.path.join(receipts_dir(), ex.receipt["id"] + ".json")
        self.assertTrue(os.path.exists(path))
        with open(path) as f:
            stored = json.load(f)
        self.assertEqual(stored["id"], ex.receipt["id"])
        self.assertEqual(stored["output_hash"], ex.receipt["output_hash"])

    def test_store_copy_never_raises(self):
        # A receipt with no id cannot be filed; the copy step must
        # swallow that and return None, never break the seal.
        self.assertIsNone(store_receipt_copy({}))


class TestReport(HomeBase):
    def test_report_counts_and_verdicts(self):
        for i in range(3):
            self._seal('print("run %d")' % i)
        rows, log_count = collect_rows()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["ok"] for r in rows))
        self.assertEqual(log_count, 3)
        page = render_report(rows, log_count, generated="2026-12-15 00:00 UTC")
        self.assertIn("3 sealed runs", page)
        self.assertIn("3 verify", page)
        self.assertIn("0 fail", page)
        self.assertIn("snapshot you generated", page)
        self.assertIn("72 hours", page)
        self.assertIn(PRICING_URL, page)
        self.assertNotIn("free forever", page.lower())
        self.assertNotIn("—", page)
        self.assertNotIn("–", page)

    def test_report_recomputed_fail_on_tampered_stored_receipt(self):
        ex = self._seal('print("genuine")')
        self._seal('print("other")')
        path = os.path.join(receipts_dir(), ex.receipt["id"] + ".json")
        with open(path) as f:
            stored = json.load(f)
        payload = json.loads(base64.b64decode(stored["canonical_bytes"]))
        payload["outputs"]["stdout"] = "edited after sealing\n"
        stored["canonical_bytes"] = base64.b64encode(canonical_bytes(payload)).decode()
        with open(path, "w") as f:
            json.dump(stored, f)
        rows, _ = collect_rows()
        by_id = {r["id"]: r for r in rows}
        self.assertFalse(by_id[ex.receipt["id"]]["ok"])
        reasons = " ".join(by_id[ex.receipt["id"]]["reasons"])
        self.assertTrue(
            "stdout_sha256" in reasons or "signature" in reasons.lower(),
            reasons,
        )
        page = render_report(rows, len(rows), generated="2026-12-15 00:00 UTC")
        self.assertIn("1 fails", page)
        self.assertIn("FAIL", page)

    def test_report_cli_exit_codes(self):
        with open("prog.py", "w") as f:
            f.write('print("cli walk")\n')
        rc, _out, _err = self._run_cli(["run", "prog.py", "--out", "r1.json"])
        self.assertEqual(rc, 0)
        rc, _out, err = self._run_cli(["report", "--out", "rep.html"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists("rep.html"))
        # Tamper with the stored copy: the same command now fails.
        (only,) = os.listdir(receipts_dir())
        path = os.path.join(receipts_dir(), only)
        with open(path) as f:
            stored = json.load(f)
        stored["output_hash"] = "sha256:" + "0" * 64
        with open(path, "w") as f:
            json.dump(stored, f)
        rc, _out, _err = self._run_cli(["report", "--out", "rep2.html"])
        self.assertEqual(rc, 1)
        with open("rep2.html") as f:
            page = f.read()
        self.assertIn("FAIL", page)
        self.assertIn("output_hash", page)

    def test_report_no_runs(self):
        rc, _out, err = self._run_cli(["report", "--out", "none.html"])
        self.assertEqual(rc, 1)
        self.assertIn("no sealed runs", err)
        self.assertFalse(os.path.exists("none.html"))


class TestRefusalShape(HomeBase):
    def test_taste_refusal_names_value_then_two_doors_in_order(self):
        self._seed_state(taste=25)
        allowed, message, _warning = lic.gate()
        self.assertFalse(allowed)
        self.assertTrue(message.startswith("Your first 25 runs are sealed"))
        # The value, in the user's own numbers, before any door. The
        # message wraps its lines, so phrases are checked flattened.
        flat = " ".join(message.split())
        self.assertIn("costs nothing and needs no account", flat)
        # Door one (trial) before door two (plan), pricing link last.
        self.assertLess(message.index("Door one"), message.index("Door two"))
        self.assertIn("72 hours", message)
        self.assertIn("Runseal trial enrollment", message)
        self.assertIn("no sealed runs left", message)
        self.assertTrue(message.rstrip().endswith(PRICING_URL))
        # Canon guards on the new text.
        self.assertNotIn("free forever", message.lower())
        self.assertNotIn("—", message)
        self.assertNotIn("–", message)
        self.assertNotIn("$12/mo", message)


if __name__ == "__main__":
    unittest.main()
