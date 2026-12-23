"""0.6.8: a receipt file handed to `runseal report` is verified
byte for byte as given, on every machine.

Before 0.6.8, collect_rows read the install's stored receipts
first and deduplicated by receipt id, first row wins. A stored
copy therefore shadowed a passed file with the same id: a
tampered receipt (canonical payload edited, signature untouched)
handed to report on the machine that sealed it was judged by the
genuine stored copy and reported PASS, while the same file on a
fresh install reported FAIL. A tampered receipt must never
report PASS anywhere.

0.6.8 reads the passed files first, so they win the dedup; a
stored copy is cross-referenced (the transparency log anchor)
but never substituted, and a row whose passed bytes differ from
the stored copy under the same id says so in its verify detail.
The no-argument report over the stored receipts is unchanged.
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
from runseal import Sandbox, signer  # noqa: E402
from runseal.canonical import canonical_bytes  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.report import collect_rows, render_report  # noqa: E402


class HomeBase(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("RUNSEAL_HOME")
        self._prev_cwd = os.getcwd()
        self.home = tempfile.mkdtemp(prefix="runseal-068-home-")
        self.work = tempfile.mkdtemp(prefix="runseal-068-work-")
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

    def _seal(self, code='print("walk")'):
        return Sandbox.create().run_code(code)

    def _write_receipt(self, receipt, name):
        path = os.path.join(self.work, name)
        with open(path, "w") as f:
            json.dump(receipt, f)
        return path

    def _tampered_copy(self, receipt, name):
        """The parent's case: the canonical payload edited (stdout
        and exit_code forged), the signature left untouched."""
        env = json.loads(json.dumps(receipt))
        payload = json.loads(base64.b64decode(env["canonical_bytes"]))
        payload["outputs"]["stdout"] = "forged output\n"

        def forge(obj):
            if isinstance(obj, dict):
                for k in list(obj):
                    if k == "exit_code":
                        obj[k] = 99
                    else:
                        forge(obj[k])
            elif isinstance(obj, list):
                for v in obj:
                    forge(v)

        forge(payload)
        env["canonical_bytes"] = base64.b64encode(
            canonical_bytes(payload)
        ).decode()
        return self._write_receipt(env, name)

    def _fresh_home_rows(self, paths):
        """collect_rows with RUNSEAL_HOME pointed at an empty home:
        nothing stored, no transparency log, the fresh-install view."""
        fresh = tempfile.mkdtemp(prefix="runseal-068-fresh-")
        prev = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = fresh
        try:
            return collect_rows(paths)
        finally:
            if prev is None:
                os.environ.pop("RUNSEAL_HOME", None)
            else:
                os.environ["RUNSEAL_HOME"] = prev


class TestVersion(unittest.TestCase):
    def test_version_is_068(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class TestHandedFilesJudgedAsGiven(HomeBase):
    def test_tampered_file_known_id_fails_on_sealing_home(self):
        ex = self._seal('print("genuine")')
        path = self._tampered_copy(ex.receipt, "handed.json")
        rows, _ = collect_rows([path])
        by_id = {r["id"]: r for r in rows}
        row = by_id[ex.receipt["id"]]
        self.assertFalse(row["ok"])
        reasons = " ".join(row["reasons"])
        self.assertIn("signature", reasons.lower())
        self.assertIn("differ from the copy this install stored", reasons)
        page = render_report(rows, len(rows), generated="2026-12-16 00:00 UTC")
        self.assertIn("FAIL", page)

    def test_tampered_file_cli_exit_code_on_sealing_home(self):
        ex = self._seal('print("genuine")')
        path = self._tampered_copy(ex.receipt, "handed.json")
        rc, _out, err = self._run_cli(["report", path, "--out", "rep.html"])
        self.assertEqual(rc, 1, err)
        with open("rep.html") as f:
            page = f.read()
        self.assertIn("FAIL", page)
        self.assertIn("1 fails", page)

    def test_genuine_file_passes_on_sealing_home(self):
        ex = self._seal('print("genuine")')
        path = self._write_receipt(ex.receipt, "handed.json")
        rows, _ = collect_rows([path])
        by_id = {r["id"]: r for r in rows}
        row = by_id[ex.receipt["id"]]
        self.assertTrue(row["ok"])
        self.assertTrue(row["anchored"])
        reasons = " ".join(row["reasons"])
        self.assertNotIn("differ from the copy", reasons)

    def test_genuine_file_passes_on_fresh_home(self):
        ex = self._seal('print("genuine")')
        path = self._write_receipt(ex.receipt, "handed.json")
        rows, _ = self._fresh_home_rows([path])
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["ok"])

    def test_tampered_file_fails_on_fresh_home(self):
        ex = self._seal('print("genuine")')
        path = self._tampered_copy(ex.receipt, "handed.json")
        rows, _ = self._fresh_home_rows([path])
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["ok"])
        reasons = " ".join(rows[0]["reasons"])
        self.assertIn("signature", reasons.lower())

    def test_no_arg_report_unchanged(self):
        for i in range(3):
            self._seal('print("run %d")' % i)
        rows, log_count = collect_rows()
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["ok"] for r in rows))
        self.assertEqual(log_count, 3)
        rc, _out, err = self._run_cli(["report", "--out", "rep.html"])
        self.assertEqual(rc, 0, err)

    def test_passed_genuine_plus_stored_others_all_rows(self):
        # Passing one genuine file explicitly must not drop the
        # install's other stored runs from the report.
        first = self._seal('print("one")')
        self._seal('print("two")')
        path = self._write_receipt(first.receipt, "handed.json")
        rows, _ = collect_rows([path])
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["ok"] for r in rows))


if __name__ == "__main__":
    unittest.main()
