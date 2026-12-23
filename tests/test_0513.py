"""0.5.13: the gap-close release.

1. The runsealtech console script IS the MCP server, and a human
   who typed it at a terminal waited on stdin in total silence
   (the methods-matrix battery, row 1). main() now checks for a
   TTY: a human gets one clear stderr line saying what this is
   and the `runseal` command for interactive use, then a clean
   exit. MCP clients start the server over stdio pipes, never a
   TTY, and are unaffected: the scripted-client walk below runs
   initialize, run_code and verify_receipt through main() over a
   pipe-shaped stdin.
2. The MCP next_step text now says to pass the run_code result's
   "receipt" field to verify_receipt (the methods-matrix
   battery, row 2). Before this release the hint did not say
   which value to pass, and handing verify_receipt the whole
   run_code envelope fails on the missing core members, because
   the receipt nests under the envelope's "receipt" key.
3. --version prints 0.5.13.
"""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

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

from runseal import mcp_server  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402


class _TtyStdin:
    """A stdin that is a terminal and must never be read."""

    def isatty(self):
        return True

    def __iter__(self):
        raise AssertionError("the server read lines from a TTY stdin")


def _serve(lines):
    """Run mcp_server.main() over a pipe-shaped stdin; return the
    parsed JSON-RPC responses in order."""
    out = io.StringIO()
    stdin = io.StringIO("".join(json.dumps(x) + "\n" for x in lines))
    with mock.patch.object(sys, "stdin", stdin):
        with contextlib.redirect_stdout(out):
            rc = mcp_server.main()
    assert rc == 0
    return [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]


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


class TestTtyHint(unittest.TestCase):
    def test_human_at_terminal_gets_the_hint_and_a_clean_exit(self):
        err = io.StringIO()
        with mock.patch.object(sys, "stdin", _TtyStdin()):
            with contextlib.redirect_stderr(err):
                rc = mcp_server.main()
        self.assertEqual(rc, 0)
        text = err.getvalue()
        self.assertIn("MCP server", text)
        self.assertIn("run: runseal", text)


class TestNextStepWording(unittest.TestCase):
    def test_next_step_names_the_receipt_field(self):
        self.assertIn('"receipt" field', mcp_server.NEXT_STEP)
        self.assertIn("verify_receipt", mcp_server.NEXT_STEP)

    def test_next_step_stays_neutral(self):
        self.assertNotIn("pricing", mcp_server.NEXT_STEP.lower())
        self.assertNotIn("pilot", mcp_server.NEXT_STEP.lower())
        self.assertNotIn("$", mcp_server.NEXT_STEP)
        # 0.5.14: the hint also names the free registry store step;
        # the guard is now against promo bloat, not the old length.
        self.assertLess(len(mcp_server.NEXT_STEP), 400)


class TestScriptedClientWalk(_MeteredBase):
    def test_initialize_run_code_verify_over_pipes(self):
        responses = _serve(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "run_code",
                        "arguments": {"code": "print(6 * 7)"},
                    },
                },
            ]
        )
        self.assertEqual(responses[0]["result"]["serverInfo"]["version"], _declared_version())
        run_result = json.loads(responses[1]["result"]["content"][0]["text"])
        self.assertEqual(run_result["stdout"], "42\n")
        self.assertIn('"receipt" field', run_result["next_step"])
        receipt = run_result["receipt"]

        responses = _serve(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "verify_receipt",
                        "arguments": {"receipt": receipt},
                    },
                }
            ]
        )
        verify_text = responses[0]["result"]["content"][0]["text"]
        self.assertIn("VERDICT: PASS", verify_text)


class TestVersion(unittest.TestCase):
    def test_version_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


if __name__ == "__main__":
    unittest.main()
