"""0.6.4: the MCP gap-close release (test-swarm findings F2-F4).

1. F2: verify_receipt returned unstructured plain text while
   run_code returned a JSON document as text; clients had to
   string-parse both, differently. verify_receipt now also
   returns structuredContent (verdict, ok, reasons) matching the
   outputSchema its tool definition declares. The text content
   is byte-identical to the pre-0.6.4 result.
2. F3: the console script `runsealtech` launched the MCP server
   while `runsealtech` is also the distribution name and
   `runseal` is the interactive CLI. The alias is gone: the
   server's one console name is runseal-mcp, the name every
   published machine card already gives as the command.
3. F4: --help surfaced no MCP config example. `runseal mcp
   --help` now prints the client config (command, args,
   RUNSEAL_HOME), and `runseal --help` points at it.
4. --version prints 0.6.4.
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

import runseal  # noqa: E402
from runseal import mcp_server  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402


def _serve(lines):
    """Run mcp_server.main() over a pipe-shaped stdin; return the
    parsed JSON-RPC responses in order (the test_0513 harness)."""
    out = io.StringIO()
    stdin = io.StringIO("".join(json.dumps(x) + "\n" for x in lines))
    with mock.patch.object(sys, "stdin", stdin):
        with contextlib.redirect_stdout(out):
            rc = mcp_server.main()
    assert rc == 0
    return [json.loads(x) for x in out.getvalue().splitlines() if x.strip()]


class _MeteredBase(unittest.TestCase):
    """Sealing is metered since 0.6.3: these tests seal as the
    behavior under test, so each starts from a fresh taste
    counter in the ambient home (the test_0513 pattern)."""

    def setUp(self):
        super().setUp()
        home = os.environ.get("RUNSEAL_HOME")
        if home:
            try:
                with open(os.path.join(home, "license-state.json"), "w") as f:
                    json.dump({"taste_runs": 0, "months": {}}, f)
            except OSError:
                pass


def _seal_one():
    responses = _serve(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "run_code",
                    "arguments": {"code": "print(6 * 7)"},
                },
            }
        ]
    )
    return json.loads(responses[0]["result"]["content"][0]["text"])["receipt"]


def _verify(receipt):
    responses = _serve(
        [
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "verify_receipt",
                    "arguments": {"receipt": receipt},
                },
            }
        ]
    )
    return responses[0]["result"]


class TestStructuredVerify(_MeteredBase):
    def test_genuine_receipt_structured_pass_text_unchanged(self):
        receipt = _seal_one()
        result = _verify(receipt)
        text = result["content"][0]["text"]
        # The text surface existing clients parse is unchanged:
        # verdict line, one line per check, the next-step note.
        self.assertTrue(text.startswith("VERDICT: PASS\n"))
        self.assertIn('"receipt" field', text)
        structured = result["structuredContent"]
        self.assertEqual(structured["verdict"], "PASS")
        self.assertIs(structured["ok"], True)
        self.assertIsInstance(structured["reasons"], list)
        self.assertTrue(structured["reasons"])
        # The structured reasons are the text's check lines.
        text_lines = text.splitlines()[1 : 1 + len(structured["reasons"])]
        self.assertEqual(text_lines, structured["reasons"])

    def test_tampered_receipt_structured_fail_names_the_check(self):
        receipt = _seal_one()
        tampered = json.loads(json.dumps(receipt))
        # Corrupt the stored output hash: verification recomputes
        # it from the canonical payload and fails, naming it.
        tampered["output_hash"] = "0" * 64
        result = _verify(tampered)
        self.assertTrue(
            result["content"][0]["text"].startswith("VERDICT: FAIL\n")
        )
        structured = result["structuredContent"]
        self.assertEqual(structured["verdict"], "FAIL")
        self.assertIs(structured["ok"], False)
        self.assertTrue(
            any("output_hash" in r for r in structured["reasons"]),
            structured["reasons"],
        )

    def test_tools_list_declares_the_output_schema(self):
        responses = _serve(
            [{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}]
        )
        tools = {t["name"]: t for t in responses[0]["result"]["tools"]}
        schema = tools["verify_receipt"]["outputSchema"]
        self.assertEqual(
            schema["required"], ["verdict", "ok", "reasons"]
        )
        self.assertEqual(
            schema["properties"]["verdict"]["enum"], ["PASS", "FAIL"]
        )
        # run_code keeps its established shape: no schema added.
        self.assertNotIn("outputSchema", tools["run_code"])


class TestConsoleScriptNaming(unittest.TestCase):
    def test_pyproject_scripts_have_one_mcp_name(self):
        with open(os.path.join(ROOT, "pyproject.toml")) as f:
            text = f.read()
        scripts = text.split("[project.scripts]", 1)[1].split("[", 1)[0]
        self.assertIn('runseal = "runseal.cli:main"', scripts)
        self.assertIn('runseal-mcp = "runseal.mcp_server:main"', scripts)
        self.assertNotIn('runsealtech = ', scripts)


class TestHelpConfigExample(unittest.TestCase):
    def _help(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli_main(argv)
        self.assertEqual(cm.exception.code, 0)
        return out.getvalue()

    def test_mcp_help_prints_the_client_config(self):
        text = self._help(["mcp", "--help"])
        self.assertIn('"command": "runseal-mcp"', text)
        self.assertIn('"args": []', text)
        self.assertIn("RUNSEAL_HOME", text)

    def test_top_level_help_points_at_the_config(self):
        text = self._help(["--help"])
        self.assertIn("runseal mcp --help", text)
        self.assertIn("RUNSEAL_HOME", text)


class TestVersion(unittest.TestCase):
    def test_package_version(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


if __name__ == "__main__":
    unittest.main()
