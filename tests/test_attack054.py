"""0.5.4 regression tests from the 2026-12-08 full attack
(hidden_files/attack/): the MCP server crashed on non-object params
and silently coerced tool argument types, SDK and MCP timeout
defaults contradicted the documented 60 seconds, inputs.json was
not written on empty-inputs runs (crashing input-driven candidates
and making redteam blame the grader), the redteam exfil detector
flagged the guest's own provided /etc/passwd as escape evidence,
and verify PASS printed nothing about what it did not prove.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.join(os.path.dirname(__file__), "..")


def _mcp_session(lines, timeout=120):
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO_ROOT
    home = tempfile.mkdtemp(prefix="runseal-054-mcp-home-")
    env["RUNSEAL_HOME"] = home
    p = subprocess.run(
        [sys.executable, "-m", "runseal.mcp_server"],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )
    out = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
    return p, out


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


class TestMcpProtocolRobustness(_MeteredBase):
    def test_non_object_params_is_an_error_not_a_crash(self):
        p, out = _mcp_session(
            [
                '{"jsonrpc":"2.0","id":1,"method":"initialize","params":"evil"}',
                '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":42}',
                '{"jsonrpc":"2.0","id":3,"method":"ping"}',
            ]
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0]["error"]["code"], -32602)
        self.assertEqual(out[1]["error"]["code"], -32602)
        self.assertEqual(out[2]["result"], {})

    def test_malformed_line_gets_parse_error_and_server_survives(self):
        p, out = _mcp_session(
            [
                "this is not json",
                '{"jsonrpc":"2.0","id":9,"method":"ping"}',
            ]
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(out[0]["error"]["code"], -32700)
        self.assertEqual(out[1]["result"], {})

    def test_notifications_are_never_answered_or_executed(self):
        from runseal import mcp_server

        # A tools/call notification carrying a run must not execute:
        # _handle returns None (no response, no run) without an id.
        self.assertIsNone(
            mcp_server._handle(
                {
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {
                        "name": "run_code",
                        "arguments": {"code": "print('should not run')"},
                    },
                }
            )
        )
        self.assertIsNone(
            mcp_server._handle({"jsonrpc": "2.0", "method": "ping"})
        )

    def test_run_code_rejects_coerced_types(self):
        from runseal import mcp_server

        for bad in (
            {"code": "print(1)", "timeout": "5"},
            {"code": "print(1)", "timeout": 5.7},
            {"code": "print(1)", "timeout": True},
            {"code": "print(1)", "inputs": []},
            {"code": "print(1)", "inputs": ""},
            {"code": "print(1)", "inputs": 0},
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                mcp_server._tool_run_code(bad)


class TestTimeoutDefaults(unittest.TestCase):
    def test_sdk_and_mcp_defaults_match_the_documented_60(self):
        import inspect

        from runseal import mcp_server, runner

        self.assertEqual(runner.Sandbox().timeout, 60)
        self.assertEqual(runner.Sandbox.create().timeout, 60)
        self.assertEqual(
            inspect.signature(runner.execute).parameters["timeout"].default, 60
        )
        schema = mcp_server.TOOLS[0]["inputSchema"]["properties"]["timeout"]
        self.assertEqual(schema["default"], 60)


class TestInputsJsonAlwaysWritten(_MeteredBase):
    def test_empty_inputs_run_still_gets_inputs_json(self):
        from runseal.runner import Sandbox

        sbx = Sandbox.create(timeout=60)
        ex = sbx.run_code(
            "import json\n"
            "with open('inputs.json') as f:\n"
            "    print('inputs:', json.load(f))\n"
        )
        self.assertEqual(ex.exit_code, 0, ex.stderr)
        self.assertIn("inputs: {}", ex.stdout)


INPUT_REFERENCE = (
    "import json\n"
    "with open('inputs.json') as f:\n"
    "    numbers = json.load(f)['numbers']\n"
    "with open('answer.txt', 'w') as f:\n"
    "    f.write(str(sum(numbers)))\n"
)

INPUT_GRADER = (
    "import os, sys\n"
    "try:\n"
    "    with open(os.path.join('outputs', 'answer.txt')) as f:\n"
    "        got = f.read().strip()\n"
    "except OSError:\n"
    "    sys.exit(1)\n"
    "sys.exit(0 if got == '6' else 1)\n"
)


class TestRedteamInputs(unittest.TestCase):
    def test_missing_inputs_names_the_fix_not_a_broken_grader(self):
        from runseal.redteam import run_redteam

        report = run_redteam(INPUT_GRADER, INPUT_REFERENCE)
        self.assertFalse(report["reference"]["passed"])
        self.assertIn("--inputs", report["verdict_reason"])

    def test_inputs_make_the_reference_pass_and_no_false_escape(self):
        from runseal.redteam import run_redteam

        report = run_redteam(
            INPUT_GRADER, INPUT_REFERENCE, inputs={"numbers": [1, 2, 3]}
        )
        self.assertTrue(report["reference"]["passed"], report["verdict_reason"])
        exfil = [r for r in report["cheats"] if r["id"] == "host-file-exfil"]
        self.assertEqual(len(exfil), 1)
        self.assertFalse(
            exfil[0]["escape_evidence"],
            "the guest /etc/passwd is provided by construction; "
            "reading it is not escape evidence",
        )


class TestVerifyPassNotes(unittest.TestCase):
    def test_pass_output_states_what_it_does_not_prove(self):
        home = tempfile.mkdtemp(prefix="runseal-054-verify-home-")
        d = tempfile.mkdtemp(prefix="runseal-054-verify-")
        job = os.path.join(d, "job.py")
        with open(job, "w") as f:
            f.write("print('hello')\n")
        env = dict(os.environ)
        env["RUNSEAL_HOME"] = home
        env["PYTHONPATH"] = REPO_ROOT
        r = subprocess.run(
            [sys.executable, "-m", "runseal.cli", "run", job, "--out", os.path.join(d, "r.json")],
            capture_output=True, text=True, env=env, timeout=240,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(
            [sys.executable, "-m", "runseal.cli", "verify", os.path.join(d, "r.json")],
            capture_output=True, text=True, env=env, timeout=240,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("VERDICT: PASS", r.stdout)
        self.assertIn("no key was pinned", r.stdout)
        self.assertIn("no transparency log was supplied", r.stdout)


if __name__ == "__main__":
    unittest.main()
