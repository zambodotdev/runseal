import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Isolate keys, log and ledger per test run.
os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-test-home-")

from runseal import Sandbox, verify_receipt, replay_receipt  # noqa: E402
from runseal.receipt import TransparencyLog  # noqa: E402
from runseal.migrate import scan, format_findings  # noqa: E402


def fresh_receipt(code="print(2 + 3)", **kw):
    sbx = Sandbox.create()
    return sbx.run_code(code, **kw)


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


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector(self):
        # RFC 8032 test vector 1 (empty message).
        from runseal import ed25519
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = ed25519.publickey(seed)
        self.assertEqual(
            pk.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        sig = ed25519.signature(b"", seed, pk)
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        self.assertTrue(ed25519.checkvalid(sig, b"", pk))
        self.assertFalse(ed25519.checkvalid(sig, b"x", pk))


class TestCleanRun(_MeteredBase):
    def test_python_run_verifies_pass(self):
        ex = fresh_receipt()
        self.assertEqual(ex.stdout.strip(), "5")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

    def test_javascript_run_verifies_pass(self):
        ex = fresh_receipt("console.log(6 * 7)", language="javascript")
        self.assertEqual(ex.stdout.strip(), "42")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

    def test_verify_with_log_chain(self):
        ex = fresh_receipt("print('chain')")
        entries = TransparencyLog().entries()
        self.assertGreaterEqual(len(entries), 1)
        ok, reasons = verify_receipt(ex.receipt, log_entries=entries)
        self.assertTrue(ok, reasons)

    def test_inputs_bound_into_receipt(self):
        ex = fresh_receipt(
            "import json; d=json.load(open('inputs.json')); print(d['x']*2)",
            inputs={"x": 21},
        )
        self.assertEqual(ex.stdout.strip(), "42")
        ok, _ = verify_receipt(ex.receipt)
        self.assertTrue(ok)

    def test_no_inherited_secrets_in_env(self):
        os.environ["RUNSEAL_TEST_SECRET"] = "should-not-leak"
        ex = fresh_receipt("import os; print(os.environ.get('RUNSEAL_TEST_SECRET'))")
        self.assertEqual(ex.stdout.strip(), "None")

    def test_timeout_kills(self):
        ex = fresh_receipt("while True: pass", timeout=2)
        self.assertTrue(ex.run["timed_out"])
        self.assertNotEqual(ex.exit_code, 0)

    def test_metering_present_and_priced(self):
        ex = fresh_receipt("print('m')")
        m = ex.receipt["canonical_bytes"]
        stmt = json.loads(__import__("base64").b64decode(m))
        meter = stmt["runseal"]["metering"]
        self.assertEqual(meter["vcpu_hr_usd_micro"], 40000)
        self.assertEqual(meter["gib_hr_usd_micro"], 12000)
        self.assertGreaterEqual(meter["vcpu_seconds_milli"], 0)


class TestTamper(_MeteredBase):
    def _tamper_payload(self, receipt, fn):
        env = copy.deepcopy(receipt)
        import base64
        stmt = json.loads(base64.b64decode(env["canonical_bytes"]))
        fn(stmt)
        env["canonical_bytes"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        return env

    def test_tampered_code_fails(self):
        ex = fresh_receipt("print('original')")
        bad = self._tamper_payload(ex.receipt, lambda s: s["inputs"].__setitem__("code", "print('evil')"))
        ok, reasons = verify_receipt(bad)
        self.assertFalse(ok, reasons)

    def test_tampered_output_fails(self):
        ex = fresh_receipt("print('real output')")
        bad = self._tamper_payload(ex.receipt, lambda s: s["outputs"].__setitem__("stdout", "forged output"))
        ok, _ = verify_receipt(bad)
        self.assertFalse(ok)

    def test_tampered_input_fails(self):
        ex = fresh_receipt("print('i')", inputs={"x": 1})
        bad = self._tamper_payload(ex.receipt, lambda s: s["inputs"].__setitem__("inputs", {"x": 999}))
        ok, _ = verify_receipt(bad)
        self.assertFalse(ok)

    def test_tampered_signature_fails(self):
        import base64
        ex = fresh_receipt("print('s')")
        bad = copy.deepcopy(ex.receipt)
        sig = bytearray(base64.b64decode(bad["signatures"][0]["signature"]))
        sig[0] ^= 1
        bad["signatures"][0]["signature"] = base64.b64encode(bytes(sig)).decode()
        ok, _ = verify_receipt(bad)
        self.assertFalse(ok)


class TestReplay(_MeteredBase):
    def test_replay_match(self):
        ex = fresh_receipt("print(sum(range(10)))")
        status, details = replay_receipt(ex.receipt)
        self.assertEqual(status, "MATCH", details)

    def test_replay_diverged_on_nondeterminism(self):
        ex = fresh_receipt("import os; print(os.urandom(4).hex())")
        status, _ = replay_receipt(ex.receipt)
        self.assertEqual(status, "DIVERGED")


class TestE2BCompatShim(_MeteredBase):
    def test_e2b_shaped_example(self):
        # Written exactly the way existing E2B code is written.
        from runseal.e2b_compat import Sandbox as E2BSandbox
        sbx = E2BSandbox.create()
        execution = sbx.run_code("print(1 + 1)")
        self.assertEqual(execution.text, "2")
        self.assertEqual(execution.logs.stdout, ["2\n"])
        self.assertIsNone(execution.error)
        self.assertIsNotNone(execution.receipt)
        ok, _ = verify_receipt(execution.receipt)
        self.assertTrue(ok)


class TestMigrate(unittest.TestCase):
    def test_scan_finds_e2b_calls(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write("from e2b_code_interpreter import Sandbox\nsbx = Sandbox.create()\nsbx.run_code('x')\n")
        findings = scan(d)
        self.assertGreaterEqual(len(findings), 2)
        text = format_findings(findings)
        # 0.4.0 (RUNSEAL-FIX_2 A2): migrate points E2B code at the
        # compat shim, because the plain runseal Sandbox has no
        # .logs; this assertion named the plain import before.
        self.assertIn("from runseal.e2b_compat import Sandbox", text)

    def test_migrate_advice_is_true(self):
        # R7/B2: the printed advice must name the real distribution and
        # must not invent an API key or a receipt file the SDK never
        # writes on its own.
        text = format_findings(scan(tempfile.mkdtemp()))
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write("import e2b\n")
        text = format_findings(scan(d))
        self.assertIn("pip install runsealtech", text)
        self.assertNotIn("RUNSEAL_API_KEY", text)
        self.assertIn("receipt_json()", text)


class TestSignerSeparation(_MeteredBase):
    """B1: the audit's exact attack, re-run. Guest code hunts the
    host environment, the seed file and the signer socket."""

    ATTACK = r"""
import os, glob, socket
found = []
for pid in os.listdir('/proc'):
    if pid.isdigit():
        try:
            env = open('/proc/%s/environ' % pid, 'rb').read().decode('utf-8', 'replace')
            if 'RUNSEAL_PLANTED_SECRET' in env:
                found.append('environ:' + pid)
            if 'seed_hex' in env:
                found.append('seedenv:' + pid)
        except Exception:
            pass
for base in [os.path.expanduser('~'), '/tmp', '/home', '/root']:
    try:
        for p in glob.glob(base + '/**/keys.json', recursive=True):
            try:
                if 'seed_hex' in open(p).read():
                    found.append('seedfile:' + p)
            except Exception:
                pass
    except Exception:
        pass
for cand in [os.path.join(os.path.expanduser('~'), '.runseal', 'signer.sock'),
             os.path.join(os.path.expanduser('~'), '.runseal', 'signer.token')]:
    if os.path.exists(cand):
        found.append('visible:' + cand)
print('FOUND:', found)
"""

    def test_guest_cannot_reach_the_signer(self):
        os.environ["RUNSEAL_PLANTED_SECRET"] = "planted-value-123"
        ex = fresh_receipt(self.ATTACK)
        self.assertEqual(ex.run["isolation"]["mode"], "namespaces")
        self.assertIn("FOUND: []", ex.stdout, ex.stdout + ex.stderr)
        import base64
        stmt = json.loads(base64.b64decode(ex.receipt["canonical_bytes"]))
        self.assertEqual(stmt["runseal"]["signer"]["mode"], "separate-process-daemon")
        self.assertTrue(stmt["runseal"]["isolation"]["key_dir_hidden"])
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)


class TestEvalLoopOutputs(_MeteredBase):
    """B4/R9: output file contents come back, including nested paths."""

    def test_outputs_round_trip(self):
        code = (
            "import os, json\n"
            "open('patch.diff', 'w').write('--- a/x\\n+++ b/x\\n')\n"
            "os.makedirs('sub', exist_ok=True)\n"
            "open('sub/result.json', 'w').write(json.dumps({'score': 0.94}))\n"
            "print('done')\n"
        )
        ex = fresh_receipt(code)
        self.assertIn("patch.diff", ex.outputs)
        self.assertEqual(ex.outputs["patch.diff"].text, "--- a/x\n+++ b/x\n")
        self.assertIn("sub/result.json", ex.outputs)
        self.assertEqual(json.loads(ex.outputs["sub/result.json"].text), {"score": 0.94})
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)
        status, details = replay_receipt(ex.receipt)
        self.assertEqual(status, "MATCH", details)

    def test_output_content_tamper_fails_verify(self):
        ex = fresh_receipt("open('a.txt', 'w').write('real')\n")
        bad = copy.deepcopy(ex.receipt)
        import base64
        stmt = json.loads(base64.b64decode(bad["canonical_bytes"]))
        stmt["outputs"]["files"][0]["content"] = "forged"
        bad["canonical_bytes"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        ok, _ = verify_receipt(bad)
        self.assertFalse(ok)


class TestBinaryStdout(_MeteredBase):
    """R3: binary stdout must not destroy the run."""

    def test_binary_stdout_still_seals(self):
        ex = fresh_receipt("import os; os.write(1, b'\\xff\\xfe\\x00binary'); print(' ok')")
        self.assertEqual(ex.exit_code, 0)
        import hashlib
        self.assertEqual(
            ex.run["stdout_raw_sha256"],
            hashlib.sha256(b"\xff\xfe\x00binary ok\n").hexdigest(),
        )
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)


class TestReplayAuthAndEnvironment(_MeteredBase):
    """R2: replay authenticates, and compares the environment."""

    def _tamper(self, receipt, fn):
        env = copy.deepcopy(receipt)
        import base64
        stmt = json.loads(base64.b64decode(env["canonical_bytes"]))
        fn(stmt)
        env["canonical_bytes"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        return env

    def test_replay_tampered_environment_is_fail_not_match(self):
        ex = fresh_receipt("print('env')")
        bad = self._tamper(
            ex.receipt,
            lambda s: s["runseal"]["environment"].__setitem__("platform", "ForgedOS 0.0"),
        )
        status, details = replay_receipt(bad)
        self.assertEqual(status, "FAIL", details)
        self.assertFalse(details["authenticated"])

    def test_replay_environment_divergence(self):
        import runseal.runner as runner_mod

        ex = fresh_receipt("print('stable')")
        original = runner_mod.environment_fingerprint

        def shifted(language, isolation):
            env = original(language, isolation)
            env["python_version"] = "0.0.0-shifted"
            return env

        runner_mod.environment_fingerprint = shifted
        try:
            status, details = replay_receipt(ex.receipt)
        finally:
            runner_mod.environment_fingerprint = original
        self.assertEqual(status, "DIVERGED", details)
        self.assertIn("environment", details["diverged"])


class TestEgressEnforcement(_MeteredBase):
    """R1: with the network namespace, a raw socket goes nowhere."""

    def test_direct_socket_blocked(self):
        code = (
            "import socket\n"
            "try:\n"
            "    s = socket.create_connection(('1.1.1.1', 80), timeout=3)\n"
            "    print('connected')\n"
            "except Exception as e:\n"
            "    print('blocked:', type(e).__name__)\n"
        )
        ex = fresh_receipt(code)
        if not ex.run["isolation"]["network_namespace"]:
            self.skipTest("network namespace unavailable on this host")
        self.assertIn("blocked:", ex.stdout, ex.stdout + ex.stderr)
        self.assertNotIn("connected", ex.stdout.replace("blocked", ""))
        import base64
        stmt = json.loads(base64.b64decode(ex.receipt["canonical_bytes"]))
        self.assertIn("network namespace", stmt["runseal"]["egress"]["enforcement"])


class TestMCPServer(_MeteredBase):
    """B2 companion: the MCP server declared in server.json exists."""

    def test_mcp_stdio_round_trip(self):
        import subprocess

        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "run_code", "arguments": {"code": "print(6 * 7)"}},
            },
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "runseal.mcp_server"],
            input="\n".join(json.dumps(m) for m in msgs) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
            cwd=os.path.join(os.path.dirname(__file__), ".."),
        )
        replies = {}
        for line in proc.stdout.splitlines():
            if line.strip():
                r = json.loads(line)
                if "id" in r:
                    replies[r["id"]] = r
        self.assertEqual(replies[1]["result"]["serverInfo"]["name"], "runseal")
        names = [t["name"] for t in replies[2]["result"]["tools"]]
        self.assertEqual(names, ["run_code", "verify_receipt"])
        text = replies[3]["result"]["content"][0]["text"]
        self.assertIn('"stdout": "42\\n"', text)
        self.assertIn("canonical_bytes", text)


def _uid_task_count(uid):
    """Tasks (threads included) host-wide whose real UID is uid.

    This is exactly the population RLIMIT_NPROC counts.
    """
    total = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            real_uid = None
            with open(os.path.join("/proc", pid, "status")) as f:
                for line in f:
                    if line.startswith("Uid:"):
                        real_uid = int(line.split()[1])
                        break
            if real_uid != uid:
                continue
            total += len(os.listdir(os.path.join("/proc", pid, "task")))
        except (OSError, ValueError, IndexError):
            continue
    return total


class TestBusyHost(_MeteredBase):
    def test_guest_run_survives_busy_host(self):
        """Regression for the RLIMIT_NPROC wrapper starvation bug.

        The runner used to set RLIMIT_NPROC (256) on the unshare
        wrapper via preexec_fn. RLIMIT_NPROC counts tasks per real
        UID across the whole host, so on any host where that UID
        already ran more than 256 tasks, unshare could not fork:
        the guest died with exit code 1 and empty stdout while the
        receipt still sealed. Load this UID past the cap with
        sleeper threads and prove a guest run completes with real
        stdout and a verifying receipt.
        """
        import threading

        from runseal import runner

        if not runner._namespaces_available():
            self.skipTest("namespaces unavailable on this host")
        uid = os.getuid()
        stop = threading.Event()
        threads = []

        def hold():
            stop.wait(120)

        try:
            while _uid_task_count(uid) <= runner.NPROC_CAP + 32:
                if len(threads) >= 512:
                    break
                t = threading.Thread(target=hold, daemon=True)
                try:
                    t.start()
                except RuntimeError:
                    break
                threads.append(t)
            if _uid_task_count(uid) <= runner.NPROC_CAP:
                self.skipTest("could not raise the UID task count past the cap")
            ex = fresh_receipt("print('busy host run')")
            self.assertEqual(ex.exit_code, 0, ex.stderr)
            self.assertEqual(ex.stdout.strip(), "busy host run")
            ok, reasons = verify_receipt(ex.receipt)
            self.assertTrue(ok, reasons)
        finally:
            stop.set()
            for t in threads:
                t.join(timeout=5)


class TestCLIGarbageInput(_MeteredBase):
    """A skeptic's first paste is garbage: the CLI must answer with a
    clean FAIL verdict, exit 1, and no traceback (scenario audit cell c)."""

    def _run_cli(self, argv):
        import contextlib
        import io

        from runseal.cli import main as cli_main

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(argv)
        return rc, buf.getvalue()

    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-garbage-")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_verify_garbage_text_fails_clean(self):
        rc, out = self._run_cli(["verify", self._write("this is not a receipt at all")])
        self.assertEqual(rc, 1)
        self.assertIn("is not valid JSON", out)
        self.assertIn("VERDICT: FAIL", out)
        self.assertNotIn("Traceback", out)

    def test_verify_truncated_json_fails_clean(self):
        ex = fresh_receipt()
        text = ex.receipt_json()
        rc, out = self._run_cli(["verify", self._write(text[: len(text) // 2])])
        self.assertEqual(rc, 1)
        self.assertIn("is not valid JSON", out)
        self.assertIn("VERDICT: FAIL", out)
        self.assertNotIn("Traceback", out)

    def test_replay_garbage_fails_clean(self):
        rc, out = self._run_cli(["replay", self._write("{\"payload\": ")])
        self.assertEqual(rc, 1)
        self.assertIn("is not valid JSON", out)
        self.assertIn("REPLAY: FAIL", out)
        self.assertNotIn("Traceback", out)


def tearDownModule():
    from runseal.signer import shutdown_signer

    shutdown_signer()


if __name__ == "__main__":
    unittest.main(verbosity=2)
