"""0.4.0 regression tests: RUNSEAL-FIX section 6 (security) and
the RUNSEAL-FIX_2 addendum (E2B kwargs, migrate mappings, the
transparency log parallel race).

Every test here pins a defect that was reproduced against 0.3.1
first: the proxy variables in the guest environment, the 10 s CLI
kill with no --timeout flag and the garbled kill message, the
guest reading host system files and writing outside its workdir,
the unclamped MCP timeout and the 2024-11-05 protocol answer,
E2B kwargs raising TypeError, migrate naming the wrong Sandbox,
and parallel seals duplicating a transparency log index.
"""
import json
import os
import pwd
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-fix040-home-")

import runseal.runner as runner  # noqa: E402
from runseal import Sandbox, verify_receipt  # noqa: E402

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALLOWLIST = {"PATH", "LANG", "TZ", "HOME", "RUNSEAL_RUN_ID", "RUNSEAL_SANDBOX"}


def run_guest(code, **kw):
    return Sandbox.create().run_code(code, **kw)


def namespaces_or_skip(test):
    ex = run_guest("print(1)")
    if ex.run["isolation"]["mode"] != "namespaces":
        test.skipTest("namespaces unavailable on this host")
    return ex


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


class TestGuestEnvironmentAllowlist(_MeteredBase):
    def setUp(self):
        super().setUp()
        self._planted = {
            "HTTP_PROXY": "http://host-proxy-marker:9999",
            "HTTPS_PROXY": "http://host-proxy-marker:9999",
            "http_proxy": "http://host-proxy-marker:9999",
            "https_proxy": "http://host-proxy-marker:9999",
            "no_proxy": "hostmarker.local",
            "RUNSEAL_PLANTED_MARKER": "leak-check",
        }
        for k, v in self._planted.items():
            os.environ[k] = v

    def tearDown(self):
        for k in self._planted:
            os.environ.pop(k, None)

    def test_guest_env_is_exactly_the_allowlist(self):
        ex = run_guest(
            "import os, json\n"
            "print(json.dumps(sorted(os.environ.keys())))\n"
            "print(os.environ.get('HOME'))\n"
        )
        if ex.run["isolation"]["mode"] != "namespaces":
            self.skipTest("namespaces unavailable on this host")
        keys = json.loads(ex.stdout.splitlines()[0])
        self.assertEqual(set(keys), ALLOWLIST, keys)
        self.assertEqual(ex.stdout.splitlines()[1], "/work")
        self.assertNotIn("host-proxy-marker", ex.stdout)
        self.assertNotIn("leak-check", ex.stdout)

    def test_fallback_env_is_the_allowlist_too(self):
        orig = runner._namespaces_available
        runner._namespaces_available = lambda: False
        try:
            ex = run_guest(
                "import os, json\nprint(json.dumps(sorted(os.environ.keys())))"
            )
        finally:
            runner._namespaces_available = orig
        self.assertEqual(ex.run["isolation"]["mode"], "fallback-subprocess")
        keys = json.loads(ex.stdout.splitlines()[0])
        self.assertEqual(set(keys), ALLOWLIST, keys)
        self.assertNotIn("host-proxy-marker", ex.stdout)


class TestGuestRoot(_MeteredBase):
    def test_guest_cannot_write_host_home_or_system(self):
        namespaces_or_skip(self)
        host_home = pwd.getpwuid(os.getuid()).pw_dir
        signer_py = os.path.join(REPO_ROOT, "runseal", "signer.py")
        code = (
            "import os\n"
            "results = {}\n"
            "for name, path in [('home', %r), ('etc', '/etc/rsfix-pwn'), ('usr', '/usr/rsfix-pwn')]:\n"
            "    try:\n"
            "        open(path, 'w').write('x')\n"
            "        results[name] = 'WROTE'\n"
            "    except Exception as e:\n"
            "        results[name] = type(e).__name__\n"
            "results['signer_writable'] = os.access(%r, os.W_OK)\n"
            "results['signer_exists'] = os.path.exists(%r)\n"
            "import json; print(json.dumps(results))\n"
            % (os.path.join(host_home, "rsfix-pwn.txt"), signer_py, signer_py)
        )
        ex = run_guest(code)
        r = json.loads(ex.stdout.strip().splitlines()[-1])
        self.assertNotEqual(r["home"], "WROTE", r)
        self.assertNotEqual(r["etc"], "WROTE", r)
        self.assertNotEqual(r["usr"], "WROTE", r)
        self.assertFalse(r["signer_writable"], r)
        self.assertFalse(r["signer_exists"], r)
        self.assertFalse(os.path.exists(os.path.join(host_home, "rsfix-pwn.txt")))

    def test_guest_cannot_read_host_files(self):
        namespaces_or_skip(self)
        canary = "/tmp/runseal-fix040-canary.txt"
        with open(canary, "w") as f:
            f.write("host-only-canary")
        self.addCleanup(lambda: os.path.exists(canary) and os.unlink(canary))
        code = (
            "import os, json\n"
            "out = {}\n"
            "try:\n"
            "    out['canary'] = open(%r).read()\n"
            "except Exception as e:\n"
            "    out['canary'] = type(e).__name__\n"
            "try:\n"
            "    open('/etc/shadow').read()\n"
            "    out['shadow'] = 'READ'\n"
            "except Exception as e:\n"
            "    out['shadow'] = type(e).__name__\n"
            "out['passwd_readable'] = bool(open('/etc/passwd').readline())\n"
            "out['root_names'] = sorted(os.listdir('/'))\n"
            "print(json.dumps(out))\n" % canary
        )
        ex = run_guest(code)
        r = json.loads(ex.stdout.strip().splitlines()[-1])
        self.assertNotEqual(r["canary"], "host-only-canary", r)
        self.assertNotEqual(r["shadow"], "READ", r)
        self.assertTrue(r["passwd_readable"], r)  # the minimal /etc copy works
        self.assertIn("work", r["root_names"], r)
        self.assertNotIn("home", r["root_names"], r)
        self.assertNotIn("root", r["root_names"], r)

    def test_namespace_receipt_states_real_isolation(self):
        ex = namespaces_or_skip(self)
        fp = ex.run["environment"]["isolation"]
        self.assertIn("local process with namespaces (not a microVM)", fp)
        self.assertIn("read-only system root", fp)
        self.assertEqual(ex.run["isolation"]["guest_root"], "read-only-system")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

    def test_javascript_still_runs_in_the_new_root(self):
        ex = run_guest("console.log(6 * 7)", language="javascript")
        self.assertEqual(ex.stdout.strip(), "42", ex.stderr)
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)


class TestFallbackHonesty(_MeteredBase):
    def test_fallback_receipt_never_claims_namespaces(self):
        orig = runner._namespaces_available
        runner._namespaces_available = lambda: False
        try:
            ex = run_guest("print('fb')")
        finally:
            runner._namespaces_available = orig
        self.assertEqual(ex.outcome["kind"], "completed")
        self.assertEqual(ex.run["isolation"]["mode"], "fallback-subprocess")
        fp = ex.run["environment"]["isolation"]
        self.assertIn("NO namespace isolation", fp)
        self.assertIn("not a microVM", fp)
        self.assertIn("host filesystem paths were not hidden", fp)
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)


def _cli(args, home, timeout=240):
    env = dict(os.environ)
    env["RUNSEAL_HOME"] = home
    env["PYTHONPATH"] = REPO_ROOT
    return subprocess.run(
        [sys.executable, "-m", "runseal.cli"] + args,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )


class TestCliTimeout(_MeteredBase):
    def _script(self, body):
        d = tempfile.mkdtemp(prefix="runseal-fix040-cli-")
        path = os.path.join(d, "job.py")
        with open(path, "w") as f:
            f.write(body)
        return path

    def test_timeout_flag_lets_a_longer_job_finish(self):
        script = self._script("import time\ntime.sleep(20)\nprint('done')\n")
        home = tempfile.mkdtemp(prefix="runseal-fix040-home-")
        out = os.path.join(os.path.dirname(script), "r.json")
        r = _cli(["run", script, "--timeout", "30", "--out", out], home)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("done", r.stdout)

    def test_stopped_run_says_so_cleanly(self):
        script = self._script("import time\ntime.sleep(15)\nprint('never')\n")
        home = tempfile.mkdtemp(prefix="runseal-fix040-home-")
        out = os.path.join(os.path.dirname(script), "r.json")
        r = _cli(["run", script, "--timeout", "3", "--out", out], home)
        self.assertIn("Stopped at the 3 s limit. Raise it with --timeout.", r.stderr)
        self.assertNotIn("killedreceipt", r.stderr.replace("\n", ""))
        self.assertIn("receipt written to", r.stderr)
        self.assertNotIn("never", r.stdout)

    def test_timeout_out_of_range_is_a_plain_failure(self):
        script = self._script("print(1)\n")
        home = tempfile.mkdtemp(prefix="runseal-fix040-home-")
        r = _cli(["run", script, "--timeout", "3601"], home)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("between 1 and 3600", r.stderr)


class TestMcpServer(_MeteredBase):
    def _call(self, name, arguments):
        from runseal.mcp_server import _handle

        resp = _handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        return json.loads(resp["result"]["content"][0]["text"])

    def test_timeout_is_clamped_and_says_so(self):
        result = self._call("run_code", {"code": "print(1)", "timeout": 99999})
        self.assertEqual(result["timeout_applied"], 3600)
        self.assertIn("clamped", result["timeout_note"])
        result = self._call("run_code", {"code": "print(1)", "timeout": 10})
        self.assertEqual(result["timeout_applied"], 10)
        self.assertNotIn("timeout_note", result)

    def test_protocol_negotiation(self):
        from runseal.mcp_server import _handle

        def init(version):
            params = {"protocolVersion": version} if version else {}
            resp = _handle(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}
            )
            return resp["result"]["protocolVersion"]

        self.assertEqual(init("2025-06-18"), "2025-06-18")
        self.assertEqual(init("2025-03-26"), "2025-03-26")
        self.assertEqual(init("2024-11-05"), "2024-11-05")
        self.assertEqual(init("1999-01-01"), "2025-06-18")
        self.assertEqual(init(None), "2025-06-18")


class TestE2BCompatKwargs(_MeteredBase):
    def test_create_accepts_and_ignores_e2b_kwargs(self):
        from runseal.e2b_compat import Sandbox as E2BSandbox

        sbx = E2BSandbox.create(api_key="x")
        ex = sbx.run_code("print(1)")
        self.assertEqual(ex.text, "1")
        self.assertIsNotNone(ex.receipt)
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

        sbx = E2BSandbox.create(
            api_key="x",
            template="base",
            timeout=10,
            metadata={"team": "eval"},
            envs={"A": "1"},
        )
        ex = sbx.run_code("print(2)")
        self.assertEqual(ex.text, "2")
        self.assertEqual(ex.logs.stdout, ["2\n"])


class TestMigrateMappings(unittest.TestCase):
    def _scan_text(self, source):
        from runseal.migrate import format_findings, scan

        d = tempfile.mkdtemp(prefix="runseal-fix040-mig-")
        with open(os.path.join(d, "app.py"), "w") as f:
            f.write(source)
        findings = scan(d)
        return findings, format_findings(findings)

    def test_e2b_migration_names_the_compat_shim(self):
        _, text = self._scan_text(
            "from e2b_code_interpreter import Sandbox\nsbx = Sandbox.create()\n"
        )
        self.assertIn("from runseal.e2b_compat import Sandbox", text)

    def test_runloop_mappings_one_line_each(self):
        findings, text = self._scan_text(
            "from runloop_api_client import RunloopSDK\n"
            "client = RunloopSDK()\n"
            "devbox = client.devboxes.create(name='eval')\n"
            "out = devbox.cmd.exec('ls')\n"
            "res = devbox.execute_sync('ls')\n"
            "devbox.upload_file('/tmp/a.txt', data)\n"
            "data = devbox.download_file('/tmp/a.txt')\n"
            "devbox.shutdown()\n"
        )
        labels = [f["label"] for f in findings]
        for want in (
            "Runloop import",
            "Runloop devbox.create",
            "Runloop exec",
            "Runloop file upload",
            "Runloop file download",
            "Runloop shutdown",
        ):
            self.assertIn(want, labels, labels)
        self.assertIn("Sandbox.create()", text)
        self.assertIn(".run_code(", text)
        self.assertIn("execution.outputs", text)
        self.assertIn("sbx.kill()", text)


class TestTransparencyLogRace(_MeteredBase):
    def test_50_parallel_runs_no_duplicate_indexes(self):
        home = tempfile.mkdtemp(prefix="runseal-fix040-race-")
        # The subject is the transparency log race, not metering:
        # 50 metered seals in one home exceed the 25-run taste by
        # design (and since 0.6.7 the counter is atomic, so the
        # excess refuses). An Eval license in the race home keeps
        # metering out of the way so only the log race is tested.
        issuer_path = os.path.join(
            os.path.dirname(REPO_ROOT), "hidden_files", "license",
            "issuer-private.json")
        if not os.path.exists(issuer_path):
            self.skipTest("issuer key not available")
        with open(issuer_path) as f:
            issuer = json.load(f)
        from runseal import ed25519 as _ed
        from runseal import license as _lic
        doc = {
            "plan": "eval",
            "monthly_allowance": None,
            "expires": int(time.time()) + 30 * 86400,
        }
        seed = bytes.fromhex(issuer["seed_hex"])
        pk = bytes.fromhex(issuer["public_key_hex"])
        doc["signature"] = _ed.signature(
            _lic.canonical_license_bytes(doc), seed, pk).hex()
        with open(os.path.join(home, "license.json"), "w") as f:
            json.dump(doc, f)
        d = tempfile.mkdtemp(prefix="runseal-fix040-race-work-")
        script = os.path.join(d, "sync.py")
        with open(script, "w") as f:
            # Finish in the same instant: the seal calls collide.
            f.write("import time\ntime.sleep(4 - time.time() % 4)\nprint('x')\n")
        env = dict(os.environ)
        env["RUNSEAL_HOME"] = home
        env["PYTHONPATH"] = REPO_ROOT
        procs = []
        for i in range(50):
            procs.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "runseal.cli",
                        "run",
                        script,
                        "--out",
                        os.path.join(d, "r%d.json" % i),
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
        for p in procs:
            self.assertEqual(p.wait(timeout=600), 0)
        with open(os.path.join(home, "transparency.jsonl")) as f:
            entries = [json.loads(line) for line in f if line.strip()]
        self.assertEqual(len(entries), 50)
        indexes = [e["index"] for e in entries]
        self.assertEqual(len(set(indexes)), 50, indexes)
        self.assertEqual(sorted(indexes), list(range(50)))
        r = _cli(
            [
                "evidence-pack",
                os.path.join(d, "r0.json"),
                os.path.join(d, "r49.json"),
                "--out",
                os.path.join(d, "pack.json"),
            ],
            home,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        r = _cli(["verify-pack", os.path.join(d, "pack.json")], home)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("VERDICT: PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
