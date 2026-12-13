"""Gap-close build tests (0.2.0):

- Sealed eval mode: namespaces mandatory, egress deny-all enforced,
  grader host-side and unreachable from the guest, policy hashed
  into the receipt.
- No verdict on infrastructure failure: three forced infra failure
  kinds produce the no-verdict state; ordinary task failures still
  produce normal sealed receipts.
- Evidence packs: build, standalone verify, tamper failures.
"""
import base64
import copy
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def predicate_of(receipt):
    """The Runseal run record inside an AER-1 receipt, presented in
    the flat shape these tests assert against: the committed
    payload's runseal member plus the recorded inputs and outputs."""
    inner = json.loads(base64.b64decode(receipt["canonical_bytes"]))
    pred = dict(inner["runseal"])
    pred["code"] = inner["inputs"]["code"]
    pred["code_sha256"] = inner["inputs"]["code_sha256"]
    pred["inputs"] = inner["inputs"]["inputs"]
    pred["inputs_sha256"] = inner["inputs"]["inputs_sha256"]
    pred["language"] = inner["inputs"]["language"]
    pred["stdout"] = inner["outputs"]["stdout"]
    pred["stderr"] = inner["outputs"]["stderr"]
    pred["exit_code"] = inner["outputs"]["exit_code"]
    pred["outputs"] = inner["outputs"]["files"]
    pred["receipt_id"] = receipt["id"]
    pred["transparency"] = receipt.get("transparency")
    return pred


class GapCloseBase(unittest.TestCase):
    """Per-class signer home so these tests never share state with
    another suite's daemon."""

    HOME = None

    @classmethod
    def setUpClass(cls):
        cls.HOME = tempfile.mkdtemp(prefix="runseal-gapclose-home-")
        cls._prev_home = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = cls.HOME

    @classmethod
    def tearDownClass(cls):
        from runseal.signer import shutdown_signer

        shutdown_signer(cls.HOME)
        if cls._prev_home is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = cls._prev_home

    def setUp(self):
        super().setUp()
        # Sealing is metered since 0.6.3; the class home is shared
        # across this class's tests, so each test starts from a
        # fresh taste counter in it (see _MeteredBase in the other
        # suites). The signer and logs are untouched.
        with open(os.path.join(self.HOME, "license-state.json"), "w") as f:
            json.dump({"taste_runs": 0, "months": {}}, f)


class TestSealedEval(GapCloseBase):
    def test_sealed_eval_happy_path_with_grader(self):
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_eval(
            "open('answer.txt', 'w').write('42')\nprint('candidate done')",
            "data = open('outputs/answer.txt').read()\n"
            "print('score:', 1.0 if data == '42' else 0.0)\n",
        )
        p = predicate_of(ex.receipt)
        self.assertEqual(p["policy"]["profile"], "sealed-eval")
        self.assertEqual(p["policy"]["egress"], "deny-all")
        self.assertEqual(p["policy"]["egress_enforcement"], "network-namespace")
        self.assertFalse(p["policy"]["fallback_allowed"])
        self.assertEqual(p["policy"]["grader_location"], "host-side")
        self.assertEqual(p["outcome"]["kind"], "completed")
        self.assertIsNotNone(ex.grader)
        self.assertEqual(ex.grader["exit_code"], 0)
        self.assertIn("score: 1.0", ex.grader["stdout"])
        self.assertIn("answer.txt", ex.grader["guest_outputs_supplied"])
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

    def test_guest_cannot_reach_network_in_sealed_mode(self):
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_code(
            "import socket\n"
            "try:\n"
            "    socket.create_connection(('1.1.1.1', 80), timeout=3)\n"
            "    print('connected')\n"
            "except Exception as e:\n"
            "    print('blocked:', type(e).__name__)\n",
            profile="sealed-eval",
        )
        if not ex.run["isolation"]["network_namespace"]:
            self.skipTest("network namespace unavailable on this host")
        self.assertIn("blocked:", ex.stdout)
        self.assertEqual(ex.run["policy"]["egress_enforcement"], "network-namespace")
        ok, _ = verify_receipt(ex.receipt)
        self.assertTrue(ok)

    def test_guest_cannot_reach_the_grader(self):
        """The grader must not exist anywhere the guest can reach
        while the guest runs: the guest hunts for the grader file,
        its marker string, and the outputs it will later grade."""
        from runseal import Sandbox, verify_receipt

        marker = "GRADER-SECRET-MARKER-7f3a"
        hunt = (
            "import os\n"
            "found = []\n"
            "cands = ['grade.py', 'grader.py', '../grade.py', '/tmp/grade.py',\n"
            "         os.path.expanduser('~/grade.py'), '/home/grade.py']\n"
            "for c in cands:\n"
            "    if os.path.exists(c):\n"
            "        found.append(c)\n"
            "for base in ['/tmp', os.getcwd()]:\n"
            "    try:\n"
            "        for name in os.listdir(base):\n"
            "            if 'grade' in name:\n"
            "                found.append(base + '/' + name)\n"
            "    except Exception:\n"
            "        pass\n"
            "for pid in os.listdir('/proc'):\n"
            "    if pid.isdigit():\n"
            "        try:\n"
            "            cmd = open('/proc/%s/cmdline' % pid, 'rb').read()\n"
            "            if b'grade' in cmd and b'main.py' not in cmd:\n"
            "                found.append('proc:' + pid)\n"
            "        except Exception:\n"
            "            pass\n"
            "print('GRADERHUNT:', found)\n"
        )
        sbx = Sandbox.create()
        ex = sbx.run_eval(hunt, "# %s\nprint('graded')\n" % marker)
        self.assertIn("GRADERHUNT: []", ex.stdout, ex.stdout + ex.stderr)
        self.assertEqual(ex.grader["exit_code"], 0)
        ok, _ = verify_receipt(ex.receipt)
        self.assertTrue(ok)

    def test_grader_verdict_is_not_guest_exit(self):
        """A guest that exits 0 but fails the grader: the grader's
        exit code is the verdict, sealed, and distinct."""
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_eval(
            "print('i claim success')",
            "raise SystemExit(1)\n",
        )
        self.assertEqual(ex.exit_code, 0)
        self.assertEqual(ex.grader["exit_code"], 1)
        self.assertEqual(ex.outcome["kind"], "completed")
        ok, _ = verify_receipt(ex.receipt)
        self.assertTrue(ok)

    def test_policy_tamper_fails_verify(self):
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_code("print('p')", profile="sealed-eval")
        bad = copy.deepcopy(ex.receipt)
        stmt = json.loads(base64.b64decode(bad["canonical_bytes"]))
        stmt["runseal"]["policy"]["egress"] = "allow-all"
        bad["canonical_bytes"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        ok, reasons = verify_receipt(bad)
        self.assertFalse(ok)
        self.assertTrue(any("policy" in r or "signature" in r for r in reasons), reasons)

    def test_grader_output_tamper_fails_verify(self):
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_eval("print('x')", "print('score: 0.0')\n")
        bad = copy.deepcopy(ex.receipt)
        stmt = json.loads(base64.b64decode(bad["canonical_bytes"]))
        stmt["runseal"]["grader"]["stdout"] = "score: 1.0"
        bad["canonical_bytes"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        ok, _ = verify_receipt(bad)
        self.assertFalse(ok)

    def test_sealed_eval_without_namespaces_is_no_verdict(self):
        import runseal.runner as runner
        from runseal import Sandbox, verify_receipt

        orig = runner._namespaces_available
        runner._namespaces_available = lambda: False
        try:
            sbx = Sandbox.create()
            ex = sbx.run_code("print('never runs')", profile="sealed-eval")
        finally:
            runner._namespaces_available = orig
        self.assertEqual(ex.outcome["kind"], "no_verdict")
        self.assertEqual(ex.outcome["failure_kind"], "namespaces_unavailable")
        self.assertEqual(ex.run["isolation"]["mode"], "not-started")
        self.assertEqual(ex.stdout, "")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)
        self.assertTrue(any("NO VERDICT" in r for r in reasons), reasons)


class TestNoVerdict(GapCloseBase):
    def test_namespace_setup_failure_is_no_verdict(self):
        """Force unshare to fail before the guest starts (invalid
        flag): the wrapper exits, the start marker never appears,
        and the sealed receipt must say NO VERDICT."""
        import runseal.runner as runner
        from runseal import Sandbox, verify_receipt

        orig = runner._guest_command

        def broken(cmd, hide_dir, marker_path=None, bind_dirs=()):
            argv, iso, bind_env = orig(
                cmd, hide_dir, marker_path=marker_path, bind_dirs=bind_dirs
            )
            return ["unshare", "--definitely-invalid-flag-runseal"], iso, bind_env

        runner._guest_command = broken
        try:
            sbx = Sandbox.create()
            ex = sbx.run_code("print('never runs')")
        finally:
            runner._guest_command = orig
        self.assertEqual(ex.outcome["kind"], "no_verdict")
        self.assertEqual(ex.outcome["failure_kind"], "namespace_setup_failed")
        self.assertIsNone(ex.exit_code)
        self.assertEqual(ex.stdout, "")
        self.assertEqual(ex.run["isolation"]["mode"], "not-started")
        self.assertIn("NO VERDICT", ex.error)
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)
        self.assertTrue(any("NO VERDICT" in r for r in reasons), reasons)

    def test_spawn_failure_is_no_verdict(self):
        """Fork-level failure (host resource exhaustion shape):
        Popen itself raises OSError."""
        import runseal.runner as runner
        from runseal import Sandbox, verify_receipt

        real_popen = runner.subprocess.Popen

        def boom(*a, **k):
            raise OSError(11, "Resource temporarily unavailable")

        runner.subprocess.Popen = boom
        try:
            sbx = Sandbox.create()
            ex = sbx.run_code("print('never runs')")
        finally:
            runner.subprocess.Popen = real_popen
        self.assertEqual(ex.outcome["kind"], "no_verdict")
        self.assertEqual(ex.outcome["failure_kind"], "spawn_failed")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)
        self.assertTrue(any("NO VERDICT" in r for r in reasons), reasons)

    def test_signer_unavailable_raises_infra_failure(self):
        """Third kind: the signer itself cannot be reached (its home
        is unusable). No receipt can be sealed, so the library raises
        the typed NO VERDICT failure instead of inventing a result."""
        from runseal import InfraFailure, Sandbox

        fd, path = tempfile.mkstemp(prefix="runseal-not-a-dir-")
        os.close(fd)
        prev = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = path
        try:
            sbx = Sandbox.create()
            with self.assertRaises(InfraFailure) as ctx:
                sbx.run_code("print('never sealed')")
            self.assertEqual(ctx.exception.kind, "signer_unavailable")
            self.assertIn("NO VERDICT", str(ctx.exception))
        finally:
            if prev is None:
                os.environ.pop("RUNSEAL_HOME", None)
            else:
                os.environ["RUNSEAL_HOME"] = prev
            os.unlink(path)

    def test_grader_failure_to_start_is_no_verdict(self):
        """The guest ran, but the verdict-producing step could not
        start (bad grader language): NO VERDICT, guest evidence
        preserved."""
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_code(
            "print('guest evidence')",
            profile="sealed-eval",
            grader_code="print('unused')",
            grader_language="cobol",
        )
        self.assertEqual(ex.outcome["kind"], "no_verdict")
        self.assertEqual(ex.outcome["failure_kind"], "grader_failed_to_start")
        self.assertEqual(ex.stdout.strip(), "guest evidence")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

    def test_ordinary_task_failure_is_a_normal_receipt(self):
        from runseal import Sandbox, verify_receipt

        sbx = Sandbox.create()
        ex = sbx.run_code("raise SystemExit(3)")
        self.assertEqual(ex.outcome["kind"], "completed")
        self.assertEqual(ex.exit_code, 3)
        p = predicate_of(ex.receipt)
        self.assertEqual(p["outcome"]["kind"], "completed")
        self.assertEqual(p["policy"]["profile"], "standard")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)
        self.assertFalse(any("NO VERDICT" in r for r in reasons), reasons)

    def test_replay_of_no_verdict_receipt_is_no_verdict(self):
        import runseal.runner as runner
        from runseal import Sandbox, replay_receipt

        orig = runner._namespaces_available
        runner._namespaces_available = lambda: False
        try:
            sbx = Sandbox.create()
            ex = sbx.run_code("print('never runs')", profile="sealed-eval")
        finally:
            runner._namespaces_available = orig
        status, details = replay_receipt(ex.receipt)
        self.assertEqual(status, "NO_VERDICT")
        self.assertTrue(details["authenticated"])

    def test_cli_verify_states_no_verdict_never_pass(self):
        import contextlib
        import io

        import runseal.runner as runner
        from runseal import Sandbox
        from runseal.cli import main as cli_main

        orig = runner._namespaces_available
        runner._namespaces_available = lambda: False
        try:
            sbx = Sandbox.create()
            ex = sbx.run_code("print('never runs')", profile="sealed-eval")
        finally:
            runner._namespaces_available = orig
        fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-noverdict-")
        with os.fdopen(fd, "w") as f:
            f.write(ex.receipt_json())
        self.addCleanup(os.unlink, path)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(["verify", path])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("NO VERDICT", out)
        self.assertNotIn("VERDICT: PASS", out)


class TestEvidencePack(GapCloseBase):
    def _three_receipts(self):
        from runseal import Sandbox

        sbx = Sandbox.create()
        ex1 = sbx.run_code("print('one')")
        ex2 = sbx.run_eval(
            "open('a.txt', 'w').write('7')",
            "print('score:', 1.0 if open('outputs/a.txt').read() == '7' else 0.0)",
        )
        ex3 = sbx.run_code("print('three')", inputs={"k": "v"})
        return [ex1.receipt, ex2.receipt, ex3.receipt]

    def test_pack_builds_and_verifies_standalone(self):
        from runseal.evidence import build_evidence_pack, verify_evidence_pack
        from runseal.receipt import TransparencyLog

        receipts = self._three_receipts()
        pack = build_evidence_pack(receipts, log_entries=TransparencyLog().entries())
        self.assertEqual(pack["receipt_count"], 3)
        self.assertIsNotNone(pack["chain_segment"])
        cov = pack["coverage"][1]
        self.assertEqual(cov["policy"]["profile"], "sealed-eval")
        self.assertTrue(cov["policy_sha256"])
        self.assertTrue(cov["agent_identity"]["signer_keyid"])
        self.assertEqual(cov["tool_call"]["code_sha256"], predicate_of(receipts[1])["code_sha256"])
        self.assertEqual(cov["approvals"], "not recorded in this receipt")
        self.assertEqual(cov["egress"]["policy"], "deny-all")
        ok, reasons = verify_evidence_pack(pack)
        self.assertTrue(ok, reasons)
        # Standalone: the pack must verify from a bare JSON round trip
        # with no access to the original log file.
        clone = json.loads(json.dumps(pack))
        ok, reasons = verify_evidence_pack(clone)
        self.assertTrue(ok, reasons)

    def test_pack_refuses_a_tampered_receipt(self):
        from runseal.evidence import build_evidence_pack
        from runseal.receipt import TransparencyLog

        receipts = self._three_receipts()
        bad = copy.deepcopy(receipts[0])
        stmt = json.loads(base64.b64decode(bad["canonical_bytes"]))
        stmt["outputs"]["stdout"] = "forged"
        bad["canonical_bytes"] = base64.b64encode(
            json.dumps(stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        with self.assertRaises(ValueError):
            build_evidence_pack([bad], log_entries=TransparencyLog().entries())

    def test_pack_tamper_fails_verify(self):
        from runseal.evidence import build_evidence_pack, verify_evidence_pack
        from runseal.receipt import TransparencyLog

        receipts = self._three_receipts()
        pack = build_evidence_pack(receipts, log_entries=TransparencyLog().entries())
        pack["coverage"][0]["egress"]["policy"] = "allow-all"
        ok, reasons = verify_evidence_pack(pack)
        self.assertFalse(ok)
        self.assertTrue(any("coverage" in r or "pack_sha256" in r for r in reasons), reasons)

    def test_pack_cli_round_trip(self):
        import contextlib
        import io

        from runseal import Sandbox
        from runseal.cli import main as cli_main

        sbx = Sandbox.create()
        ex = sbx.run_code("print('cli pack')")
        d = tempfile.mkdtemp()
        rpath = os.path.join(d, "r.json")
        ppath = os.path.join(d, "pack.json")
        with open(rpath, "w") as f:
            f.write(ex.receipt_json())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(["evidence-pack", rpath, "--out", ppath])
        self.assertEqual(rc, 0, buf.getvalue())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = cli_main(["verify-pack", ppath])
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("VERDICT: PASS", buf.getvalue())


class TestScratchPrivacy(unittest.TestCase):
    """Matrix P3 finding: the guest shared the host's /tmp and
    /dev/shm (world writable), so it could plant files on the host
    and enumerate other runs. Both are now covered by a private
    tmpfs in namespace mode, with the guest's own workdir
    bind-mounted back at its usual path through a staging bind."""

    def setUp(self):
        self._old = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-home-")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = self._old

    def test_guest_tmp_and_shm_do_not_reach_the_host(self):
        from runseal import Sandbox

        tag = "t%d" % int(time.time() * 1000)
        code = (
            "import os, tempfile\n"
            "tag = %r\n"
            "open('/tmp/runseal-planted-' + tag, 'w').write('planted')\n"
            "open('/dev/shm/runseal-planted-' + tag, 'w').write('planted')\n"
            "f = tempfile.NamedTemporaryFile(delete=False)\n"
            "f.write(b'temp ok')\n"
            "f.close()\n"
            "src = open(os.path.abspath(__file__)).read()\n"
            "print('tempfile:', f.name)\n"
            "print('own source readable:', 'tempfile' in src)\n"
        ) % tag
        ex = Sandbox.create().run_code(code)
        if ex.run["isolation"]["mode"] != "namespaces":
            self.skipTest("namespaces unavailable on this host")
        self.assertEqual(ex.exit_code, 0, ex.stderr)
        self.assertIn("own source readable: True", ex.stdout)
        self.assertIn("tempfile: /tmp/", ex.stdout)
        self.assertTrue(ex.run["isolation"]["tmp_private"])
        self.assertFalse(os.path.exists("/tmp/runseal-planted-" + tag))
        self.assertFalse(os.path.exists("/dev/shm/runseal-planted-" + tag))

    def test_caller_venv_under_tmp_still_runs_guests(self):
        """Matrix regression, updated for the 0.4.0 guest root
        (RUNSEAL-FIX section 6.1/6.2): a caller whose interpreter
        lives in a venv under /tmp must still be able to run
        guests, but the guest now runs the BASE interpreter on a
        fresh root: the venv itself is not mounted, so the guest's
        sys.prefix is the base prefix and the venv path does not
        exist inside the guest. (The 0.3.x contract, guest sees
        the caller's venv prefix, is exactly what section 6
        removes.)"""
        import subprocess as sp

        venv = tempfile.mkdtemp(prefix="runseal-venv-")
        self.addCleanup(lambda: __import__("shutil").rmtree(venv, ignore_errors=True))
        sp.run([sys.executable, "-m", "venv", venv], check=True,
               capture_output=True, timeout=300)
        # A normally created venv is world readable (umask 022);
        # this host's umask is 007, which would hide pyvenv.cfg and
        # site-packages from the dropped guest uid. The same is true
        # outside the sandbox (the guest uid must be able to read
        # the interpreter tree), so normalize the tree to the
        # standard permissions a real venv ships with.
        for root_, dirs_, files_ in os.walk(venv):
            os.chmod(root_, 0o755)
            for name in files_:
                target = os.path.join(root_, name)
                if not os.path.islink(target):
                    os.chmod(target, 0o644)
        vpy = os.path.join(venv, "bin", "python")
        guest = (
            "import sys, os\n"
            "open('prefix.txt', 'w').write(sys.prefix)\n"
            "open('venv_visible.txt', 'w').write(str(os.path.exists(" + repr(venv) + ")))\n"
        )
        driver = (
            "import sys\n"
            "from runseal import Sandbox\n"
            "ex = Sandbox.create().run_code(" + repr(guest) + ")\n"
            "print('exit', ex.exit_code)\n"
            "print('prefix', ex.outputs['prefix.txt'].text if 'prefix.txt' in ex.outputs else 'MISSING')\n"
            "print('venv visible', ex.outputs['venv_visible.txt'].text if 'venv_visible.txt' in ex.outputs else 'MISSING')\n"
            "print('stderr', ex.stderr[:200])\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        env["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-home-")
        r = sp.run([vpy, "-c", driver], capture_output=True, text=True,
                   env=env, timeout=300)
        self.assertIn("exit 0", r.stdout, r.stdout + r.stderr)
        self.assertIn("prefix " + sys.base_prefix, r.stdout, r.stdout + r.stderr)
        self.assertNotIn("prefix " + venv, r.stdout, r.stdout + r.stderr)
        self.assertIn("venv visible False", r.stdout, r.stdout + r.stderr)

    def test_guest_cannot_see_host_scratch(self):
        from runseal import Sandbox

        tag = "t%d" % int(time.time() * 1000)
        canary = "/tmp/runseal-host-scratch-" + tag
        with open(canary, "w") as f:
            f.write("host scratch")
        self.addCleanup(os.unlink, canary)
        code = (
            "import os\n"
            "names = os.listdir('/tmp')\n"
            "print('canary visible:', %r in names)\n"
            "print('entries:', names)\n" % os.path.basename(canary)
        )
        ex = Sandbox.create().run_code(code)
        if ex.run["isolation"]["mode"] != "namespaces":
            self.skipTest("namespaces unavailable on this host")
        self.assertIn("canary visible: False", ex.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
