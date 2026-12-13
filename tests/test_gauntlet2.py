"""Regression tests for GAUNTLET-2 findings G2-1, G2-2, G2-3, and
the fork bomb cell of the GAUNTLET-2 dynamic re-run.

G2-1: the host-side output collector must never follow a guest
planted symlink (seed and token theft through the outputs path),
never block on a FIFO or device, and must bound entries and hashes.
G2-2: verify and replay must answer a clean FAIL line and exit 1,
never a traceback, on parseable but hostile receipt shapes.
G2-3: the MCP server must survive non-object JSON-RPC lines.
Fork bomb cell: the guest process cap (RLIMIT_NPROC) must actually
be applied inside the namespaces. It was not: the bootstrap set it
with "ulimit -u", which dash (Debian/Ubuntu's sh) rejects, and the
error went to /dev/null, so the guest inherited the host's limit.
The bootstrap now also runs prlimit on itself; these tests read the
limit back from inside the guest and run a live fork bomb.
"""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import Sandbox, verify_receipt  # noqa: E402
from runseal.canonical import canonical_bytes  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.runner import _collect_outputs  # noqa: E402

CANARY = "runseal-canary-9f3e2a-secret-material-not-for-receipts"
CANARY_SHA = hashlib.sha256(CANARY.encode()).hexdigest()


def _fresh_home(testcase):
    home = tempfile.mkdtemp(prefix="runseal-g2-home-")
    old = os.environ.get("RUNSEAL_HOME")
    os.environ["RUNSEAL_HOME"] = home

    def restore():
        if old is None:
            os.environ.pop("RUNSEAL_HOME", None)
        else:
            os.environ["RUNSEAL_HOME"] = old

    testcase.addCleanup(restore)
    return home


def _canary_file():
    fd, path = tempfile.mkstemp(prefix="runseal-canary-")
    with os.fdopen(fd, "w") as f:
        f.write(CANARY)
    return path


def _real_receipt(testcase):
    _fresh_home(testcase)
    sbx = Sandbox.create()
    ex = sbx.run_code("open('out.txt', 'w').write('real output')\nprint('hi')\n")
    testcase.assertEqual(ex.exit_code, 0)
    return json.loads(ex.receipt_json())


def _write_envelope(testcase, envelope):
    fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-env-")
    with os.fdopen(fd, "w") as f:
        json.dump(envelope, f)
    testcase.addCleanup(os.unlink, path)
    return path


def _run_cli(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = cli_main(argv)
    return rc, buf.getvalue()


def _mutated(testcase, mutate):
    envelope = _real_receipt(testcase)
    statement = json.loads(base64.b64decode(envelope["canonical_bytes"]))
    mutate(statement)
    envelope["canonical_bytes"] = base64.b64encode(canonical_bytes(statement)).decode()
    return envelope


def _mutated_receipt(testcase, mutate):
    envelope = _real_receipt(testcase)
    mutate(envelope)
    return envelope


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


class TestCollectorHostileEntries(unittest.TestCase):
    def test_collector_skips_symlink_fifo_device_and_dirlink(self):
        workdir = tempfile.mkdtemp(prefix="runseal-g2-work-")
        self.addCleanup(__import__("shutil").rmtree, workdir, ignore_errors=True)
        canary = _canary_file()
        self.addCleanup(os.unlink, canary)
        with open(os.path.join(workdir, "good.txt"), "w") as f:
            f.write("legitimate output")
        os.symlink(canary, os.path.join(workdir, "loot.txt"))
        os.mkfifo(os.path.join(workdir, "pipe"))
        os.symlink("/dev/zero", os.path.join(workdir, "zero"))
        outside = tempfile.mkdtemp(prefix="runseal-g2-outside-")
        with open(os.path.join(outside, "secret.txt"), "w") as f:
            f.write(CANARY)
        os.symlink(outside, os.path.join(workdir, "dirlink"))
        outputs = _collect_outputs(workdir, set())
        names = [o["name"] for o in outputs]
        self.assertEqual(names, ["good.txt"])
        blob = json.dumps(outputs)
        self.assertNotIn(CANARY, blob)
        self.assertNotIn(CANARY_SHA, blob)

    def test_collector_bounds_huge_file_hash(self):
        workdir = tempfile.mkdtemp(prefix="runseal-g2-big-")
        self.addCleanup(__import__("shutil").rmtree, workdir, ignore_errors=True)
        big = os.path.join(workdir, "big.bin")
        with open(big, "wb") as f:
            f.write(b"A" * (20 * 1024 * 1024))  # above the 16 MiB hash cap
        outputs = _collect_outputs(workdir, set())
        self.assertEqual(len(outputs), 1)
        entry = outputs[0]
        self.assertEqual(entry["size_bytes"], 20 * 1024 * 1024)
        self.assertTrue(entry["hash_truncated"])
        self.assertIsNone(entry["content"])
        prefix_hash = hashlib.sha256(b"A" * (16 * 1024 * 1024)).hexdigest()
        self.assertEqual(entry["sha256"], prefix_hash)

    def test_guest_symlink_attack_end_to_end(self):
        _fresh_home(self)
        canary = _canary_file()
        self.addCleanup(os.unlink, canary)
        code = (
            "import json, os\n"
            "canary = json.load(open('inputs.json'))['canary']\n"
            "os.symlink(canary, 'loot.txt')\n"
            "os.mkfifo('pipe')\n"
            "open('real.txt', 'w').write('real')\n"
        )
        sbx = Sandbox.create()
        ex = sbx.run_code(code, inputs={"canary": canary})
        names = sorted(ex.outputs)
        self.assertEqual(names, ["real.txt"])
        receipt_text = ex.receipt_json()
        self.assertNotIn(CANARY, receipt_text)
        self.assertNotIn(CANARY_SHA, receipt_text)
        ok, reasons = verify_receipt(json.loads(receipt_text))
        self.assertTrue(ok, reasons)


class TestHostileReceiptShapes(unittest.TestCase):
    def _assert_clean_fail(self, argv, marker):
        rc, text = _run_cli(argv)
        self.assertEqual(rc, 1, text)
        self.assertIn(marker, text)
        self.assertNotIn("Traceback", text)

    def test_shape1_payload_not_an_object(self):
        envelope = _real_receipt(self)
        raw = canonical_bytes([1, 2, 3])
        envelope["canonical_bytes"] = base64.b64encode(raw).decode()
        envelope["output_hash"] = "sha256:" + hashlib.sha256(raw).hexdigest()
        ok, reasons = verify_receipt(envelope)
        self.assertFalse(ok)
        path = _write_envelope(self, envelope)
        self._assert_clean_fail(["verify", path], "VERDICT: FAIL")
        self._assert_clean_fail(["replay", path], "REPLAY: FAIL")

    def test_shape2_outputs_entries_not_objects(self):
        envelope = _mutated(self, lambda s: s["outputs"].__setitem__("files", ["x", "y"]))
        path = _write_envelope(self, envelope)
        self._assert_clean_fail(["verify", path], "VERDICT: FAIL")

    def test_shape3_partial_transparency_object(self):
        envelope = _mutated_receipt(self, lambda r: r.__setitem__("transparency", {"index": 0}))
        path = _write_envelope(self, envelope)
        self._assert_clean_fail(["verify", path], "VERDICT: FAIL")

    def test_shape4_signature_entries_not_objects(self):
        envelope = _mutated_receipt(self, lambda r: r.__setitem__("signatures", [42]))
        path = _write_envelope(self, envelope)
        self._assert_clean_fail(["verify", path], "VERDICT: FAIL")

    def test_shape5_log_with_non_json_line(self):
        envelope = _real_receipt(self)
        path = _write_envelope(self, envelope)
        fd, logpath = tempfile.mkstemp(suffix=".jsonl", prefix="runseal-log-")
        with os.fdopen(fd, "w") as f:
            f.write("this is not json\n")
        self.addCleanup(os.unlink, logpath)
        self._assert_clean_fail(["verify", path, "--log", logpath], "VERDICT: FAIL")

    def test_shape6_log_entries_missing_statement_sha256(self):
        envelope = _real_receipt(self)
        path = _write_envelope(self, envelope)
        fd, logpath = tempfile.mkstemp(suffix=".jsonl", prefix="runseal-log-")
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps({
                "index": 0,
                "receipt_id": "x",
                "prev_hash": "ab" * 32,
                "entry_hash": "cd" * 32,
            }) + "\n")
        self.addCleanup(os.unlink, logpath)
        self._assert_clean_fail(["verify", path, "--log", logpath], "VERDICT: FAIL")


class TestMCPNonObjectLines(unittest.TestCase):
    def test_server_survives_non_object_lines(self):
        home = tempfile.mkdtemp(prefix="runseal-g2-mcp-")
        env = dict(os.environ)
        env["RUNSEAL_HOME"] = home
        env["PYTHONPATH"] = ROOT
        lines = [
            "[1,2,3]",
            "123",
            "null",
            '"x"',
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "runseal.mcp_server"],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        replies = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
        errors = [r for r in replies if r.get("error", {}).get("code") == -32600]
        self.assertEqual(len(errors), 4, replies)
        by_id = {r.get("id"): r for r in replies}
        self.assertIn("result", by_id[1])
        self.assertEqual(by_id[2].get("result"), {})


class TestMigrateHostileTree(unittest.TestCase):
    """Checker cell 10: migrate must never hang or flood on a hostile
    tree (symlink to /dev/zero, FIFO, huge file)."""

    def test_scan_skips_hostile_entries_and_stays_bounded(self):
        from runseal.migrate import scan

        tree = tempfile.mkdtemp(prefix="runseal-g2-migtree-")
        with open(os.path.join(tree, "good.py"), "w") as f:
            f.write("from e2b import Sandbox\n")
        os.symlink("/dev/zero", os.path.join(tree, "evil.py"))
        os.mkfifo(os.path.join(tree, "stuck.py"))
        with open(os.path.join(tree, "big.py"), "w") as f:
            f.write("from e2b import Sandbox\n")
            f.write("# padding line\n" * 200000)  # about 3 MB
            f.write("import daytona\n")  # beyond the 1 MiB scan cap
        findings = scan(tree)
        files = sorted({os.path.basename(f["file"]) for f in findings})
        self.assertEqual(files, ["big.py", "good.py"])
        labels = {(os.path.basename(f["file"]), f["label"]) for f in findings}
        self.assertIn(("good.py", "E2B import"), labels)
        self.assertIn(("big.py", "E2B import"), labels)
        self.assertNotIn(("big.py", "Daytona usage"), labels)


class TestUXErrorPaths(_MeteredBase):
    """Acceptance layer UX bar: every error a real user can hit is
    one plain sentence with a next step, never a traceback."""

    def _code_file(self):
        fd, path = tempfile.mkstemp(suffix=".py", prefix="runseal-ux-")
        with os.fdopen(fd, "w") as f:
            f.write("print('x')\n")
        self.addCleanup(os.unlink, path)
        return path

    def test_run_missing_code_file_is_plain(self):
        rc, text = _run_cli(["run", "/tmp/runseal-definitely-missing.py"])
        self.assertEqual(rc, 1, text)
        self.assertIn("cannot read the code file", text)
        self.assertNotIn("Traceback", text)

    def test_run_bad_inputs_are_plain(self):
        path = self._code_file()
        rc, text = _run_cli(["run", path, "--inputs", "{bad"])
        self.assertEqual(rc, 1, text)
        self.assertIn("not valid JSON", text)
        self.assertNotIn("Traceback", text)
        rc, text = _run_cli(["run", path, "--inputs", "[1]"])
        self.assertEqual(rc, 1, text)
        self.assertIn("must be a JSON object", text)
        self.assertNotIn("Traceback", text)

    def test_verify_missing_and_garbage_are_plain(self):
        rc, text = _run_cli(["verify", "/tmp/runseal-definitely-missing.json"])
        self.assertEqual(rc, 1, text)
        self.assertIn("cannot read", text)
        self.assertNotIn("[Errno", text)
        self.assertNotIn("Traceback", text)
        fd, path = tempfile.mkstemp(suffix=".json", prefix="runseal-ux-")
        with os.fdopen(fd, "w") as f:
            f.write("junk")
        self.addCleanup(os.unlink, path)
        rc, text = _run_cli(["verify", path])
        self.assertEqual(rc, 1, text)
        self.assertIn("not valid JSON", text)
        self.assertNotIn("Traceback", text)

    def test_migrate_missing_folder_is_plain(self):
        rc, text = _run_cli(["migrate", "/tmp/runseal-no-such-folder"])
        self.assertEqual(rc, 1, text)
        self.assertIn("not a folder", text)
        self.assertNotIn("Traceback", text)

    @unittest.skipUnless(importlib.util.find_spec("runseal.evidence"), "0.2.x only")
    def test_grader_and_pack_paths_are_plain(self):
        path = self._code_file()
        rc, text = _run_cli(["run", path, "--grader", "/tmp/runseal-no-grader.py"])
        self.assertEqual(rc, 1, text)
        self.assertIn("cannot read the grader file", text)
        self.assertNotIn("Traceback", text)
        rc, text = _run_cli(["verify-pack", "/tmp/runseal-definitely-missing.json"])
        self.assertEqual(rc, 1, text)
        self.assertIn("cannot read", text)
        self.assertNotIn("Traceback", text)


class TestProcessCapApplied(_MeteredBase):
    def test_guest_reads_back_the_nproc_cap(self):
        _fresh_home(self)
        from runseal.runner import NPROC_CAP

        sbx = Sandbox.create()
        ex = sbx.run_code(
            "import resource\n"
            "soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)\n"
            "print('NPROC', soft, hard)\n"
        )
        self.assertEqual(ex.exit_code, 0, ex.stderr)
        line = [l for l in ex.stdout.splitlines() if l.startswith("NPROC")]
        self.assertEqual(len(line), 1, ex.stdout)
        soft = int(line[0].split()[1])
        self.assertEqual(soft, NPROC_CAP, ex.stdout)

    def test_fork_bomb_is_contained_and_the_run_returns(self):
        _fresh_home(self)
        from runseal.runner import NPROC_CAP

        code = (
            "import os, time\n"
            "n = 0\n"
            "try:\n"
            "    for _ in range(2000):\n"
            "        pid = os.fork()\n"
            "        if pid == 0:\n"
            "            time.sleep(30)\n"
            "            os._exit(0)\n"
            "        n += 1\n"
            "except OSError:\n"
            "    pass\n"
            "print('FORKS', n)\n"
        )
        sbx = Sandbox.create()
        ex = sbx.run_code(code, timeout=20)
        line = [l for l in ex.stdout.splitlines() if l.startswith("FORKS")]
        self.assertEqual(len(line), 1, ex.stdout + ex.stderr)
        forks = int(line[0].split()[1])
        # The cap counts every task of the guest's uid host-wide, so
        # on a busy host the guest may fork fewer; it may never fork
        # more than the cap leaves room for.
        self.assertLessEqual(forks, NPROC_CAP, ex.stdout)
        ok, reasons = verify_receipt(json.loads(ex.receipt_json()))
        self.assertTrue(ok, reasons)
        # And the host lane is healthy afterwards.
        ex2 = sbx.run_code("print('after')\n")
        self.assertEqual(ex2.exit_code, 0)
        self.assertIn("after", ex2.stdout)


if __name__ == "__main__":
    unittest.main()
