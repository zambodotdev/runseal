"""0.6.11: the swarm fixes.

One release, eight adjudicated findings (hidden_files/
swarm-20261223/debate.md):

- A-F2: runseal report dropped a second handed file sharing a
  receipt id, order-dependently. Now the first handed copy
  keeps the verdict row and the second is listed as a SKIPPED
  duplicate naming the conflict, in both orders.
- B2-4: the MCP verify_receipt tool rejected a receipt passed
  as a JSON string. It accepts the string form; the verdict is
  identical to the object form and to the CLI.
- B2-5: an empty --pubkey was silently treated as no pin. The
  CLI refuses it before verifying, and verify_receipt /
  verify_evidence_pack fail it by name.
- C2: a signer daemon from another package version within one
  protocol version was reused, sealing with old code and an
  old version stamp. ensure_signer now takes over from it,
  like it already did for a protocol mismatch.
- C4 + A-F4: _run_grader had no entry-count cap and silently
  omitted outputs it could not copy. It mirrors
  _collect_outputs' MAX_OUTPUT_ENTRIES cap, and the grader
  record counts the omitted entries (guest_outputs_omitted,
  present only when above zero).
- C5: regrade MATCH is the exit-code contract, now stated in
  the docstring and visible in details via
  stdout_matches_sealed and grader_code_matches_sealed.
- C6: release_reservation settled the release month, not the
  reserve month. The reservation records its month; the
  release settles that month across a boundary.
- C7: the MCP run_code result dropped Execution.error, so a
  NO VERDICT run arrived as exit_code null. It carries the
  error line now.
- C10: _read_stream's truncation flag could under-report at
  the exact cap; it is computed from the full decoded length.
- B2-3a: the historical version tests read the declared
  version from pyproject.toml dynamically (in those files;
  this file does the same).
"""
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _declared_version():
    import re

    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as f:
        return re.search(r'(?m)^version = "([^"]+)"', f.read()).group(1)


import runseal  # noqa: E402
from runseal import Sandbox, ed25519, signer, verify_receipt  # noqa: E402
from runseal import license as lic  # noqa: E402
from runseal import mcp_server  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.evidence import verify_evidence_pack  # noqa: E402
from runseal.report import collect_rows, render_report  # noqa: E402
from runseal.runner import MAX_OUTPUT, _read_stream, _run_grader  # noqa: E402

ISSUER_PATH = os.path.join(
    os.path.dirname(ROOT), "hidden_files", "license", "issuer-private.json"
)
ISSUER = None
if os.path.exists(ISSUER_PATH):
    with open(ISSUER_PATH) as f:
        ISSUER = json.load(f)

requires_issuer = unittest.skipUnless(ISSUER, "issuer key not available")

GUEST = {"stdout": "gs", "stderr": "", "exit_code": 0, "timed_out": False}
DUMP_GRADER = "import os\nprint(sorted(os.listdir('outputs')))\n"


class HomeBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-0611-home-")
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


class TestVersion0611(unittest.TestCase):
    def test_version_matches_declared(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


def _tampered_twin(receipt):
    twin = json.loads(json.dumps(receipt))
    payload = json.loads(base64.b64decode(twin["canonical_bytes"]))
    payload["outputs"]["stdout"] = "tampered twin"
    twin["canonical_bytes"] = base64.b64encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    return twin


class TestReportTwins(HomeBase):
    def _seal_and_twin(self):
        sbx = Sandbox.create()
        ex = sbx.run_code("print('genuine')")
        self.assertEqual(ex.exit_code, 0)
        d = tempfile.mkdtemp(prefix="runseal-0611-twins-")
        genuine = os.path.join(d, "genuine.json")
        twin = os.path.join(d, "twin.json")
        with open(genuine, "w") as f:
            f.write(ex.receipt_json())
        with open(twin, "w") as f:
            json.dump(_tampered_twin(ex.receipt), f)
        empty_home = tempfile.mkdtemp(prefix="runseal-0611-empty-")
        return genuine, twin, empty_home

    def test_genuine_first_twin_skipped_and_named(self):
        genuine, twin, home = self._seal_and_twin()
        rows, _ = collect_rows([genuine, twin], home=home)
        verdicts = [r for r in rows if not r.get("skipped_duplicate")]
        skipped = [r for r in rows if r.get("skipped_duplicate")]
        self.assertEqual(len(verdicts), 1)
        self.assertTrue(verdicts[0]["ok"])
        self.assertEqual(len(skipped), 1)
        self.assertIn("SKIPPED", skipped[0]["reasons"][0])
        self.assertIn("twin.json", skipped[0]["reasons"][0])
        page = render_report(rows, 0)
        self.assertIn("SKIPPED", page)
        self.assertIn("skipped as a duplicate", page)

    def test_twin_first_genuine_skipped_and_twin_fails(self):
        genuine, twin, home = self._seal_and_twin()
        rows, _ = collect_rows([twin, genuine], home=home)
        verdicts = [r for r in rows if not r.get("skipped_duplicate")]
        skipped = [r for r in rows if r.get("skipped_duplicate")]
        self.assertEqual(len(verdicts), 1)
        self.assertFalse(verdicts[0]["ok"])
        self.assertEqual(len(skipped), 1)
        self.assertIn("genuine.json", skipped[0]["reasons"][0])


class TestEmptyPin(HomeBase):
    def test_verify_receipt_empty_pin_fails_by_name(self):
        sbx = Sandbox.create()
        ex = sbx.run_code("print('x')")
        ok, reasons = verify_receipt(ex.receipt, pinned_pubkey="")
        self.assertFalse(ok)
        self.assertIn("empty pinned public key", reasons[0])
        ok, reasons = verify_receipt(ex.receipt, pinned_pubkey="   ")
        self.assertFalse(ok)

    def test_verify_pack_empty_pin_fails_by_name(self):
        ok, reasons = verify_evidence_pack({"pack_type": "x"}, pinned_pubkey="")
        self.assertFalse(ok)
        self.assertIn("empty pinned public key", reasons[0])

    def test_cli_verify_empty_pin_refused(self):
        sbx = Sandbox.create()
        ex = sbx.run_code("print('x')")
        d = tempfile.mkdtemp(prefix="runseal-0611-pin-")
        path = os.path.join(d, "r.json")
        with open(path, "w") as f:
            f.write(ex.receipt_json())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli_main(["verify", path, "--pubkey", ""])
        self.assertEqual(rc, 1)
        self.assertIn("empty value", out.getvalue())
        self.assertIn("VERDICT: FAIL", out.getvalue())


class TestMcpVerifyString(HomeBase):
    def test_string_receipt_verifies_like_the_object(self):
        sbx = Sandbox.create()
        ex = sbx.run_code("print('mcp')")
        text_obj, structured_obj = mcp_server._tool_verify_receipt(
            {"receipt": ex.receipt}
        )
        text_str, structured_str = mcp_server._tool_verify_receipt(
            {"receipt": ex.receipt_json()}
        )
        self.assertEqual(structured_obj, structured_str)
        self.assertEqual(structured_str["verdict"], "PASS")
        self.assertEqual(text_obj, text_str)

    def test_string_receipt_bad_json_errors(self):
        with self.assertRaises(ValueError):
            mcp_server._tool_verify_receipt({"receipt": "not json"})


class _FakeEx:
    def __init__(self, error, outcome):
        self.stdout = ""
        self.stderr = ""
        self.exit_code = None
        self.outputs = {}
        self.receipt = {"id": "fake"}
        self.error = error
        self.outcome = outcome


class _FakeSandbox:
    ex = None

    @classmethod
    def create(cls, timeout=60):
        return cls()

    def run_code(self, code, language="python", inputs=None):
        return _FakeSandbox.ex


class TestMcpNoVerdict(HomeBase):
    def test_no_verdict_surfaces_the_error_line(self):
        _FakeSandbox.ex = _FakeEx(
            "NO VERDICT: infrastructure failure (boom): test",
            {"kind": "no_verdict", "failure_kind": "boom", "detail": "test"},
        )
        with mock.patch("runseal.runner.Sandbox", _FakeSandbox):
            result = json.loads(mcp_server._tool_run_code({"code": "print(1)"}))
        self.assertIn("error", result)
        self.assertTrue(result["error"].startswith("NO VERDICT"))

    def test_completed_run_has_no_error_field(self):
        ex = _FakeEx(None, {"kind": "completed"})
        ex.exit_code = 0
        _FakeSandbox.ex = ex
        with mock.patch("runseal.runner.Sandbox", _FakeSandbox):
            result = json.loads(mcp_server._tool_run_code({"code": "print(1)"}))
        self.assertNotIn("error", result)


class TestGraderCapAndOmitted(unittest.TestCase):
    def _workdir_with_files(self, n):
        d = tempfile.mkdtemp(prefix="runseal-0611-grader-")
        for i in range(n):
            with open(os.path.join(d, "f%05d.txt" % i), "w") as f:
                f.write("x")
        return d

    def test_entry_cap_mirrored_and_omission_counted(self):
        from runseal.runner import MAX_OUTPUT_ENTRIES

        d = self._workdir_with_files(MAX_OUTPUT_ENTRIES + 5)
        record, infra = _run_grader(DUMP_GRADER, "python", d, "guest.py", GUEST, 60)
        self.assertIsNone(infra)
        self.assertEqual(len(record["guest_outputs_supplied"]), MAX_OUTPUT_ENTRIES)
        self.assertEqual(record["guest_outputs_omitted"], 5)

    def test_unreadable_output_counted_not_silent(self):
        d = tempfile.mkdtemp(prefix="runseal-0611-grader-")
        with open(os.path.join(d, "kept.txt"), "w") as f:
            f.write("kept")
        victim = os.path.join(d, "victim.txt")
        with open(victim, "w") as f:
            f.write("victim")
        real_lstat = os.lstat

        def flaky(path, *a, **kw):
            if os.fspath(path) == victim:
                raise OSError("vanished")
            return real_lstat(path, *a, **kw)

        with mock.patch("os.lstat", side_effect=flaky):
            record, infra = _run_grader(DUMP_GRADER, "python", d, "guest.py", GUEST, 60)
        self.assertIsNone(infra)
        self.assertEqual(record["guest_outputs_supplied"], ["kept.txt"])
        self.assertEqual(record["guest_outputs_omitted"], 1)

    def test_ordinary_run_record_has_no_omitted_field(self):
        d = self._workdir_with_files(2)
        record, infra = _run_grader(DUMP_GRADER, "python", d, "guest.py", GUEST, 60)
        self.assertIsNone(infra)
        self.assertEqual(len(record["guest_outputs_supplied"]), 2)
        self.assertNotIn("guest_outputs_omitted", record)


class TestReadStreamTruncation(unittest.TestCase):
    def _stream(self, data):
        fd, path = tempfile.mkstemp(prefix="runseal-0611-stream-")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return _read_stream(path)

    def test_exactly_at_cap_is_not_truncated(self):
        text, _h, total, truncated = self._stream(b"a" * MAX_OUTPUT)
        self.assertFalse(truncated)
        self.assertEqual(len(text), MAX_OUTPUT)
        self.assertEqual(total, MAX_OUTPUT)

    def test_one_char_past_cap_is_truncated(self):
        text, _h, _t, truncated = self._stream(b"a" * (MAX_OUTPUT + 1))
        self.assertTrue(truncated)
        self.assertEqual(len(text), MAX_OUTPUT)

    def test_multibyte_char_split_at_the_cap(self):
        # MAX_OUTPUT - 1 ascii chars plus one 2-byte char: the
        # decoded text lands exactly at the cap, split across
        # the 64 KiB read boundary, and is complete.
        data = b"a" * (MAX_OUTPUT - 1) + "é".encode("utf-8")
        text, _h, _t, truncated = self._stream(data)
        self.assertFalse(truncated)
        self.assertEqual(len(text), MAX_OUTPUT)
        self.assertTrue(text.endswith("é"))
        # One more char behind it and the flag must say so.
        text, _h, _t, truncated = self._stream(data + b"b")
        self.assertTrue(truncated)
        self.assertEqual(len(text), MAX_OUTPUT)


@requires_issuer
class TestReserveReleaseAcrossMonths(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-0611-license-")
        doc = {
            "plan": "starter",
            "monthly_allowance": lic.PLAN_ALLOWANCES["starter"],
            "expires": int(time.time()) + 400 * 86400,
        }
        seed = bytes.fromhex(ISSUER["seed_hex"])
        pk = bytes.fromhex(ISSUER["public_key_hex"])
        doc["signature"] = ed25519.signature(
            lic.canonical_license_bytes(doc), seed, pk
        ).hex()
        with open(os.path.join(self.home, "license.json"), "w") as f:
            json.dump(doc, f)

    def _state(self):
        with open(os.path.join(self.home, "license-state.json")) as f:
            return json.load(f)

    def test_release_settles_the_reserve_month(self):
        # 2027-01-31 23:59:59 UTC and 2027-02-01 00:00:01 UTC.
        import calendar

        jan_end = calendar.timegm((2027, 1, 31, 23, 59, 59))
        feb_start = calendar.timegm((2027, 2, 1, 0, 0, 1))
        self.assertEqual(lic._month_key(jan_end), "2027-01")
        self.assertEqual(lic._month_key(feb_start), "2027-02")
        lic.gate_or_raise(home=self.home, now=jan_end, reserve=True)
        state = self._state()
        self.assertEqual(state["months"].get("2027-01"), 1)
        lic.release_reservation(home=self.home, now=feb_start)
        state = self._state()
        self.assertEqual(state["months"].get("2027-01"), 0)
        self.assertEqual(state["months"].get("2027-02", 0), 0)
        self.assertEqual(state.get("pending_month_reservations"), [])


FAKE_NEWER_DAEMON = r'''
import json
import os
import secrets
import socket
import sys
import threading

token = sys.stdin.readline().strip()
home = os.environ["RUNSEAL_HOME"]
sock_path = os.path.join(home, "signer.sock")
try:
    os.unlink(sock_path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(16)

def handle(conn):
    try:
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = conn.recv(1 << 22)
            if not chunk:
                return
            buf += chunk
        req = json.loads(buf.decode())
        if not secrets.compare_digest(str(req.get("token", "")), token):
            resp = {"ok": False, "error": "bad token"}
        elif req.get("op") == "ping":
            resp = {"ok": True, "protocol": 3, "version": "0.0.0-old"}
        elif req.get("op") == "pubkey":
            resp = {"ok": True, "public_key_hex": "ab" * 32}
        elif req.get("op") == "seal":
            resp = {"ok": True, "envelope": {"payloadType": "fake"}}
        elif req.get("op") == "shutdown":
            conn.sendall(b'{"ok": true}\n')
            conn.close()
            srv.close()
            os._exit(0)
        else:
            resp = {"ok": False, "error": "unknown op"}
        conn.sendall((json.dumps(resp) + "\n").encode())
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

while True:
    try:
        conn, _ = srv.accept()
    except OSError:
        break
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
'''


class TestSignerVersionTakeover(HomeBase):
    def test_same_protocol_other_version_daemon_is_taken_over(self):
        token = "cd" * 32
        fd = os.open(
            signer._token_path(self.home),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(fd, "w") as f:
            f.write(token)
        script_dir = tempfile.mkdtemp(prefix="runseal-0611-fake-")
        script = os.path.join(script_dir, "fake_signer.py")
        with open(script, "w") as f:
            f.write(FAKE_NEWER_DAEMON)
        env = dict(os.environ)
        env["RUNSEAL_HOME"] = self.home
        proc = subprocess.Popen(
            [sys.executable, script],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
            env=env,
        )
        proc.stdin.write((token + "\n").encode())
        proc.stdin.close()
        deadline = time.time() + 10
        while time.time() < deadline:
            if signer.signer_alive(self.home, token):
                break
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        ping = signer._request(self.home, token, {"op": "ping"})
        self.assertEqual(ping.get("version"), "0.0.0-old")

        sbx = Sandbox.create()
        ex = sbx.run_code("print('sealed by the current version')")
        self.assertEqual(ex.exit_code, 0)
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)
        self.assertEqual(ex.receipt["tool"]["version"], runseal.__version__)
        self.assertIsNotNone(proc.poll())
        _home2, token2 = signer.ensure_signer()
        ping2 = signer._request(_home2, token2, {"op": "ping"})
        self.assertEqual(ping2.get("version"), runseal.__version__)


class TestRegradeContract(HomeBase):
    def test_match_is_exit_code_and_details_say_more(self):
        grader = "print('grade: pass')\n"
        sbx = Sandbox.create()
        ex = sbx.run_code(
            "print('answer')", grader_code=grader, grader_language="python"
        )
        self.assertEqual(ex.exit_code, 0)
        from runseal.regrade import regrade_receipt

        # Same grader: MATCH, and both stricter readings hold.
        status, details = regrade_receipt(ex.receipt, grader)
        self.assertEqual(status, "MATCH")
        self.assertTrue(details["stdout_matches_sealed"])
        self.assertTrue(details["grader_code_matches_sealed"])
        # A different grader that exits with the same code but
        # prints something else: still MATCH (the grade is the
        # exit code), with the details saying the stdout and the
        # code both differ.
        other = "print('a different grader entirely')\n"
        status, details = regrade_receipt(ex.receipt, other)
        self.assertEqual(status, "MATCH")
        self.assertFalse(details["stdout_matches_sealed"])
        self.assertFalse(details["grader_code_matches_sealed"])
        # A grader exiting nonzero DIVERGES.
        status, _d = regrade_receipt(ex.receipt, "import sys\nsys.exit(1)\n")
        self.assertEqual(status, "DIVERGED")


if __name__ == "__main__":
    unittest.main()
