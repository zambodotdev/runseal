"""0.5.6: execution_context dropped (F1.4) and the signer protocol bump.

Covered:
- A freshly sealed receipt carries no execution_context member. The
  member sat outside the signed payload and the metadata block, no
  verifier checked it, and it only duplicated the signed
  runseal.environment record.
- A 0.5.5-shaped receipt (the member re-added, and with its value
  tampered) still verifies PASS: the member was never load-bearing,
  in either direction.
- The signer wire protocol is version 3, and a protocol-2 daemon
  (the 0.5.5 daemon shape) is taken over, not reused, so an upgraded
  install actually stops emitting the dropped member.
"""
import copy
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import signer  # noqa: E402
from runseal import Sandbox, verify_receipt  # noqa: E402


class HomeBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-056-home-")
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


class TestNoExecutionContext(HomeBase):
    def _seal(self):
        ex = Sandbox.create(timeout=15).run_code("print('hello 0.5.6')")
        self.assertEqual(ex.exit_code, 0)
        return ex.receipt

    def test_fresh_receipt_has_no_execution_context(self):
        receipt = self._seal()
        self.assertNotIn("execution_context", receipt)
        ok, reasons = verify_receipt(receipt)
        self.assertTrue(ok, reasons)

    def test_055_shape_still_verifies(self):
        receipt = self._seal()
        old = copy.deepcopy(receipt)
        old["execution_context"] = {
            "environment": "runseal-mvp-subprocess (namespace isolation)"
        }
        ok, reasons = verify_receipt(old)
        self.assertTrue(ok, reasons)

    def test_tampered_member_still_verifies(self):
        # The member was never read by any verifier, so editing it on
        # an old receipt changes nothing. That is the pre-existing
        # 0.5.5 property the site note discloses; 0.5.6 removes the
        # member from new receipts rather than pretending to check it.
        receipt = self._seal()
        old = copy.deepcopy(receipt)
        old["execution_context"] = {"environment": "forged (nowhere)"}
        ok, reasons = verify_receipt(old)
        self.assertTrue(ok, reasons)


FAKE_055_DAEMON = r'''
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
            resp = {"ok": True, "protocol": 2, "version": "0.5.5"}
        elif req.get("op") == "pubkey":
            resp = {"ok": True, "public_key": "ab" * 32}
        elif req.get("op") == "seal":
            resp = {"ok": True, "envelope": {"payloadType": "fake-055"}}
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


class TestProtocolBump(HomeBase):
    def test_protocol_version_is_3(self):
        self.assertEqual(signer.PROTOCOL_VERSION, 3)

    def test_protocol2_daemon_is_taken_over(self):
        token = secrets.token_hex(16)
        fd = os.open(
            signer._token_path(self.home),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(fd, "w") as f:
            f.write(token)
        script_dir = tempfile.mkdtemp(prefix="runseal-fake-055-")
        script = os.path.join(script_dir, "fake_055_signer.py")
        with open(script, "w") as f:
            f.write(FAKE_055_DAEMON)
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
        else:
            self.fail("fake 0.5.5 daemon did not start")
        # Sanity: the fake daemon answers ping with protocol 2.
        ping = signer._request(self.home, token, {"op": "ping"})
        self.assertEqual(ping.get("protocol"), 2)

        ex = Sandbox.create(timeout=15).run_code("print('sealed by 0.5.6')")
        self.assertEqual(ex.exit_code, 0)
        self.assertNotIn("execution_context", ex.receipt)
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

        # The protocol-2 daemon exited on the shutdown op, and the
        # daemon now answering speaks the current protocol.
        self.assertIsNotNone(proc.poll())
        home2, token2 = signer.ensure_signer()
        ping2 = signer._request(home2, token2, {"op": "ping"})
        self.assertEqual(ping2.get("protocol"), signer.PROTOCOL_VERSION)


if __name__ == "__main__":
    unittest.main()
