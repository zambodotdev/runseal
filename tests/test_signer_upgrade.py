"""Regression tests for the signer upgrade wart (fixed in 0.3.1).

The wart: a signer daemon left running by runsealtech 0.2.x keeps
answering on the shared RUNSEAL_HOME socket. Its ping replies
{"ok": true} with no protocol field, so the 0.3.0 client accepted
it as alive, and its seal replies carry the retired envelope under
the "envelope" key, so the client died on r["receipt"] with a bare
KeyError that the runner surfaced as NO VERDICT on every run.

The fix: the daemon ping now carries a protocol version, the client
takes over gracefully from a missing or mismatched protocol daemon
(shutdown op, then SIGTERM to the socket owner on Linux, then a
clear RuntimeError), and the client raises a clear RuntimeError
instead of a bare KeyError when a response key is missing.

The fake old daemon below speaks the 0.2.0 wire protocol faithfully,
as read from the shipped 0.2.0 runseal/signer.py: ping answers
{"ok": true} with NO protocol field, seal answers with the result
under the "envelope" key, pubkey answers with "public_key_hex",
and the "shutdown" op exists (replies ok, then exits).
"""
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import signer  # noqa: E402
from runseal import Sandbox, verify_receipt  # noqa: E402

FAKE_OLD_DAEMON = r'''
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
            resp = {"ok": True}
        elif req.get("op") == "pubkey":
            resp = {"ok": True, "public_key_hex": "ab" * 32}
        elif req.get("op") == "seal":
            resp = {"ok": True, "envelope": {"payloadType": "fake-old-envelope"}}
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


class UpgradeBase(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-upgrade-home-")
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

    def _start_fake_old_daemon(self):
        token = secrets.token_hex(signer.TOKEN_BYTES)
        fd = os.open(
            signer._token_path(self.home),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(fd, "w") as f:
            f.write(token)
        script_dir = tempfile.mkdtemp(prefix="runseal-fake-old-")
        script = os.path.join(script_dir, "fake_old_signer.py")
        with open(script, "w") as f:
            f.write(FAKE_OLD_DAEMON)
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
                return proc, token
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        self.fail("fake old daemon did not start")


class TestUpgradeTakeover(UpgradeBase):
    def test_new_client_seals_against_old_daemon_home(self):
        proc, token = self._start_fake_old_daemon()
        # Sanity: the old daemon answers ping with no protocol field.
        ping = signer._request(self.home, token, {"op": "ping"})
        self.assertTrue(ping.get("ok"))
        self.assertNotIn("protocol", ping)

        sbx = Sandbox.create()
        ex = sbx.run_code("print('sealed after upgrade')")
        self.assertEqual(ex.exit_code, 0)
        self.assertEqual(ex.stdout.strip(), "sealed after upgrade")
        ok, reasons = verify_receipt(ex.receipt)
        self.assertTrue(ok, reasons)

        # The old daemon is gone (it exited on the shutdown op) and
        # the daemon now answering speaks the current protocol.
        self.assertIsNotNone(proc.poll())
        home2, token2 = signer.ensure_signer()
        ping2 = signer._request(home2, token2, {"op": "ping"})
        self.assertEqual(ping2.get("protocol"), signer.PROTOCOL_VERSION)
        self.assertIn("version", ping2)

    def test_compatible_daemon_is_not_restarted(self):
        home, token = signer.ensure_signer()
        sock = signer._socket_path(home)
        inode_before = os.stat(sock).st_ino
        with open(signer._token_path(home)) as f:
            token_file_before = f.read()
        pid_before = None
        if sys.platform.startswith("linux"):
            pid_before = signer._pid_holding_socket(sock)

        home2, token2 = signer.ensure_signer()
        self.assertEqual((home, token), (home2, token2))
        self.assertEqual(os.stat(sock).st_ino, inode_before)
        with open(signer._token_path(home)) as f:
            self.assertEqual(f.read(), token_file_before)
        if pid_before is not None:
            self.assertEqual(signer._pid_holding_socket(sock), pid_before)


class TestMissingResponseKeys(UpgradeBase):
    def test_seal_response_missing_receipt_raises_clear_error(self):
        with mock.patch.object(
            signer, "ensure_signer", return_value=(self.home, "tok")
        ), mock.patch.object(
            signer,
            "_request",
            return_value={"ok": True, "envelope": {"payloadType": "old"}},
        ):
            with self.assertRaises(RuntimeError) as ctx:
                signer.seal_run({"any": "run"})
        self.assertIn("missing the receipt", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, KeyError)

    def test_pubkey_response_missing_key_raises_clear_error(self):
        with mock.patch.object(
            signer, "ensure_signer", return_value=(self.home, "tok")
        ), mock.patch.object(
            signer, "_request", return_value={"ok": True}
        ):
            with self.assertRaises(RuntimeError) as ctx:
                signer.signer_pubkey()
        self.assertIn("missing public_key_hex", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, KeyError)


if __name__ == "__main__":
    unittest.main()
