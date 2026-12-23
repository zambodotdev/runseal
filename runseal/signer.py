"""Runseal signer daemon: the only process that ever touches the key.

Why this exists (audit finding B1): in the first MVP the library
process held the Ed25519 seed in a file the measured guest code could
also read, because the guest ran as the same user with no namespace
separation. Guest code read the seed and could seal its own receipts.

The design now:

- The seed lives in a key file inside RUNSEAL_HOME (directory mode
  0700, file mode 0600) and is loaded only by this daemon, a separate
  long lived process started by the first host side call.
- Host code talks to the daemon over a Unix socket in the same
  directory, authenticated by a per-install token stored next to the
  socket (mode 0600). The token is never placed in any environment
  variable, and the daemon's directory is hidden from guest code by
  the runner's mount namespace (see runner.py), so the guest can see
  neither the key, the token, nor the socket.
- The daemon does the whole sealing job itself: it rebuilds the
  statement from the run record, recomputing every hash from the
  content it was handed, appends the transparency log entry, embeds
  it, and signs. Host code never signs, and neither can the guest.

Honest limit, stated in the trust center too: this is a local runner.
Any process running as your own user, outside a Runseal run, that
reads your token file can ask your signer to seal things, the same
trust you extend to an ssh-agent. What the guest inside a run cannot
do is reach any of it. Production moves the key into a KMS or HSM
behind the hosted recorder; see ARCHITECTURE.md.
"""
import hashlib
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

TOKEN_BYTES = 32

# Largest single protocol message, either direction (0.5.1,
# security swarm finding): the daemon's read loop buffered an
# unterminated request without bound, so any same-user process
# could grow the daemon's memory at will by holding a connection
# open and streaming. A seal request carries a run record whose
# sealed contents are themselves capped (megabytes at most), so
# 64 MiB is generous headroom; past it the connection is dropped.
MAX_MESSAGE_BYTES = 64 * 1024 * 1024

# Wire protocol version between the host side client and the signer
# daemon. Version 1 is the AER-1 protocol: a seal response carries
# the receipt under the "receipt" key. Version 2 adds the
# "checkpoint" op (a signed statement of the log head). Daemons
# from runsealtech 0.2.x predate versioning: their ping answers
# with no protocol field at all and their seal response carries
# the retired envelope under the "envelope" key, so a current
# client sealing against one died with a bare KeyError and the run
# surfaced as NO VERDICT. The client now checks the protocol on
# ping and takes over from an incompatible daemon instead (see
# ensure_signer).
# Version 3 (0.5.6) changes no wire shape: it exists so a pre-0.5.6
# daemon, whose sealing code still emits the dropped
# execution_context member, is taken over instead of reused.
# Since 0.6.11 the client also takes over from a daemon whose
# package version differs from its own, within one protocol
# version: sealing runs daemon-side and stamps the receipt with
# the daemon's version, so a daemon left running across an
# upgrade would seal new runs with old code and an old version
# stamp (swarm finding C2). The daemon's state (key file,
# transparency log) lives on disk in the home, not in daemon
# memory, so the takeover loses nothing.
PROTOCOL_VERSION = 3

from ._version import __version__ as _CLIENT_VERSION


def key_dir():
    d = os.environ.get("RUNSEAL_HOME") or os.path.join(os.path.expanduser("~"), ".runseal")
    d = os.path.realpath(d)
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


# AF_UNIX sun_path holds at most 108 bytes including the NUL, so a
# socket path longer than 107 bytes cannot bind: a RUNSEAL_HOME
# under a deep path (roughly 100+ characters) killed the daemon
# with a raw "AF_UNIX path too long" (deep-audit robustness note).
# The fix, as recorded there: a shorter socket location under the
# system temp dir, keyed by a hash of the home path. The token
# still lives in the home directory and still gates every request,
# and the socket file itself is mode 0600, so the trust model (the
# ssh-agent model in the module docstring) is unchanged.
_MAX_SOCKET_PATH_BYTES = 107


def _socket_path(home=None):
    home = home or key_dir()
    path = os.path.join(home, "signer.sock")
    if len(os.fsencode(path)) <= _MAX_SOCKET_PATH_BYTES:
        return path
    digest = hashlib.sha256(
        os.fsencode(os.path.realpath(home))
    ).hexdigest()[:16]
    return os.path.join(
        tempfile.gettempdir(), "runseal-signer-%s.sock" % digest
    )


def _token_path(home=None):
    return os.path.join(home or key_dir(), "signer.token")


def _read_token(home):
    try:
        with open(_token_path(home)) as f:
            return f.read().strip()
    except Exception:
        return None


def _request(home, token, payload, timeout=30):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(_socket_path(home))
        msg = dict(payload)
        msg["token"] = token
        sock.sendall((json.dumps(msg) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = sock.recv(1 << 20)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_MESSAGE_BYTES:
                raise RuntimeError(
                    "signer response exceeded %d bytes" % MAX_MESSAGE_BYTES
                )
        return json.loads(buf.decode())
    finally:
        sock.close()


def signer_alive(home=None, token=None):
    home = home or key_dir()
    token = token or _read_token(home)
    if not token:
        return False
    try:
        r = _request(home, token, {"op": "ping"}, timeout=3)
        return bool(r.get("ok"))
    except Exception:
        return False


def _ping(home, token):
    """Full ping response dict, or None when nothing compatible
    answers. Unlike signer_alive this keeps the protocol and version
    fields, which the upgrade check in ensure_signer needs."""
    if not token:
        return None
    try:
        return _request(home, token, {"op": "ping"}, timeout=3)
    except Exception:
        return None


def _wait_until_dead(home, token, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if not signer_alive(home, token):
            return True
        time.sleep(0.1)
    return not signer_alive(home, token)


def _pid_holding_socket(sock_path):
    """Linux only: the pid listening on a Unix socket, found by
    matching the socket inode in /proc/net/unix against the fd
    links under /proc. Returns None when it cannot be determined."""
    inode = None
    try:
        with open("/proc/net/unix") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 8 and parts[-1] == sock_path:
                    inode = parts[6]
                    break
    except Exception:
        return None
    if inode is None:
        return None
    target = "socket:[%s]" % inode
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except Exception:
        return None
    for pid in pids:
        if int(pid) == os.getpid():
            continue
        fd_dir = os.path.join("/proc", pid, "fd")
        try:
            fds = os.listdir(fd_dir)
        except Exception:
            continue
        for fd in fds:
            try:
                if os.readlink(os.path.join(fd_dir, fd)) == target:
                    return int(pid)
            except Exception:
                continue
    return None


def _take_over_stale_daemon(home, token):
    """Stop an incompatible daemon that is answering on home's
    socket, politely first (its own shutdown op, which old daemons
    already support), then by SIGTERM to the socket owner on
    Linux. Raises a clear RuntimeError when it will not die."""
    try:
        _request(home, token, {"op": "shutdown"}, timeout=5)
    except Exception:
        pass
    if _wait_until_dead(home, token, 5):
        return
    if sys.platform.startswith("linux"):
        pid = _pid_holding_socket(_socket_path(home))
        if pid is not None:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass
            if _wait_until_dead(home, token, 5):
                return
    raise RuntimeError(
        "a stale runseal signer daemon from an incompatible version "
        "is still answering on %s and would not stop. Kill the "
        "process listening on that socket, or remove the directory "
        "%s, then retry." % (_socket_path(home), home)
    )


def ensure_signer(home=None):
    """Start the signer daemon if it is not already answering.

    Returns (home, token). Serialized with a lock file so two host
    processes starting at once do not spawn two daemons.
    """
    home = home or key_dir()
    import fcntl

    lock_path = os.path.join(home, "signer.lock")
    with open(lock_path, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        token = _read_token(home)
        if token:
            ping = _ping(home, token)
            if ping and ping.get("ok"):
                if (
                    ping.get("protocol") == PROTOCOL_VERSION
                    and ping.get("version") == _CLIENT_VERSION
                ):
                    return home, token
                # A daemon answers but speaks another protocol (a
                # missing field means a pre versioning 0.2.x daemon)
                # or is another package version within this
                # protocol (a missing version field means a daemon
                # from before the field existed, stale by
                # definition). Never seal against it: take over
                # gracefully, still under the flock, then start a
                # fresh daemon below.
                _take_over_stale_daemon(home, token)
        token = secrets.token_hex(TOKEN_BYTES)
        fd = os.open(_token_path(home), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(token)
        try:
            os.unlink(_socket_path(home))
        except FileNotFoundError:
            pass
        log_path = os.path.join(home, "signer.log")
        log = open(log_path, "ab")
        pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pythonpath = pkg_parent
        if os.environ.get("PYTHONPATH"):
            pythonpath = pkg_parent + os.pathsep + os.environ["PYTHONPATH"]
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "RUNSEAL_HOME": home,
            "PYTHONPATH": pythonpath,
            "LANG": "C.UTF-8",
        }
        if os.environ.get("RUNSEAL_CHECKPOINT_EVERY"):
            env["RUNSEAL_CHECKPOINT_EVERY"] = os.environ["RUNSEAL_CHECKPOINT_EVERY"]
        proc = subprocess.Popen(
            [sys.executable, "-m", "runseal.signer", "--serve"],
            stdin=subprocess.PIPE,
            stdout=log,
            stderr=log,
            env=env,
            start_new_session=True,
            cwd=home,
        )
        log.close()
        proc.stdin.write((token + "\n").encode())
        proc.stdin.close()
        deadline = time.time() + 15
        while time.time() < deadline:
            if signer_alive(home, token):
                return home, token
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        raise RuntimeError(
            "runseal signer daemon failed to start; see %s" % log_path
        )


def seal_run(run):
    """Client: ask the daemon to seal a run record. Returns the receipt."""
    home, token = ensure_signer()
    r = _request(home, token, {"op": "seal", "run": run}, timeout=60)
    if not r.get("ok"):
        raise RuntimeError("signer refused to seal: %s" % r.get("error"))
    receipt = r.get("receipt")
    if receipt is None:
        raise RuntimeError(
            "signer seal response is missing the receipt (response "
            "keys: %s); the signer daemon is likely an incompatible "
            "older version. Restart it or remove the signer home "
            "and retry." % ", ".join(sorted(r.keys()))
        )
    return receipt


def log_checkpoint():
    """Client: ask the daemon for a signed checkpoint of the
    transparency log's current head ({log_id, count, head_hash,
    at} plus the signature). The daemon is the only process that
    can sign it, and it reads the head from the log it owns."""
    home, token = ensure_signer()
    r = _request(home, token, {"op": "checkpoint"}, timeout=10)
    if not r.get("ok"):
        raise RuntimeError("signer checkpoint failed: %s" % r.get("error"))
    record = r.get("checkpoint")
    if record is None:
        raise RuntimeError(
            "signer checkpoint response is missing the checkpoint "
            "(response keys: %s); the signer daemon is likely an "
            "incompatible older version. Restart it or remove the "
            "signer home and retry." % ", ".join(sorted(r.keys()))
        )
    return record


def signer_pubkey():
    home, token = ensure_signer()
    r = _request(home, token, {"op": "pubkey"}, timeout=10)
    if not r.get("ok"):
        raise RuntimeError("signer pubkey failed: %s" % r.get("error"))
    pubkey = r.get("public_key_hex")
    if pubkey is None:
        raise RuntimeError(
            "signer pubkey response is missing public_key_hex "
            "(response keys: %s); the signer daemon is likely an "
            "incompatible older version. Restart it or remove the "
            "signer home and retry." % ", ".join(sorted(r.keys()))
        )
    return pubkey


def shutdown_signer(home=None):
    home = home or key_dir()
    token = _read_token(home)
    if not token:
        return False
    try:
        r = _request(home, token, {"op": "shutdown"}, timeout=5)
        return bool(r.get("ok"))
    except Exception:
        return False


# ---------------------------------------------------------------- daemon

def _serve():
    token = sys.stdin.readline().strip()
    if not token:
        print("signer: no token on stdin, exiting", file=sys.stderr)
        return 1
    from . import receipt as receipt_mod
    from ._version import __version__ as _daemon_version

    home = key_dir()
    seed, pk = receipt_mod.load_or_create_keypair()
    log = receipt_mod.TransparencyLog()
    sock_path = _socket_path(home)
    try:
        os.unlink(sock_path)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o600)
    srv.listen(16)
    print("signer: listening on %s, pubkey %s" % (sock_path, pk.hex()), flush=True)

    def handle(conn):
        try:
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = conn.recv(1 << 22)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > MAX_MESSAGE_BYTES:
                    return
            req = json.loads(buf.decode())
            if not secrets.compare_digest(str(req.get("token", "")), token):
                resp = {"ok": False, "error": "bad token"}
            elif req.get("op") == "ping":
                resp = {"ok": True, "protocol": PROTOCOL_VERSION, "version": _daemon_version}
            elif req.get("op") == "pubkey":
                resp = {"ok": True, "public_key_hex": pk.hex()}
            elif req.get("op") == "checkpoint":
                try:
                    entries = log.entries()
                    head_hash = (
                        entries[-1]["entry_hash"] if entries else receipt_mod.GENESIS_HASH
                    )
                    record = receipt_mod.sign_log_checkpoint(
                        receipt_mod.log_id_for(pk),
                        len(entries),
                        head_hash,
                        int(time.time()),
                        seed,
                        pk,
                    )
                    resp = {"ok": True, "checkpoint": record}
                except Exception as e:
                    resp = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
            elif req.get("op") == "seal":
                try:
                    rcpt = receipt_mod.seal_run_core(
                        req["run"], seed, pk, log=log, signer_mode="separate-process-daemon"
                    )
                    resp = {"ok": True, "receipt": rcpt}
                except Exception as e:
                    resp = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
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
            return 0
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if "--serve" in argv:
        return _serve()
    print("runseal.signer is a daemon module; it is started by the library", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
