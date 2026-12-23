"""0.5.12: the deep-sweep release.

1. Canonical point decoding: _decodepoint rejects non-canonical
   y (y >= q). Before this release the pure-Python decoder
   accepted the y = q and y = q + 1 encodings (measured first-hand
   by the discovery controls; conceded in the open to
   verlet_math), and checkvalid could return True under an alias
   construction. Genuine signatures and the corpus behavior are
   unchanged: canonical encodings always carry y < q.
2. Signer socket on deep homes: when RUNSEAL_HOME is so deep
   that <home>/signer.sock would exceed the AF_UNIX path limit,
   the socket moves to a short deterministic path under the
   system temp dir keyed by a hash of the home path (the
   deep-audit laneA fix), and the daemon starts and seals there.
3. The MCP descriptions carry the completed verdict-claim
   intake (grader code, reference solution, PayPal transaction
   ID and date), matching the other agent surfaces.
4. --version prints 0.5.13.
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest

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

from runseal import ed25519, signer  # noqa: E402
from runseal.cli import main as cli_main  # noqa: E402
from runseal.mcp_server import TOOLS  # noqa: E402

INTAKE = (
    "quote verdict and the $49 amount and include your grader "
    "code, your reference solution, the PayPal transaction ID "
    "and the date on the PayPal receipt."
)


def _decode_y(enc):
    return sum(2 ** i * ed25519._bit(enc, i) for i in range(0, ed25519.b - 1))


def _encode_y(y, sign):
    return (y | (sign << 255)).to_bytes(32, "little")


class TestCanonicalDecoding(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32, 64))
        self.pk = ed25519.publickey(self.seed)
        self.msg = b"canonical decoding control"
        self.sig = ed25519.signature(self.msg, self.seed, self.pk)

    def test_genuine_signature_still_verifies(self):
        self.assertTrue(ed25519.checkvalid(self.sig, self.msg, self.pk))

    def test_decodepoint_rejects_y_equal_q(self):
        enc = _encode_y(ed25519.q, 0)
        with self.assertRaises(ValueError):
            ed25519._decodepoint(enc)

    def test_decodepoint_rejects_y_equal_q_plus_1(self):
        enc = _encode_y(ed25519.q + 1, 0)
        with self.assertRaises(ValueError):
            ed25519._decodepoint(enc)

    def test_decodepoint_rejects_aliased_genuine_y(self):
        y = _decode_y(self.pk)
        sign = ed25519._bit(self.pk, ed25519.b - 1)
        if y + ed25519.q < 2 ** 255:
            with self.assertRaises(ValueError):
                ed25519._decodepoint(_encode_y(y + ed25519.q, sign))

    def test_checkvalid_false_under_aliased_pk(self):
        y = _decode_y(self.pk)
        sign = ed25519._bit(self.pk, ed25519.b - 1)
        if y + ed25519.q < 2 ** 255:
            alias_pk = _encode_y(y + ed25519.q, sign)
            self.assertNotEqual(alias_pk, self.pk)
            self.assertFalse(ed25519.checkvalid(self.sig, self.msg, alias_pk))
            # The self-consistent construction: a signature made
            # with the aliased bytes in the hash input must not
            # verify under the alias either.
            sig_alias = ed25519.signature(self.msg, self.seed, alias_pk)
            self.assertFalse(ed25519.checkvalid(sig_alias, self.msg, alias_pk))

    def test_checkvalid_false_under_aliased_r(self):
        r_enc, s_enc = self.sig[:32], self.sig[32:]
        y = _decode_y(r_enc)
        sign = ed25519._bit(r_enc, ed25519.b - 1)
        if y + ed25519.q < 2 ** 255:
            alias_sig = _encode_y(y + ed25519.q, sign) + s_enc
            self.assertFalse(ed25519.checkvalid(alias_sig, self.msg, self.pk))

    def test_checkvalid_false_for_boundary_pk_encodings(self):
        for y in (ed25519.q, ed25519.q + 1):
            for sign in (0, 1):
                self.assertFalse(
                    ed25519.checkvalid(self.sig, self.msg, _encode_y(y, sign))
                )

    def test_signature_sweep_genuine_pass_tamper_fail(self):
        for i in range(8):
            seed = bytes([i] * 32)
            pk = ed25519.publickey(seed)
            msg = ("sweep %d" % i).encode()
            sig = ed25519.signature(msg, seed, pk)
            self.assertTrue(ed25519.checkvalid(sig, msg, pk))
            bad = bytearray(sig)
            bad[10] ^= 1
            self.assertFalse(ed25519.checkvalid(bytes(bad), msg, pk))


class TestSignerSocketPath(unittest.TestCase):
    def test_short_home_keeps_natural_path(self):
        home = os.path.join(tempfile.gettempdir(), "rs-short-home")
        self.assertEqual(
            signer._socket_path(home), os.path.join(home, "signer.sock")
        )

    def test_deep_home_gets_short_fallback(self):
        deep = os.path.join(
            tempfile.gettempdir(), *["deep-%02d" % i for i in range(12)]
        )
        natural = os.path.join(deep, "signer.sock")
        self.assertGreater(len(os.fsencode(natural)), 107)
        path = signer._socket_path(deep)
        self.assertNotEqual(path, natural)
        self.assertLessEqual(len(os.fsencode(path)), 107)
        self.assertTrue(path.startswith(tempfile.gettempdir()))
        # Deterministic per home, distinct across homes.
        self.assertEqual(path, signer._socket_path(deep))
        self.assertNotEqual(path, signer._socket_path(deep + "x"))

    def test_signer_round_trip_on_deep_home(self):
        base = tempfile.mkdtemp(prefix="runseal-0512-")
        deep = os.path.join(base, *["level-%02d" % i for i in range(10)])
        os.makedirs(deep)
        self.assertGreater(
            len(os.fsencode(os.path.join(deep, "signer.sock"))), 107
        )
        prev = os.environ.get("RUNSEAL_HOME")
        os.environ["RUNSEAL_HOME"] = deep
        try:
            from runseal import signer as s2

            home, token = s2.ensure_signer(deep)
            self.assertEqual(home, deep)
            self.assertTrue(token)
            pubkey = s2.signer_pubkey()
            self.assertEqual(len(pubkey), 64)
            self.assertTrue(s2.shutdown_signer(deep))
        finally:
            if prev is None:
                os.environ.pop("RUNSEAL_HOME", None)
            else:
                os.environ["RUNSEAL_HOME"] = prev


class TestMcpIntake(unittest.TestCase):
    def _desc(self, name):
        for tool in TOOLS:
            if tool["name"] == name:
                return tool["description"]
        self.fail("no tool named %s" % name)

    def test_both_descriptions_carry_no_completed_verdict_intake(self):
        # 0.6.9 (F-MCP-SURFACE): the verdict intake instructions
        # no longer ride in the tool descriptions; the descriptions
        # are trimmed to function and the intake lives on the
        # claim route, not inside a tool definition.
        for name in ("run_code", "verify_receipt"):
            self.assertNotIn(INTAKE, self._desc(name))


class TestVersion(unittest.TestCase):
    def test_version_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


if __name__ == "__main__":
    unittest.main()
