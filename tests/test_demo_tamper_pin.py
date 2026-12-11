"""Pinning test for the browser demo's tamper button (gavinagent's ask).

Drives the shipped demo component (site/assets/demo-elite.js) on the
real homepage through Node + jsdom (tests/demo_tamper_pin.js) and pins
the property the demo claims: the tamper changes exactly one field of
the sealed demo receipt (stdout, exactly one character), the stored
stdout_sha256 is not recomputed, and the in-page verify then FAILs
naming the stdout hash check (stdout_sha256) and no other field.

The guest runner is stubbed with the clean program's deterministic
output (it needs a real browser's iframe+Worker sandbox); receipt
construction, the tamper handler and the verify handler under test
are the shipped code, hashing with real SHA-256.

Skips cleanly where Node or jsdom is unavailable.
"""
import os
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(HERE, "demo_tamper_pin.js")


def _jsdom_dir():
    """Directory whose node_modules contains jsdom, or None."""
    candidates = [os.environ.get("RS_JSDOM_DIR"), ROOT, HERE]
    for cand in candidates:
        if cand and os.path.isdir(os.path.join(cand, "node_modules", "jsdom")):
            return cand
    return None


@unittest.skipIf(shutil.which("node") is None, "node not available")
class TestDemoTamperPin(unittest.TestCase):
    def test_demo_tamper_pins_single_field_stdout(self):
        jsdom_dir = _jsdom_dir()
        if jsdom_dir is None:
            self.skipTest("jsdom not installed (set RS_JSDOM_DIR to a dir whose node_modules holds jsdom)")
        env = dict(os.environ, RS_JSDOM_DIR=jsdom_dir)
        site_dir = ROOT if os.path.isfile(os.path.join(ROOT, "index.html")) else os.path.join(ROOT, "site")
        r = subprocess.run(
            ["node", DRIVER, site_dir],
            capture_output=True, text=True, timeout=180, env=env,
        )
        self.assertIn("ALL 13 CHECKS PASS", r.stdout, r.stdout + r.stderr)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
