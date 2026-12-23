"""0.6.7: the taste and monthly counters are atomic under
parallel processes.

Before 0.6.7 the gate checked license-state.json and
record_sealed_run incremented it later, both unlocked: 8
parallel processes sealing against one home sealed 33 runs
against the 25-run taste and the counter itself landed on 32
(elite audit, 2026-12-15). Now gate_or_raise(reserve=True)
checks and takes the slot in one locked critical section,
release_reservation returns the slot for a run that produced
no receipt, and record_sealed_run increments under the same
lock. These tests prove the counts with real processes.
"""
import json
import multiprocessing as mp
import os
import sys
import tempfile
import time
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

import runseal  # noqa: E402
from runseal import ed25519, license as lic  # noqa: E402

ISSUER_PATH = os.path.join(
    os.path.dirname(ROOT), "hidden_files", "license", "issuer-private.json"
)
ISSUER = None
if os.path.exists(ISSUER_PATH):
    with open(ISSUER_PATH) as f:
        ISSUER = json.load(f)

requires_issuer = unittest.skipUnless(ISSUER, "issuer key not available")


def _reserve_worker(home, tries, q):
    ok = 0
    for _ in range(tries):
        try:
            lic.gate_or_raise(home=home, reserve=True)
            ok += 1
        except lic.Refusal:
            pass
    q.put(ok)


def _record_worker(home, tries, q):
    for _ in range(tries):
        lic.record_sealed_run(home=home)
    q.put(tries)


def _run_parallel(fn, home, workers=8, tries=10):
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    procs = [ctx.Process(target=fn, args=(home, tries, q))
             for _ in range(workers)]
    for p in procs:
        p.start()
    total = sum(q.get() for _ in range(workers))
    for p in procs:
        p.join()
    return total


def _state(home):
    with open(os.path.join(home, "license-state.json")) as f:
        return json.load(f)


class TestVersion067(unittest.TestCase):
    def test_version_is_067(self):
        self.assertEqual(runseal.__version__, _declared_version())

    def test_version_flag(self):
        import contextlib
        import io

        from runseal.cli import main as cli_main

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as cm:
                cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(out.getvalue(), "runseal %s\n" % _declared_version())


class ParallelTaste(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-067-home-")

    def test_parallel_reserve_stops_at_the_taste(self):
        total = _run_parallel(_reserve_worker, self.home)
        self.assertEqual(total, lic.TASTE_RUNS)
        self.assertEqual(_state(self.home)["taste_runs"], lic.TASTE_RUNS)

    def test_parallel_record_loses_nothing(self):
        total = _run_parallel(_record_worker, self.home)
        self.assertEqual(total, 80)
        self.assertEqual(_state(self.home)["taste_runs"], 80)

    def test_release_returns_the_slot(self):
        lic.gate_or_raise(home=self.home, reserve=True)
        self.assertEqual(_state(self.home)["taste_runs"], 1)
        lic.release_reservation(home=self.home)
        self.assertEqual(_state(self.home)["taste_runs"], 0)
        lic.release_reservation(home=self.home)
        self.assertEqual(_state(self.home)["taste_runs"], 0)

    def test_unreserved_gate_records_nothing(self):
        lic.gate_or_raise(home=self.home)
        self.assertFalse(
            os.path.exists(os.path.join(self.home, "license-state.json")))


@requires_issuer
class ParallelMonthly(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="runseal-067-home-")
        doc = {
            "plan": "starter",
            "monthly_allowance": lic.PLAN_ALLOWANCES["starter"],
            "expires": int(time.time()) + 30 * 86400,
        }
        seed = bytes.fromhex(ISSUER["seed_hex"])
        pk = bytes.fromhex(ISSUER["public_key_hex"])
        doc["signature"] = ed25519.signature(
            lic.canonical_license_bytes(doc), seed, pk).hex()
        with open(os.path.join(self.home, "license.json"), "w") as f:
            json.dump(doc, f)

    def test_monthly_reserve_and_release(self):
        lic.gate_or_raise(home=self.home, reserve=True)
        state = _state(self.home)
        self.assertEqual(sum(state["months"].values()), 1)
        self.assertEqual(state["taste_runs"], 0)
        lic.release_reservation(home=self.home)
        state = _state(self.home)
        self.assertEqual(sum(state["months"].values()), 0)


if __name__ == "__main__":
    unittest.main()
