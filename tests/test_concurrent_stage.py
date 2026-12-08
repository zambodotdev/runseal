"""Regression test for the concurrent run staging collision.

The guest bootstrap staged each /tmp bind on /dev/shm under a name
keyed by the bootstrap shell's $$. Inside a fresh PID namespace
that number is the same small value for every run, so concurrent
bootstraps shared one staging name per bind index: one run would
umount and rmdir another run's stage mid setup, the interpreter or
workdir bind vanished, and the guest exec failed (exit 127,
"failed to execute .../python: No such file or directory") even
though the receipt still verified, honestly recording the 127.
Sequential runs never collided, which is how it shipped.

The bootstrap now stages under a host generated nonce
(RUNSEAL_STAGE_ID, unset before the guest starts). These tests run
guests concurrently and require every one of them to actually run.
"""
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from runseal import Sandbox, verify_receipt  # noqa: E402


class TestConcurrentRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.HOME = tempfile.mkdtemp(prefix="runseal-conc-home-")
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

    def test_twelve_concurrent_runs_all_execute(self):
        def one(i):
            ex = Sandbox.create().run_code("print(%d + 1)" % i)
            ok, _reasons = verify_receipt(ex.receipt)
            return ex.exit_code == 0 and ex.stdout.strip() == str(i + 1) and ok

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(one, range(12)))
        self.assertEqual(results, [True] * 12)


if __name__ == "__main__":
    unittest.main()
