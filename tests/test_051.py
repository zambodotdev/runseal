"""0.5.1 security swarm fixes: guest disk caps and inputs typing.

Covered:
- RLIMIT_FSIZE is set on the guest (read back inside the run).
- A single file past the (test-shrunk) cap kills the write with
  SIGXFSZ instead of filling the host disk.
- The guest /tmp tmpfs has an explicit size cap: a write past the
  (test-shrunk) cap stops with ENOSPC, not with a full host RAM.
- execute() rejects non-object inputs instead of sealing them.
"""
import unittest

from runseal import runner
from runseal.runner import Sandbox


class TestDiskCaps(unittest.TestCase):
    def test_fsize_rlimit_inside_guest(self):
        ex = Sandbox.create(timeout=15).run_code(
            "import resource\n"
            "print(resource.getrlimit(resource.RLIMIT_FSIZE)[0])"
        )
        self.assertEqual(ex.exit_code, 0)
        self.assertEqual(int(ex.stdout.strip()), runner.FSIZE_CAP)

    def test_single_file_cap_kills_write(self):
        old = runner.FSIZE_CAP
        runner.FSIZE_CAP = 8 * 1024 * 1024
        try:
            ex = Sandbox.create(timeout=30).run_code(
                "with open('big.bin', 'wb') as f:\n"
                "    chunk = b'x' * (1024 * 1024)\n"
                "    for _ in range(32):\n"
                "        f.write(chunk)\n"
                "print('finished all writes')\n"
            )
        finally:
            runner.FSIZE_CAP = old
        # The write stops at the cap instead of filling the host
        # disk: CPython ignores SIGXFSZ and surfaces EFBIG as an
        # OSError (exit 1); a guest without that runtime protection
        # dies on the signal itself (exit -25). Either way the run
        # fails and the guest's success line never prints.
        self.assertIn(ex.exit_code, (1, -25))
        self.assertNotIn("finished all writes", ex.stdout)

    def test_tmpfs_size_cap(self):
        old = runner.TMPFS_CAP
        runner.TMPFS_CAP = 8 * 1024 * 1024
        try:
            ex = Sandbox.create(timeout=30).run_code(
                "import os\n"
                "written = 0\n"
                "try:\n"
                "    with open('/tmp/blob', 'wb') as f:\n"
                "        chunk = b'y' * (1024 * 1024)\n"
                "        for _ in range(32):\n"
                "            f.write(chunk)\n"
                "            written += 1\n"
                "except OSError as e:\n"
                "    print('stopped at MiB:', written)\n"
                "print('size:', os.path.getsize('/tmp/blob'))\n"
            )
        finally:
            runner.TMPFS_CAP = old
        self.assertEqual(ex.exit_code, 0)
        self.assertIn("stopped at MiB:", ex.stdout)
        size = int(ex.stdout.split("size:")[1].strip())
        self.assertLessEqual(size, 8 * 1024 * 1024)


class TestInputsTyping(unittest.TestCase):
    def test_list_inputs_rejected(self):
        with self.assertRaises(ValueError):
            Sandbox.create(timeout=5).run_code("print(1)", inputs=[1, 2, 3])

    def test_dict_inputs_still_run(self):
        ex = Sandbox.create(timeout=15).run_code(
            "import json\n"
            "print(json.load(open('inputs.json'))['a'])",
            inputs={"a": 41},
        )
        self.assertEqual(ex.exit_code, 0)
        self.assertEqual(ex.stdout.strip(), "41")


if __name__ == "__main__":
    unittest.main()
