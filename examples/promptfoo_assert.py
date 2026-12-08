"""promptfoo Python assertion backed by a sealed Runseal run.

Copy this file next to your promptfoo config and reference it:

    tests:
      - vars:
          grader: |
            import json, sys
            with open('guest_result.json') as f:
                result = json.load(f)
            sys.exit(0 if '42' in result['stdout'] else 1)
        assert:
          - type: python
            value: file://./promptfoo_assert.py

The model output is treated as a candidate program and run as a
Runseal sealed eval: the grader (from the test's vars) runs
host-side, after the candidate finishes, where the candidate
cannot reach it. Without a grader var, the assertion passes when
the candidate itself exits 0. The result reason names the receipt
id; verify it offline with `runseal verify`.
"""
from runseal.promptfoo import get_assert  # noqa: F401  (promptfoo calls this name)
