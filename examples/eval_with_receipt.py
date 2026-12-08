"""Eval integrity example: run a scoring snippet, keep the receipt,
verify it independently, then replay it and demand a MATCH.

    python3 examples/eval_with_receipt.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from runseal import Sandbox, verify_receipt, replay_receipt

sbx = Sandbox.create()
ex = sbx.run_code(
    "import json\nd = json.load(open('inputs.json'))\nprint('accuracy:', d['correct'] / d['total'])",
    inputs={"correct": 47, "total": 50},
)
print(ex.stdout.strip())

with open("example-receipt.json", "w") as f:
    f.write(ex.receipt_json())
print("receipt saved to example-receipt.json")

ok, reasons = verify_receipt(ex.receipt)
print("verify:", reasons[0] if reasons else ok)
assert ok

status, _ = replay_receipt(ex.receipt)
print("replay:", status)
assert status == "MATCH"
print(json.dumps({"verdict": "PASS", "replay": status}))
