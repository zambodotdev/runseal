"""Evidence pack tamper test: a sealed pack verifies, and every
forgery of it fails.

    python3 examples/pack_tamper.py

Three runs are sealed against a pre-registered manifest and bundled
into an evidence pack. The honest pack verifies, completeness
included. Two attacks are then tried against copies of the pack:

1. Drop the worst run and rehash everything. Naive rehashing is not
   enough: coverage no longer matches the manifest, so the pack
   fails on completeness.
2. Edit one run's recorded output in place. The hashes no longer
   match the sealed records, so the pack fails on integrity.

Exits 0 only if the honest pack passes and both forgeries fail.
"""
import base64
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-pack-tamper-")

from runseal import Sandbox, build_evidence_pack, verify_evidence_pack
from runseal.canonical import merkle_root, obj_sha256, sha256_hex
from runseal.manifest import anchor_manifest, build_manifest
from runseal.receipt import TransparencyLog

GRADER_OK = "import sys\nsys.exit(0)\n"

TASKS = [
    {"code": "print('alpha')", "inputs": {"n": 1}},
    {"code": "print('beta')", "inputs": {"n": 2}},
    {"code": "print('gamma')", "inputs": {"n": 3}},
]


def run_tasks(tasks):
    sbx = Sandbox.create()
    receipts = []
    for t in tasks:
        ex = sbx.run_eval(t["code"], GRADER_OK, inputs=t.get("inputs") or {})
        receipts.append(ex.receipt)
    return receipts


def main():
    manifest = anchor_manifest(build_manifest(TASKS, grader_code=GRADER_OK))
    receipts = run_tasks(TASKS)
    pack = build_evidence_pack(
        receipts, log_entries=TransparencyLog().entries(), manifest=manifest
    )

    ok, reasons = verify_evidence_pack(pack)
    print("honest pack:      ", "PASS" if ok else "FAIL", "-", reasons[0] if reasons else "")
    assert ok, reasons
    assert any("completeness" in r for r in reasons), reasons

    # Attack 1: drop the last run, rehash the pack so it looks
    # internally consistent. Completeness still catches it.
    forged = json.loads(json.dumps(pack))
    forged["receipts"] = forged["receipts"][:2]
    forged["coverage"] = forged["coverage"][:2]
    forged["receipt_count"] = 2
    hashes = [
        sha256_hex(base64.b64decode(r["canonical_bytes"])) for r in forged["receipts"]
    ]
    forged["merkle_root"] = merkle_root(hashes)
    forged["pack_sha256"] = obj_sha256(
        {k: v for k, v in forged.items() if k != "pack_sha256"}
    )
    ok, reasons = verify_evidence_pack(forged)
    print("dropped-run pack: ", "PASS" if ok else "FAIL", "-", reasons[0] if reasons else "")
    assert not ok, "a pack with a dropped run must not verify"
    assert any("completeness" in r or "coverage" in r for r in reasons), reasons

    # Attack 2: edit a recorded output inside the first receipt's
    # committed payload and re-encode it. The output commitment and
    # the signature no longer match the payload, so it fails.
    forged = json.loads(json.dumps(pack))
    entry = forged["receipts"][0]
    payload = json.loads(base64.b64decode(entry["canonical_bytes"]))
    payload["outputs"]["stdout"] = "forged"
    raw = json.dumps(payload).encode()
    entry["canonical_bytes"] = base64.b64encode(raw).decode()
    entry["canonical_byte_length"] = len(raw)
    ok, reasons = verify_evidence_pack(forged)
    print("edited-output pack:", "PASS" if ok else "FAIL", "-", reasons[0] if reasons else "")
    assert not ok, "a pack with an edited output must not verify"

    print("pack tamper test: honest pack passes, both forgeries fail")
    return 0


if __name__ == "__main__":
    sys.exit(main())
