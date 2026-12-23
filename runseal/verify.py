"""Independent verifier for Runseal's AER-1 receipts.

Two layers, as the AER-1 signature profile prescribes:

1. The AER-1 core (runseal.aer1): the draft-zambo-aer1-26 Section 6
   procedure that verifies ANY AER-1 receipt, fully offline. The
   CLI's `runseal verify --core` runs this layer alone.

2. The Runseal layer (this module): the pins and records Runseal
   adds: receipt_schema_version "0.4", provenance EXECUTED BY
   RUNSEAL, the committed run record with every field hash
   recomputed, a required Ed25519 signature (with optional key
   pinning, by hex or by the signer's did:key), the transparency
   anchor, and, when a log is supplied, the hash chain, which may
   start from a signed checkpoint instead of genesis.

Receipts sealed by runsealtech 0.2.x and earlier used a retired
in-toto / DSSE envelope shape. That format is not an AER-1 receipt;
this verifier names it and fails it, it does not pretend to check it.
"""
import base64
import json

from . import ed25519
from .aer1 import decode_payload, verify_aer1_core
from .canonical import obj_sha256, sha256_hex, merkle_root
from .receipt import PROVENANCE_CLASS, RECEIPT_SCHEMA_VERSION, did_key_for

OLD_FORMAT_MESSAGE = (
    "this is a pre-AER-1 Runseal receipt (the retired in-toto/DSSE "
    "envelope sealed by runsealtech 0.2.x and earlier); it is not an "
    "AER-1 receipt and this version cannot verify it. Re-run the "
    "work with runsealtech 0.3.0 or later to get an AER-1 receipt."
)


def _is_old_envelope(receipt):
    return isinstance(receipt, dict) and (
        "payload" in receipt or "payloadType" in receipt
    )


def verify_receipt(receipt, log_entries=None, pinned_pubkey=None, checkpoints=None):
    """Returns (ok: bool, reasons: list of str). Never raises: a
    malformed receipt is a FAIL, not a crash.

    pinned_pubkey accepts a hex Ed25519 public key or the signer's
    did:key (DID-BINDING.md: the did:key encodes the same key, so
    pinning either form pins the same signer).

    An empty pinned_pubkey (a caller passing an unset variable
    through) is a FAIL by name, never a silent unpinned verify
    (swarm finding B2-5).
    """
    if pinned_pubkey is not None and not str(pinned_pubkey).strip():
        return False, [
            "FAIL: an empty pinned public key was supplied; pass the "
            "signer's public key (hex or did:key), or pass no pin to "
            "verify unpinned"
        ]
    try:
        return _verify(
            receipt,
            log_entries=log_entries,
            pinned_pubkey=pinned_pubkey,
            checkpoints=checkpoints,
        )
    except Exception as e:  # fail closed, in one plain sentence
        return False, [
            "FAIL: this receipt could not be verified (%s: %s); treat it as not verified"
            % (type(e).__name__, e)
        ]


def _verify(receipt, log_entries=None, pinned_pubkey=None, checkpoints=None):
    reasons = []

    def fail(msg):
        reasons.append("FAIL: " + msg)

    if not isinstance(receipt, dict):
        return False, ["FAIL: receipt is not a JSON object"]
    if _is_old_envelope(receipt):
        return False, ["FAIL: " + OLD_FORMAT_MESSAGE]

    # Layer 1: the AER-1 core.
    core_ok, core_reasons, raw, payload = verify_aer1_core(receipt)
    reasons.extend(core_reasons)
    if payload is None:
        return False, reasons
    # Runseal receipts are canonical by construction: the payload
    # must re-encode byte-exactly (the core layer does not require
    # this of foreign receipts; see runseal.aer1).
    from .canonical import canonical_bytes as _cb

    if _cb(payload) != raw:
        fail("canonical payload does not re-encode byte-exactly; this is not a Runseal receipt as issued")

    # Layer 2: Runseal pins.
    if not receipt.get("metadata_hash"):
        fail("metadata_hash is missing (Runseal receipts carry the Section 3.1 metadata hash)")
    if receipt.get("receipt_schema_version") != RECEIPT_SCHEMA_VERSION:
        fail(
            "receipt_schema_version is %r; Runseal receipts carry the AER-1 "
            '"0.4" form' % receipt.get("receipt_schema_version")
        )
    if receipt.get("provenance_class") != PROVENANCE_CLASS:
        fail(
            "provenance_class is %r; Runseal receipts are %s"
            % (receipt.get("provenance_class"), PROVENANCE_CLASS)
        )

    rs = payload.get("runseal")
    inp = payload.get("inputs")
    outp = payload.get("outputs")
    if not isinstance(rs, dict):
        fail("canonical payload carries no Runseal run record")
        rs = {}
    if not isinstance(inp, dict):
        fail("canonical payload carries no recorded inputs")
        inp = {}
    if not isinstance(outp, dict):
        fail("canonical payload carries no recorded outputs")
        outp = {}

    def _text(value):
        return value if isinstance(value, str) else ""

    if sha256_hex(_text(inp.get("code"))) != inp.get("code_sha256"):
        fail("code_sha256 mismatch: the recorded code does not hash to its claimed hash")
    if obj_sha256(inp.get("inputs")) != inp.get("inputs_sha256"):
        fail("inputs_sha256 mismatch: the recorded inputs do not hash to their claimed hash")
    for name, value in (
        ("environment_sha256", rs.get("environment")),
        ("egress_sha256", rs.get("egress")),
        ("browser_events_sha256", rs.get("browser_events")),
    ):
        if obj_sha256(value) != rs.get(name):
            fail("%s mismatch: recomputed value does not match the receipt" % name)
    if rs.get("policy") is not None and obj_sha256(rs.get("policy")) != rs.get("policy_sha256"):
        fail("policy_sha256 mismatch: the stated policy does not hash to its claimed hash")
    grader = rs.get("grader")
    if grader:
        if not isinstance(grader, dict):
            fail("grader record is not an object")
        else:
            if sha256_hex(_text(grader.get("code"))) != grader.get("code_sha256"):
                fail("grader code_sha256 mismatch: the sealed grader code does not hash to its claimed hash")
            if sha256_hex(_text(grader.get("stdout"))) != grader.get("stdout_sha256"):
                fail("grader stdout_sha256 mismatch: the sealed grader output does not hash to its claimed hash")
    if sha256_hex(_text(outp.get("stdout"))) != outp.get("stdout_sha256"):
        fail("stdout_sha256 mismatch: the recorded stdout does not hash to its claimed hash")
    if sha256_hex(_text(outp.get("stderr"))) != outp.get("stderr_sha256"):
        fail("stderr_sha256 mismatch: the recorded stderr does not hash to its claimed hash")
    files = outp.get("files")
    if not isinstance(files, list):
        fail("outputs files is not a list")
        files = []
    output_hashes = []
    for o in files:
        if not isinstance(o, dict):
            fail("output entry is not an object: %r" % (o,))
            output_hashes.append("")
            continue
        if not isinstance(o.get("sha256"), str) or len(o["sha256"]) != 64:
            fail("output %r has a malformed sha256" % o.get("name"))
        output_hashes.append(o.get("sha256", ""))
        content = o.get("content")
        if content is not None:
            try:
                raw_content = (
                    base64.b64decode(content)
                    if o.get("content_encoding") == "base64"
                    else content.encode("utf-8")
                )
            except Exception:
                fail("output %r content cannot be decoded" % o.get("name"))
                continue
            if sha256_hex(raw_content) != o.get("sha256"):
                fail("output %r content does not hash to its sealed sha256" % o.get("name"))
            if len(raw_content) != o.get("size_bytes"):
                fail("output %r content size does not match its sealed size_bytes" % o.get("name"))
    safe_hashes = [
        h if isinstance(h, str) else ""
        for h in output_hashes + [outp.get("stdout_sha256", ""), outp.get("stderr_sha256", "")]
    ]
    try:
        root = merkle_root(safe_hashes)
    except Exception:
        root = None
    if root != outp.get("outputs_merkle_root"):
        fail("outputs merkle root mismatch: recomputed %s" % root)

    # Signatures: required at this layer. The core layer has already
    # verified every recognized entry cryptographically; here we
    # require presence, resolve the signer key, enforce the pin,
    # and check the committed signer record (hex and did:key)
    # against the key that actually signed.
    sigs = receipt.get("signatures")
    signer_pk = None
    if not isinstance(sigs, list) or not sigs:
        fail("no signatures in receipt (Runseal receipts are signed under the AER-1 Ed25519 profile)")
    else:
        for entry in sigs:
            if isinstance(entry, dict) and entry.get("algorithm") == "Ed25519":
                try:
                    signer_pk = base64.b64decode(entry["public_key"], validate=True)
                except Exception:
                    signer_pk = None
                break
        if signer_pk is None or len(signer_pk) != 32:
            fail("no usable Ed25519 signature entry in receipt")
            signer_pk = None
    if signer_pk is not None:
        if pinned_pubkey:
            pin = pinned_pubkey
            if isinstance(pin, str) and pin.startswith("did:key:"):
                from .receipt import pubkey_from_did_key

                try:
                    pin = pubkey_from_did_key(pin).hex()
                except Exception:
                    pin = None
            if pin != signer_pk.hex():
                fail("signer key %s does not match pinned public key %s" % (signer_pk.hex(), pinned_pubkey))
        signer_rec = rs.get("signer") or {}
        if signer_rec.get("public_key_hex") not in (None, signer_pk.hex()):
            fail("the committed signer record names a different key than the one that signed")
        if signer_rec.get("did") not in (None, did_key_for(signer_pk)):
            fail("the committed signer DID does not match the key that signed")

    # Transparency anchor.
    oh = receipt.get("output_hash") or ""
    oh_hex = oh.split(":", 1)[1] if ":" in oh else ""
    t = receipt.get("transparency")
    if not isinstance(t, dict) or not t:
        fail("no transparency anchor in receipt")
        t = {}
    else:
        try:
            expect = sha256_hex(bytes.fromhex(t["prev_hash"]) + bytes.fromhex(oh_hex))
        except (KeyError, TypeError, ValueError):
            fail("transparency anchor is malformed (missing or invalid hashes)")
        else:
            if expect != t.get("entry_hash"):
                fail("transparency entry_hash does not bind prev_hash and output_hash")
            if t.get("output_hash") != oh:
                fail("transparency anchor names a different output_hash")

    # Transparency chain against a supplied log, optionally starting
    # from a signed checkpoint instead of genesis.
    checkpoint_used = None
    if log_entries is not None:
        idx = t.get("index")
        if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0 or idx >= len(log_entries):
            fail("receipt transparency index %r not present in supplied log" % idx)
        else:
            entry = log_entries[idx]
            if not isinstance(entry, dict):
                fail("log entry at the receipt index is not an object")
            else:
                if entry.get("receipt_id") != receipt.get("id"):
                    fail("log entry receipt_id does not match receipt")
                if entry.get("statement_sha256") != oh_hex:
                    fail("log entry statement_sha256 does not match the receipt output_hash")
                if entry.get("prev_hash") != t.get("prev_hash"):
                    fail("log entry prev_hash does not match receipt")
                if entry.get("entry_hash") != t.get("entry_hash"):
                    fail("log entry entry_hash does not match receipt")
            start = 0
            prev = sha256_hex(b"runseal-genesis")
            if checkpoints:
                usable = [
                    c for c in checkpoints
                    if isinstance(c, dict)
                    and isinstance(c.get("index"), int)
                    and 0 <= c["index"] < len(log_entries)
                ]
                if usable:
                    cp = max(usable, key=lambda c: c["index"])
                    from .receipt import verify_checkpoint

                    cp_ok, cp_why = verify_checkpoint(cp, signer_pk)
                    head = log_entries[cp["index"]]
                    if not cp_ok:
                        fail("signed checkpoint at index %d does not verify (%s)" % (cp["index"], cp_why))
                    elif not isinstance(head, dict) or head.get("entry_hash") != cp.get("entry_hash"):
                        fail("signed checkpoint at index %d names a different chain head" % cp["index"])
                    else:
                        start = cp["index"] + 1
                        prev = cp["entry_hash"]
                        checkpoint_used = cp["index"]
            for i in range(start, len(log_entries)):
                e = log_entries[i]
                stmt_hash = e.get("statement_sha256") if isinstance(e, dict) else None
                if not isinstance(stmt_hash, str):
                    fail("transparency chain broken at index %d (malformed log entry)" % i)
                    break
                try:
                    expect = sha256_hex(bytes.fromhex(prev) + bytes.fromhex(stmt_hash))
                except ValueError:
                    fail("transparency chain broken at index %d (bad hash encoding)" % i)
                    break
                if e.get("prev_hash") != prev or e.get("entry_hash") != expect or e.get("index") != i:
                    fail("transparency chain broken at index %d" % i)
                    break
                prev = e["entry_hash"]

    ok = not reasons
    if ok:
        reasons = [
            "PASS: AER-1 receipt verified (output commitment, metadata hash, "
            "provenance binding, Ed25519 signature, all Runseal field hashes "
            "recomputed and matching, transparency anchor consistent)"
        ]
        if checkpoint_used is not None:
            reasons.append(
                "chain verified from the signed checkpoint at index %d "
                "(checkpoint signature valid; the walk did not need genesis)" % checkpoint_used
            )
        outcome = rs.get("outcome") or {}
        if isinstance(outcome, dict) and outcome.get("kind") == "no_verdict":
            # Authenticity PASS is not a run PASS. The verifier
            # states the outcome explicitly so a no-verdict receipt
            # can never be read as a result for the task.
            reasons.append(
                "OUTCOME: NO VERDICT (infrastructure failure: %s) — the sandbox "
                "itself failed, so this receipt records no result for the task; "
                "it is not a pass and not a task failure"
                % (outcome.get("detail") or outcome.get("failure_kind") or "unknown")
            )
    return ok, reasons


def replay_receipt(receipt):
    """Re-execute the code and inputs from a receipt in a fresh sandbox
    and compare. Returns (status, details dict) where status is MATCH,
    DIVERGED, FAIL, or NO_VERDICT (the original run's infrastructure
    failed, so there is no result to compare against).

    Replay authenticates first: a receipt that does not verify is
    never executed and never reported as a match (audit finding R2).
    For a genuine receipt, replay compares stdout, stderr, exit code,
    output files (hashes and contents) AND the environment
    fingerprint: if the environment that produced the receipt differs
    from the environment replaying it, that is a divergence, reported
    by field, even when the outputs happen to agree.
    """
    from .runner import execute

    ok, reasons = verify_receipt(receipt)
    if not ok:
        return "FAIL", {"authenticated": False, "verify_reasons": reasons}

    payload = decode_payload(receipt)
    rs = payload["runseal"]
    inp = payload["inputs"]
    outp = payload["outputs"]
    outcome = rs.get("outcome") or {}
    if outcome.get("kind") == "no_verdict":
        # The original run produced no verdict; there is no result
        # to compare a re-run against, and replay must not invent one.
        return "NO_VERDICT", {
            "authenticated": True,
            "outcome": outcome,
            "note": "the original run produced NO VERDICT (infrastructure "
            "failure), so there is nothing to replay against",
        }
    run = execute(inp["code"], language=inp["language"], inputs=inp["inputs"])
    fields = {
        "stdout_sha256": (run["stdout_sha256"], outp["stdout_sha256"]),
        "stderr_sha256": (run["stderr_sha256"], outp["stderr_sha256"]),
        "exit_code": (run["exit_code"], outp["exit_code"]),
        "outputs_sha256": (
            obj_sha256(run["outputs"]),
            obj_sha256(outp["files"]),
        ),
    }
    if outp.get("stdout_raw_sha256"):
        fields["stdout_raw_sha256"] = (run["stdout_raw_sha256"], outp["stdout_raw_sha256"])
    if outp.get("stderr_raw_sha256"):
        fields["stderr_raw_sha256"] = (run["stderr_raw_sha256"], outp["stderr_raw_sha256"])
    diverged = {k: v for k, v in fields.items() if v[0] != v[1]}
    env_diff = {}
    old_env = rs.get("environment") or {}
    new_env = run["environment"]
    for key in sorted(set(old_env) | set(new_env)):
        if old_env.get(key) != new_env.get(key):
            env_diff[key] = (new_env.get(key), old_env.get(key))
    if env_diff:
        diverged["environment"] = env_diff
    status = "MATCH" if not diverged else "DIVERGED"
    return status, {
        "authenticated": True,
        "compared": fields,
        "environment_diff": env_diff,
        "diverged": diverged,
        "new_run_id": run["run_id"],
    }
