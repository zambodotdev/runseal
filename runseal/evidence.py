"""Evidence packs: one auditor-ready artifact for a set of runs.

An auditor does not want ten thousand loose receipts and a promise.
They want one artifact they can check standalone, whose coverage
section answers, field by field, the questions an audit actually
asks (see the field mapping at https://runseal.tech/evidence-pack):

- policy hash: the policy each run executed under, stated inside
  the AER-1 receipt's committed payload and hashed there
  (runseal.policy / runseal.policy_sha256);
- agent identity: the signer key that sealed the run (the identity
  of the recording agent), plus the issuer and verify URL;
- tool parameters: the exact code and inputs of the run, hashed;
- approvals: carried verbatim where a receipt records them, and
  stated as "not recorded" where it does not (never invented);
- egress: the policy, the enforcement, and the destinations
  observed or the denial, exactly as the receipt states them.

Receipts are AER-1 receipts (draft-zambo-aer1-26): the pack embeds
them bare, plus the transparency chain segment from genesis
covering every included receipt (so the chain can be recomputed end
to end without the original log file), a Merkle root over the
receipts' committed canonical bytes, and a hash of the whole pack.
verify_evidence_pack trusts nothing in the pack: it recomputes
every hash, re-verifies every receipt, re-walks the chain, and
recomputes every coverage field from the receipts themselves.
"""
import base64
import json
import time

from .canonical import obj_sha256, sha256_hex, merkle_root
from .manifest import check_coverage, coverage_by_agent, manifest_hash_ok
from .verify import verify_receipt

PACK_TYPE = "https://runseal.tech/evidence-pack/v1"
NOT_RECORDED = "not recorded in this receipt"


def _payload(receipt):
    raw = base64.b64decode(receipt["canonical_bytes"])
    return json.loads(raw), raw


def _coverage_for(receipt):
    """Recompute one receipt's auditor coverage from the receipt
    itself. Used identically at pack time and at verify time, so a
    pack cannot claim coverage its receipts do not contain."""
    payload, _raw = _payload(receipt)
    rs = payload["runseal"]
    inp = payload["inputs"]
    outp = payload["outputs"]
    sigs = receipt.get("signatures") or [{}]
    first = sigs[0] if isinstance(sigs[0], dict) else {}
    signer_keyid = None
    if first.get("public_key"):
        try:
            signer_keyid = base64.b64decode(first["public_key"]).hex()
        except Exception:
            signer_keyid = None
    egress = rs.get("egress") or {}
    approvals = rs.get("approvals")
    return {
        "receipt_id": receipt.get("id"),
        "agent_identity": {
            "issuer": rs.get("issuer"),
            "signer_keyid": signer_keyid,
            "verify_url": rs.get("verify_url"),
        },
        "policy": rs.get("policy"),
        "policy_sha256": rs.get("policy_sha256"),
        "tool_call": {
            "language": inp.get("language"),
            "code_sha256": inp.get("code_sha256"),
            "inputs": inp.get("inputs"),
            "inputs_sha256": inp.get("inputs_sha256"),
        },
        "approvals": approvals if approvals is not None else NOT_RECORDED,
        "egress": {
            "policy": egress.get("policy"),
            "enforcement": egress.get("enforcement"),
            "attempts_observed": egress.get("attempts_observed"),
            "observation": egress.get("observation"),
        },
        "outcome": rs.get("outcome"),
        "exit_code": outp.get("exit_code"),
        "started_at_unix_ms": rs.get("started_at_unix_ms"),
        "duration_ms": outp.get("duration_ms"),
        "metering": rs.get("metering"),
        "transparency_index": (receipt.get("transparency") or {}).get("index"),
    }


def _receipt_signer_keyid(receipt):
    """The hex keyid of the key that signed a receipt, read from
    its first Ed25519 signature entry (the same resolution
    runseal/verify.py applies), or None when no usable entry
    exists."""
    if not isinstance(receipt, dict):
        return None
    sigs = receipt.get("signatures")
    if not isinstance(sigs, list):
        return None
    for entry in sigs:
        if isinstance(entry, dict) and entry.get("algorithm") == "Ed25519":
            try:
                pk = base64.b64decode(entry["public_key"], validate=True)
            except Exception:
                return None
            return pk.hex() if len(pk) == 32 else None
    return None


def pack_signers(pack):
    """The signer keyids (hex) of a pack's receipts, in pack
    order, duplicates removed. This is the identity verify-pack
    prints on every verdict and the set a pin is checked
    against: a pack proves it is authentic for the signer it
    carries; the pin is what binds that signer to an operator."""
    keyids = []
    receipts = pack.get("receipts") if isinstance(pack, dict) else None
    if not isinstance(receipts, list):
        return keyids
    for rcpt in receipts:
        keyid = _receipt_signer_keyid(rcpt)
        if keyid and keyid not in keyids:
            keyids.append(keyid)
    return keyids


def _pin_hex(pinned_pubkey):
    """Normalize a pinned signer key (hex or did:key) to hex,
    the same normalization runseal verify applies to --pubkey.
    An unparseable did:key normalizes to None, which matches
    no signer, so the pin fails closed."""
    pin = pinned_pubkey
    if isinstance(pin, str) and pin.startswith("did:key:"):
        from .receipt import pubkey_from_did_key

        try:
            return pubkey_from_did_key(pin).hex()
        except Exception:
            return None
    return pin


def build_evidence_pack(receipts, log_entries=None, manifest=None, checkpoint=None,
                        log_coverage=None):
    """Bundle verified receipts into one evidence pack.

    Refuses to pack a receipt that does not verify: an auditor-ready
    artifact cannot contain a claim its own checks reject. When
    log_entries are supplied, the pack embeds the chain segment from
    genesis to the highest included index, and every receipt is
    additionally verified against that chain.

    Completeness (0.5.0): when log_entries are supplied the pack also
    commits to the log head (entry count plus head hash), so a
    reader can check the pack against the whole log it came from,
    not just the runs inside it. When a pre-registered run manifest
    is supplied, the pack carries it and packing refuses unless the
    receipts cover exactly the manifest's tasks (see
    runseal/manifest.py): a pack of picked runs no longer proves
    anything about the runs left out.
    """
    if not receipts:
        raise ValueError("an evidence pack needs at least one receipt")
    for rcpt in receipts:
        ok, reasons = verify_receipt(rcpt, log_entries=log_entries)
        if not ok:
            raise ValueError(
                "refusing to pack a receipt that does not verify: %s" % "; ".join(reasons)
            )
    if manifest is not None:
        failures = check_coverage(manifest, receipts)
        if failures:
            raise ValueError(
                "refusing to pack an incomplete set against its manifest: %s"
                % "; ".join(failures)
            )
    if log_coverage is not None and log_coverage.get("kind") == "range":
        lo, hi = log_coverage.get("from"), log_coverage.get("to")
        for rcpt in receipts:
            idx = (rcpt.get("transparency") or {}).get("index")
            if idx is None or not (lo <= idx <= hi):
                raise ValueError(
                    "a receipt at log index %r falls outside the pack's "
                    "stated range %s:%s" % (idx, lo, hi)
                )
    coverage = [_coverage_for(rcpt) for rcpt in receipts]
    payload_hashes = [sha256_hex(_payload(rcpt)[1]) for rcpt in receipts]
    chain_segment = None
    log_commitment = None
    if log_entries is not None:
        indices = [c["transparency_index"] for c in coverage]
        if any(i is None for i in indices):
            raise ValueError("a receipt in the set has no transparency entry to prove")
        # The segment is the whole log the pack was built against,
        # not a truncation at the highest receipt: the pack commits
        # to the head (below), and a reader re-walking the segment
        # must land on exactly that head, anchor entries included.
        chain_segment = list(log_entries)
        if log_entries:
            head = log_entries[-1]
            log_commitment = {
                "entry_count": len(log_entries),
                "head_index": head["index"],
                "head_entry_hash": head["entry_hash"],
            }
    pack = {
        "pack_type": PACK_TYPE,
        "created_at_unix_ms": int(time.time() * 1000),
        "receipt_count": len(receipts),
        "receipts": receipts,
        "chain_segment": chain_segment,
        "coverage": coverage,
        "merkle_root": merkle_root(payload_hashes),
        "log_commitment": log_commitment,
        "manifest": manifest,
        "checkpoint": checkpoint,
        "log_coverage": log_coverage,
    }
    pack["pack_sha256"] = obj_sha256(pack)
    return pack


def verify_evidence_pack(pack, pinned_pubkey=None):
    """Standalone verification of an evidence pack.

    Returns (ok, reasons). Recomputes the pack hash, the Merkle
    root, every receipt (authenticity and, when a chain segment is
    embedded, the full chain from genesis), and every coverage
    field from the receipts themselves.

    pinned_pubkey (hex or did:key, the same pin runseal verify
    takes) additionally binds the pack to one signer: every
    receipt whose signer is not the pinned key fails by name.
    Without a pin the pack still verifies, and the verdict names
    the signer it carries (see pack_signers), so an unpinned PASS
    never silently stands for an operator binding.

    An empty pinned_pubkey is a FAIL by name, never a silent
    unpinned verify (swarm finding B2-5).
    """
    if pinned_pubkey is not None and not str(pinned_pubkey).strip():
        return False, [
            "FAIL: an empty pinned public key was supplied; pass the "
            "signer's public key (hex or did:key), or pass no pin to "
            "verify unpinned"
        ]
    reasons = []

    def fail(msg):
        reasons.append("FAIL: " + msg)

    if not isinstance(pack, dict) or pack.get("pack_type") != PACK_TYPE:
        return False, ["FAIL: not a Runseal evidence pack"]
    body = {k: v for k, v in pack.items() if k != "pack_sha256"}
    if obj_sha256(body) != pack.get("pack_sha256"):
        fail("pack_sha256 mismatch: the pack contents do not hash to the claimed pack hash")
    receipts = pack.get("receipts") or []
    if not receipts:
        fail("pack contains no receipts")
        return False, reasons
    if pack.get("receipt_count") != len(receipts):
        fail("receipt_count does not match the number of embedded receipts")
    payload_hashes = []
    for rcpt in receipts:
        try:
            payload_hashes.append(sha256_hex(_payload(rcpt)[1]))
        except Exception as e:
            fail("a receipt's canonical_bytes are not valid base64 (%s)" % e)
    if len(payload_hashes) == len(receipts):
        if merkle_root(payload_hashes) != pack.get("merkle_root"):
            fail("merkle_root mismatch: recomputed %s" % merkle_root(payload_hashes))
    segment = pack.get("chain_segment")
    for i, rcpt in enumerate(receipts):
        ok, rs = verify_receipt(rcpt, log_entries=segment)
        if not ok:
            fail("receipt %d does not verify: %s" % (i, "; ".join(rs)))
    if pinned_pubkey:
        pin = _pin_hex(pinned_pubkey)
        for i, rcpt in enumerate(receipts):
            keyid = _receipt_signer_keyid(rcpt)
            if keyid != pin:
                fail(
                    "receipt %d signer key %s does not match pinned "
                    "public key %s" % (i, keyid or "unreadable", pinned_pubkey)
                )
    coverage = pack.get("coverage") or []
    if len(coverage) != len(receipts):
        fail("coverage has %d entries for %d receipts" % (len(coverage), len(receipts)))
    else:
        for i, (rcpt, cov) in enumerate(zip(receipts, coverage)):
            try:
                want = _coverage_for(rcpt)
            except Exception as e:
                fail("coverage entry %d could not be recomputed (%s)" % (i, e))
                continue
            if want != cov:
                fail("coverage entry %d does not match its receipt" % i)
    if segment is not None:
        prev = sha256_hex(b"runseal-genesis")
        for i, e in enumerate(segment):
            if not isinstance(e, dict) or not isinstance(e.get("statement_sha256"), str):
                fail("chain segment broken at index %d (malformed entry)" % i)
                break
            try:
                expect = sha256_hex(bytes.fromhex(prev) + bytes.fromhex(e["statement_sha256"]))
            except ValueError:
                fail("chain segment broken at index %d (bad hash encoding)" % i)
                break
            if e.get("prev_hash") != prev or e.get("entry_hash") != expect or e.get("index") != i:
                fail("chain segment broken at index %d" % i)
                break
            prev = e["entry_hash"]
    commitment = pack.get("log_commitment")
    if commitment is not None:
        if segment is None:
            fail("pack claims a log commitment but embeds no chain segment to check it against")
        elif isinstance(commitment, dict):
            if commitment.get("entry_count") != len(segment):
                fail(
                    "log commitment claims %r entries but the embedded chain "
                    "segment has %d" % (commitment.get("entry_count"), len(segment))
                )
            elif segment and commitment.get("head_entry_hash") != segment[-1].get("entry_hash"):
                fail("log commitment head hash does not match the embedded chain head")
            elif segment and commitment.get("head_index") != segment[-1].get("index"):
                fail("log commitment head index does not match the embedded chain head")
    manifest = pack.get("manifest")
    if manifest is not None:
        if not isinstance(manifest, dict) or not manifest_hash_ok(manifest):
            fail("the pack's run manifest does not hash to its claimed manifest_sha256")
        else:
            for f in check_coverage(manifest, receipts):
                fail("completeness: " + f)
    checkpoint = pack.get("checkpoint")
    if checkpoint is not None:
        from .receipt import verify_log_checkpoint

        expected_pk = None
        try:
            sig0 = (receipts[0].get("signatures") or [{}])[0]
            expected_pk = base64.b64decode(sig0["public_key"])
        except Exception:
            expected_pk = None
        cp_ok, cp_why = verify_log_checkpoint(checkpoint, expected_pk=expected_pk)
        if not cp_ok:
            fail("log checkpoint does not verify: %s" % cp_why)
        elif commitment is not None and isinstance(checkpoint, dict):
            if checkpoint.get("count") != commitment.get("entry_count"):
                fail(
                    "log checkpoint count %r does not match the pack's log "
                    "commitment of %r entries"
                    % (checkpoint.get("count"), commitment.get("entry_count"))
                )
            if checkpoint.get("head_hash") != commitment.get("head_entry_hash"):
                fail("log checkpoint head hash does not match the pack's log commitment head")
    claim = pack.get("log_coverage")
    if isinstance(claim, dict) and claim.get("kind") == "all":
        total = None
        if isinstance(checkpoint, dict) and isinstance(checkpoint.get("count"), int):
            total = checkpoint["count"]
        elif commitment is not None:
            total = commitment.get("entry_count")
        if total is None:
            fail("pack claims whole-log coverage but carries no log count to check it against")
        else:
            covered_idx = set()
            for rcpt in receipts:
                idx = (rcpt.get("transparency") or {}).get("index")
                if idx is not None:
                    covered_idx.add(idx)
            if isinstance(manifest, dict):
                anchor = manifest.get("anchor") or {}
                if isinstance(anchor.get("index"), int):
                    covered_idx.add(anchor["index"])
            missing = sorted(set(range(total)) - covered_idx)
            if missing:
                shown = ", ".join(str(i) for i in missing[:20])
                if len(missing) > 20:
                    shown += " and %d more" % (len(missing) - 20)
                fail(
                    "pack covers %d of %d log entries, missing: %s"
                    % (len(covered_idx & set(range(total))), total, shown)
                )
    if isinstance(claim, dict) and claim.get("kind") == "range":
        lo, hi = claim.get("from"), claim.get("to")
        for rcpt in receipts:
            idx = (rcpt.get("transparency") or {}).get("index")
            if idx is None or not (isinstance(lo, int) and isinstance(hi, int) and lo <= idx <= hi):
                fail(
                    "a receipt at log index %r falls outside the pack's "
                    "stated range %s:%s" % (idx, lo, hi)
                )
                break
    ok = not reasons
    if ok:
        reasons = [
            "PASS: pack hash, merkle root, %d receipt(s), chain segment and "
            "every coverage field recomputed and matching" % len(receipts)
        ]
        signers = pack_signers(pack)
        if len(signers) == 1:
            from .receipt import did_key_for

            reasons.append(
                "PASS: pack signer: %s (%s)"
                % (signers[0], did_key_for(bytes.fromhex(signers[0])))
            )
        elif signers:
            reasons.append(
                "PASS: pack signers: %s (more than one signer across the "
                "pack's receipts)" % ", ".join(signers)
            )
        if pinned_pubkey:
            reasons.append(
                "PASS: every receipt's signer matches the pinned public "
                "key %s" % pinned_pubkey
            )
        if manifest is not None:
            reasons.append(
                "PASS: completeness: the receipts cover exactly the %d "
                "pre-registered tasks in the run manifest, no gaps, no extras"
                % (manifest.get("task_count") or 0)
            )
            by_agent = coverage_by_agent(manifest, receipts)
            if by_agent:
                reasons.append(
                    "PASS: per-agent coverage: "
                    + ", ".join(
                        "%s %d/%d" % (agent, c["covered"], c["total"])
                        for agent, c in sorted(by_agent.items())
                    )
                )
        if commitment is not None:
            reasons.append(
                "PASS: log commitment: the pack is anchored to a transparency "
                "log head of %d entries" % (commitment.get("entry_count") or 0)
            )
        if checkpoint is not None:
            reasons.append(
                "PASS: log checkpoint: the signer's signed statement of the "
                "log head (%d entries) verifies"
                % (checkpoint.get("count") or 0)
            )
        if isinstance(claim, dict) and claim.get("kind") == "all":
            reasons.append(
                "PASS: whole-log coverage: every log entry is covered by a "
                "receipt in this pack or by the manifest anchor it carries"
            )
        if isinstance(claim, dict) and claim.get("kind") == "range":
            reasons.append(
                "PASS: range coverage: every receipt sits inside the pack's "
                "stated log range %s:%s" % (claim.get("from"), claim.get("to"))
            )
    return ok, reasons


def pack_tally(pack):
    """The per-receipt grade tally for a pack: one line per
    receipt naming its manifest task, its agent and the grade
    sealed inside it, then one summary line with the counts.
    Recomputed from the embedded receipts themselves, never from
    the pack's coverage section, so the tally is a read of the
    sealed records, not of the pack's claims about them. This is
    a report of what the receipts record; verify_evidence_pack
    remains the verdict on whether the pack is genuine."""
    lines = []
    counts = {"PASS": 0, "FAIL": 0, "UNGRADED": 0, "NO VERDICT": 0, "UNREADABLE": 0}
    receipts = pack.get("receipts") if isinstance(pack, dict) else None
    if not isinstance(receipts, list):
        return lines
    for i, rcpt in enumerate(receipts):
        rid = rcpt.get("id") if isinstance(rcpt, dict) else None
        label = rid if isinstance(rid, str) and rid else "receipt %d" % i
        try:
            payload, _raw = _payload(rcpt)
            rs = payload["runseal"]
        except Exception:
            lines.append("TALLY %s: grade not readable from the sealed payload" % label)
            counts["UNREADABLE"] += 1
            continue
        stamp = []
        manifest_ref = rs.get("manifest") or {}
        if isinstance(manifest_ref, dict) and manifest_ref.get("task_id"):
            stamp.append("task %s" % manifest_ref["task_id"])
        if rs.get("agent"):
            stamp.append("agent %s" % rs["agent"])
        where = (" " + " ".join(stamp)) if stamp else ""
        outcome = rs.get("outcome") or {}
        grader = rs.get("grader")
        if isinstance(outcome, dict) and outcome.get("kind") == "no_verdict":
            lines.append(
                "TALLY %s%s: NO VERDICT (infrastructure failure: %s)"
                % (label, where, outcome.get("failure_kind") or "unknown")
            )
            counts["NO VERDICT"] += 1
        elif isinstance(grader, dict) and grader.get("present"):
            exit_code = grader.get("exit_code")
            if exit_code is None:
                lines.append("TALLY %s%s: NO VERDICT (the grader produced no exit code)" % (label, where))
                counts["NO VERDICT"] += 1
            else:
                word = "PASS" if exit_code == 0 else "FAIL"
                lines.append(
                    "TALLY %s%s: grade %s (grader exit %s)" % (label, where, word, exit_code)
                )
                counts[word] += 1
        else:
            lines.append("TALLY %s%s: UNGRADED (no grader sealed in this receipt)" % (label, where))
            counts["UNGRADED"] += 1
    parts = []
    if counts["PASS"]:
        parts.append("%d PASS" % counts["PASS"])
    if counts["FAIL"]:
        parts.append("%d FAIL" % counts["FAIL"])
    if counts["UNGRADED"]:
        parts.append("%d ungraded" % counts["UNGRADED"])
    if counts["NO VERDICT"]:
        parts.append("%d no verdict" % counts["NO VERDICT"])
    if counts["UNREADABLE"]:
        parts.append("%d unreadable" % counts["UNREADABLE"])
    lines.append(
        "TALLY: %s of %d receipts" % (", ".join(parts) if parts else "no receipts", len(receipts))
    )
    return lines
