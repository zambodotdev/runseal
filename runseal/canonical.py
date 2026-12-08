"""Canonical JSON and hashing helpers.

Canonical form: UTF-8 JSON, keys sorted, no whitespace, integers and
strings only in signed material (durations are integer milliseconds,
money is integer micro-dollars), so the encoding is exact and portable.
Compatible in spirit with RFC 8785 (JCS) for the value types we sign.
"""
import hashlib
import json


def canonical_bytes(obj):
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def obj_sha256(obj):
    return sha256_hex(canonical_bytes(obj))


def merkle_root(hashes):
    """Merkle root over a list of hex sha256 strings. Empty list hashes empty."""
    if not hashes:
        return sha256_hex(b"")
    level = [bytes.fromhex(h) for h in hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(hashlib.sha256(left + right).digest())
        level = nxt
    return level[0].hex()
