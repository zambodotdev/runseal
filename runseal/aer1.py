"""AER-1 core verification, shared by the CLI, the library and the
corpus regression tests.

Two layers, exactly as the AER-1 signature profile prescribes:

1. The AER-1 core (this module): the draft-zambo-aer1-26 Section 6
   procedure for ANY AER-1 receipt: core members, canonical base64
   spelling, strict UTF-8, the output commitment, the Section 3.1
   metadata hash, the Section 3.3 input commitment, version
   agreement and provenance binding, and (when a signatures array
   is present) the Ed25519 signature profile over the raw canonical
   bytes. Signatures are optional at this layer, per the profile.

2. The Runseal layer (runseal.verify): everything Runseal adds on
   top: the version and provenance pins, the committed run record,
   a required signature, the signer DID binding, and the
   transparency anchor and chain.

The conformance oracles for this layer are Brennan Zambo's own
reference materials, and they run in the test suite on every build:
the standalone verifier (aer1_verify) and the reference corpus
runner's check functions (conformance.py) over the full 126-vector
evaluated corpus. If this layer ever drifts from the reference
implementation, the suite fails. See tests/test_aer1.py.
"""
import base64
import binascii
import json
import re
from datetime import datetime, timezone

from . import ed25519
from .canonical import canonical_bytes, sha256_hex
from .receipt import input_hash_of, metadata_hash_of

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
B64_RE = re.compile(r"\A[A-Za-z0-9+/]*={0,2}\Z")
RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})\Z"
)
PROV_RE = re.compile(
    r"^(EXECUTED BY [A-Z0-9][A-Z0-9 ._-]*|OBSERVED VIA GATEWAY|LOGGED BY AGENT)\Z"
)
NIL_UUID = "00000000-0000-0000-0000-000000000000"
CORE_MEMBERS = (
    "id",
    "receipt_schema_version",
    "created_at",
    "tool",
    "provenance_class",
    "canonical_bytes",
    "output_hash",
    "verification_status",
)
LEGACY_VERSIONS = ("0.2", "0.3")


def _calendar_ok(ts):
    """Strict RFC 3339 calendar validity, mirroring the reference
    runner's _strict_rfc3339: shape, offset ranges (no +10:60),
    time ranges (a leap-second value of 60 is rejected, per the
    draft), and real calendar days under the Gregorian leap rule.
    Does not depend on fromisoformat's leniencies."""
    if not isinstance(ts, str) or not RFC3339_RE.match(ts):
        return False
    if not ts.endswith("Z"):
        off = ts[-6:]
        try:
            oh, om = int(off[1:3]), int(off[4:6])
        except ValueError:
            return False
        if not (0 <= oh <= 23 and 0 <= om <= 59):
            return False
    try:
        year = int(ts[0:4])
        month = int(ts[5:7])
        day = int(ts[8:10])
        hour = int(ts[11:13])
        minute = int(ts[14:16])
        second = int(ts[17:19])
    except ValueError:
        return False
    if not (1 <= month <= 12):
        return False
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return False
    if month in (1, 3, 5, 7, 8, 10, 12):
        max_day = 31
    elif month in (4, 6, 9, 11):
        max_day = 30
    else:
        is_leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
        max_day = 29 if is_leap else 28
    return 1 <= day <= max_day


def _version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return (0,)


def _is_legacy_production_shape(receipt):
    """Mirror of the reference runner's gate: the legacy production
    shape minted at schema 0.2/0.3, where the creation time rides in
    'timestamp', the tool member is a bare name string, and
    'tool_context' carries the name/version/scope object. Narrow by
    construction: created_at absent, legacy version, bare tool
    string equal to the tool_context name."""
    if not isinstance(receipt, dict):
        return False
    if "created_at" in receipt:
        return False
    if receipt.get("receipt_schema_version") not in LEGACY_VERSIONS:
        return False
    ts = receipt.get("timestamp")
    if not isinstance(ts, str) or not ts:
        return False
    tool = receipt.get("tool")
    ctx = receipt.get("tool_context")
    if not isinstance(tool, str) or not tool:
        return False
    if not isinstance(ctx, dict):
        return False
    if not all(isinstance(ctx.get(k), str) and ctx[k] for k in ("name", "version", "scope")):
        return False
    return ctx.get("name") == tool


def decode_payload(receipt):
    """Decode a receipt's canonical payload object, or None."""
    try:
        raw = base64.b64decode(receipt["canonical_bytes"], validate=True)
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def verify_aer1_core(receipt):
    """The AER-1 core check (draft-26 Section 6 + signature profile).

    Returns (ok, reasons, raw, payload): ok is True only when every
    core check holds; raw is the decoded canonical bytes and payload
    the parsed payload object (either may be None on failure).
    Never raises.
    """
    reasons = []

    def fail(msg):
        reasons.append("FAIL: " + msg)

    raw = None
    payload = None
    try:
        if not isinstance(receipt, dict):
            return False, ["FAIL: receipt is not a JSON object"], None, None
        legacy_prod = _is_legacy_production_shape(receipt)
        required = CORE_MEMBERS
        if legacy_prod:
            required = tuple(
                [k for k in CORE_MEMBERS if k != "created_at"] + ["timestamp", "tool_context"]
            )
        missing = [k for k in required if k not in receipt]
        if missing:
            return (
                False,
                ["FAIL: not an AER-1 receipt: missing core member(s): %s" % ", ".join(missing)],
                None,
                None,
            )

        rid = receipt["id"]
        if not isinstance(rid, str) or not UUID_RE.match(rid):
            fail("id is not a lowercase UUID")
        elif rid == NIL_UUID:
            fail("id is the nil UUID, which no receipt may use")
        version = receipt["receipt_schema_version"]
        if not isinstance(version, str) or not version:
            fail("receipt_schema_version is not a non-empty string")
        created = receipt["timestamp"] if legacy_prod else receipt["created_at"]
        if not _calendar_ok(created):
            fail("created_at is not a calendar-valid RFC 3339 timestamp")
        else:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            if dt > datetime.now(timezone.utc):
                fail("created_at is in the future")
        tool = receipt["tool_context"] if legacy_prod else receipt["tool"]
        if not isinstance(tool, dict) or not all(
            isinstance(tool.get(k), str) and tool[k] for k in ("name", "version", "scope")
        ):
            fail("tool is not an object with non-empty name, version and scope strings")
        if "hash_algorithm" in receipt and receipt["hash_algorithm"] != "sha256":
            fail("hash_algorithm does not agree with sha256")
        pc = receipt["provenance_class"]
        if not isinstance(pc, str) or not PROV_RE.match(pc):
            fail("provenance_class is not one of the AER-1 provenance classes")

        cb = receipt["canonical_bytes"]
        if not isinstance(cb, str) or not B64_RE.match(cb):
            fail("canonical_bytes is not valid base64")
        else:
            try:
                raw = base64.b64decode(cb, validate=True)
            except (binascii.Error, ValueError):
                fail("canonical_bytes is not valid base64")
                raw = None
            if raw is not None:
                if base64.b64encode(raw).decode() != cb:
                    fail("canonical_bytes is not the canonical base64 spelling")
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    fail("canonical_bytes do not decode as strict UTF-8")
                    raw = None
                else:
                    try:
                        payload = json.loads(text)
                    except ValueError:
                        fail("canonical bytes do not parse as JSON")
                        payload = None
                    if payload is not None:
                        if not isinstance(payload, dict):
                            fail("canonical payload is not a JSON object")
                            payload = None
                        # No byte-exact re-encode requirement at this
                        # layer: Section 4 commits to the exact bytes
                        # the producer preserved, whatever their
                        # internal member order (the corpus's own
                        # receipt-01/02 payloads are not in canonical
                        # order, and the reference runner accepts
                        # them). The Runseal layer adds the re-encode
                        # check for Runseal's own receipts, which are
                        # canonical by construction.
        oh = receipt["output_hash"]
        if not isinstance(oh, str) or not HASH_RE.match(oh):
            fail("output_hash is not 'sha256:' plus a lowercase hex digest")
        elif raw is not None and oh != "sha256:" + sha256_hex(raw):
            fail("output_hash does not match sha256(canonical_bytes)")
        if raw is not None and "canonical_byte_length" in receipt:
            if receipt["canonical_byte_length"] != len(raw):
                fail("canonical_byte_length does not match the decoded canonical bytes")

        # Legacy determination mirrors the reference runner: the
        # committed version wins when present, else the outer one.
        inner_version = payload.get("receipt_schema_version") if isinstance(payload, dict) else None
        legacy_version = inner_version if inner_version is not None else version
        is_legacy = legacy_prod or str(legacy_version) in LEGACY_VERSIONS

        # Metadata hash: required at "0.4" or later (Section 6 step
        # 4); recomputed and compared whenever present.
        mh = receipt.get("metadata_hash")
        if mh is not None:
            if not isinstance(mh, str) or not HASH_RE.match(mh):
                fail("metadata_hash is not 'sha256:' plus a lowercase hex digest")
            elif isinstance(tool, dict):
                try:
                    if metadata_hash_of(receipt) != mh:
                        fail("metadata_hash does not match the recomputed Section 3.1 metadata block")
                except Exception:
                    fail("metadata_hash could not be recomputed from the receipt members")
        # Absence at "0.4": the draft's Section 6 says a 0.4 receipt
        # without metadata_hash MUST fail, but both reference
        # implementations (aer1_verify and the corpus runner) accept
        # the corpus's own bound-04 vector, which carries none. The
        # core follows the reference implementations here (the
        # ambiguity is recorded in GAPCLOSE-2.md); the Runseal layer
        # requires the hash on Runseal receipts, which always carry
        # it. When present, it is always recomputed and compared.

        # verification_status: the reference runner requires exactly
        # "verified" for every receipt except the legacy production
        # shape, where the status is the producer's own claim.
        if legacy_prod:
            if not isinstance(receipt["verification_status"], str) or not receipt["verification_status"]:
                fail("verification_status is not a non-empty string")
        elif receipt["verification_status"] != "verified":
            fail("verification_status is not 'verified'")
        if not is_legacy:
            # Version agreement + provenance binding (0.4 form).
            if isinstance(payload, dict):
                if inner_version is None or str(inner_version) != str(version):
                    fail(
                        "receipt_schema_version inside the canonical bytes (%r) does "
                        "not match the receipt (%r)" % (inner_version, version)
                    )
                claims = payload.get("issuer_claims")
                committed_pc = claims.get("provenance_class") if isinstance(claims, dict) else None
                if committed_pc is None or committed_pc != pc:
                    fail(
                        "provenance binding: the committed issuer_claims.provenance_class "
                        "(%r) does not match the receipt provenance_class (%r)" % (committed_pc, pc)
                    )
                ih = receipt.get("input_hash")
                if ih is not None:
                    if not isinstance(ih, str) or not HASH_RE.match(ih):
                        fail("input_hash is not 'sha256:' plus a lowercase hex digest")
                    elif "inputs" in payload and input_hash_of(payload["inputs"]) != ih:
                        fail("input_hash does not match the recorded inputs under the published layout")
            else:
                fail("canonical payload did not decode to an object, so binding cannot be checked")

        # Signature profile layer: optional at the core; when a
        # signatures array is present and non-empty, every recognized
        # Ed25519 entry must verify over the raw canonical bytes.
        sigs = receipt.get("signatures")
        if sigs is not None:
            if not isinstance(sigs, list):
                fail("signatures is not a list")
            elif sigs and raw is not None:
                for entry in sigs:
                    if not isinstance(entry, dict):
                        fail("signature entry is not an object")
                        continue
                    if entry.get("algorithm") != "Ed25519":
                        continue  # the profile says: ignore unrecognized algorithms
                    try:
                        pk = base64.b64decode(entry["public_key"], validate=True)
                        sig = base64.b64decode(entry["signature"], validate=True)
                    except Exception as e:
                        fail("signature entry cannot be decoded (%s)" % e)
                        continue
                    if len(pk) != 32 or len(sig) != 64:
                        fail("signature entry has a wrong key or signature length")
                        continue
                    if not ed25519.checkvalid(sig, raw, pk):
                        fail("Ed25519 signature does not verify over the canonical bytes")
    except Exception as e:  # fail closed, in one plain sentence
        return (
            False,
            ["FAIL: this receipt could not be verified (%s: %s); treat it as not verified"
             % (type(e).__name__, e)],
            None,
            None,
        )
    return (not reasons), reasons, raw, payload
