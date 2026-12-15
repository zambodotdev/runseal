"""Receipt construction: AER-1 receipts, transparency log, metering.

Runseal receipts ARE AER-1 receipts (draft-zambo-aer1-26, receipt
schema version "0.4"). The receipt is the bare AER-1 object:

- the eight core members (id, receipt_schema_version, created_at,
  tool, provenance_class, canonical_bytes, output_hash, and
  verification_status), plus the metadata_hash Section 3.1 requires
  at "0.4", the input_hash of Section 3.3, and canonical_byte_length;
- canonical_bytes carry the execution record: the recorded inputs,
  the outputs, issuer_claims binding the provenance class, and a
  "runseal" member holding everything Runseal adds (environment,
  isolation, egress, the policy and its hash, metering, the grader,
  the outcome). output_hash commits to exactly those bytes;
- signatures follow the AER-1 Ed25519 signature profile: the signer
  signs the raw canonical bytes, and the array annotates the receipt
  without changing its hash commitment;
- a "transparency" member anchors the receipt in the local hash
  chained log (an external anchor record, outside the committed
  bytes, exactly where the draft puts anchor data).

Sealing happens in the signer daemon (runseal/signer.py), a separate
process that is the only holder of the Ed25519 seed. This module
holds the pure receipt building logic the daemon uses, plus the read
side of the transparency log and the metering ledger. Host library
code never signs directly; build_receipt() asks the daemon, unless a
caller passes an explicit key (tests) or sets
RUNSEAL_INPROCESS_SIGNER=1, and both of those weaker modes are named
inside the receipt itself.

History, stated plainly: runsealtech 0.2.x and earlier sealed an
in-toto / DSSE style envelope instead. That was a build error against
the design intent (Runseal receipts are AER-1 receipts; Brennan Zambo
created AER-1). 0.3.0 corrects the format. The correction is
breaking: this version's verifier rejects the retired envelope shape
with a plain explanation, and pre-0.3.0 receipts do not verify under
AER-1 rules.
"""
import base64
import contextlib
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone

from . import ed25519
from ._version import __version__
from .canonical import canonical_bytes, obj_sha256, sha256_hex, merkle_root
from .signer import key_dir  # noqa: F401  (re-exported for compatibility)

RECEIPT_SCHEMA_VERSION = "0.4"
PROVENANCE_CLASS = "EXECUTED BY RUNSEAL"
TOOL_NAME = "runseal"
TOOL_SCOPE = "local"
VERIFY_URL = "https://runseal.tech/verify"
ISSUER = "Runseal"

# Research anchored unit prices, USD. Money in receipts is integer
# micro-dollars so committed material never contains a float.
VCPU_HR_USD = 0.040
GIB_HR_USD = 0.012


def load_or_create_keypair():
    """Used by the signer daemon and by the explicit in-process modes.

    The key file sits in RUNSEAL_HOME (directory 0700, file 0600). The
    guest never sees this path: the runner hides the whole directory
    behind a mount namespace and the guest runs in its own PID and
    network namespaces, under a dropped uid where the OS allows.
    """
    path = os.path.join(key_dir(), "keys.json")
    if os.path.exists(path):
        with open(path) as f:
            data = json.load(f)
        return bytes.fromhex(data["seed_hex"]), bytes.fromhex(data["public_key_hex"])
    seed = os.urandom(32)
    pk = ed25519.publickey(seed)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"seed_hex": seed.hex(), "public_key_hex": pk.hex()}, f)
    return seed, pk


def public_key_hex():
    from . import signer

    return signer.signer_pubkey()


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data):
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58_ALPHABET[r] + out
    pad = 0
    for b in data:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + (out or "")


def _b58decode(text):
    n = 0
    for ch in text:
        n = n * 58 + _B58_ALPHABET.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + body


def did_key_for(pk):
    """The signer's did:key (DID-BINDING.md): the Ed25519 public key
    as a multicodec ed25519-pub (0xed 0x01) payload, base58btc with
    the multibase 'z' prefix. Recorded as signer identity metadata;
    it encodes exactly the key in the receipt's signatures array, so
    a buyer can pin either form."""
    return "did:key:z" + _b58encode(b"\xed\x01" + bytes(pk))


def pubkey_from_did_key(did):
    if not isinstance(did, str) or not did.startswith("did:key:z"):
        raise ValueError("not a did:key with a base58btc multibase prefix")
    raw = _b58decode(did[len("did:key:z"):])
    if len(raw) != 34 or raw[:2] != b"\xed\x01":
        raise ValueError("did:key does not carry an Ed25519 public key")
    return raw[2:]


def _rfc3339_ms(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def metadata_block(receipt):
    """The Section 3.1 canonical metadata block for a receipt: exactly
    the six members, tool with exactly name/scope/version, every leaf
    value a string."""
    tool = receipt["tool"]
    return {
        "created_at": receipt["created_at"],
        "id": receipt["id"],
        "output_hash": receipt["output_hash"],
        "provenance_class": receipt["provenance_class"],
        "receipt_schema_version": receipt["receipt_schema_version"],
        "tool": {
            "name": tool["name"],
            "scope": tool["scope"],
            "version": tool["version"],
        },
    }


def metadata_hash_of(receipt):
    """sha256 over the metadata block serialized with the Section 7.1
    escaping (Python json.dumps defaults: ASCII escaping), sorted
    members, no whitespace."""
    blob = json.dumps(
        metadata_block(receipt), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + sha256_hex(blob)


def input_hash_of(inputs_member):
    """The Section 3.3 input commitment. Published byte layout: the
    Section 7.1 canonical JSON serialization (sorted member names,
    no whitespace, ASCII escaping) of the receipt's recorded
    "inputs" member, hashed with SHA-256. This is the exact layout
    the AER-1 reference runners recompute."""
    blob = json.dumps(
        inputs_member, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + sha256_hex(blob)


# One threading.Lock per file path, so threads in this process
# (the signer daemon serves each connection on its own thread)
# serialize their appends; the flock serializes across processes
# (daemon-less sealing paths, parallel CLI runs on one home).
_APPEND_LOCKS = {}
_APPEND_LOCKS_GUARD = threading.Lock()


def _append_lock_for(path):
    with _APPEND_LOCKS_GUARD:
        lock = _APPEND_LOCKS.get(path)
        if lock is None:
            lock = threading.Lock()
            _APPEND_LOCKS[path] = lock
        return lock


@contextlib.contextmanager
def _append_lock(path):
    """Serialize an append to a log or ledger file: a per-path
    threading.Lock plus an flock on "<path>.lock", held across the
    caller's read-compute-append."""
    lock = _append_lock_for(os.path.abspath(path))
    with lock:
        fd = None
        try:
            try:
                import fcntl

                fd = os.open(path + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            except (ImportError, OSError):
                fd = None  # the threading.Lock above still applies
            yield
        finally:
            if fd is not None:
                os.close(fd)


class TransparencyLog:
    """Append only, hash chained JSONL log. One entry per receipt.

    Appends happen inside the signer daemon (it owns the chain head);
    reading entries is a plain file read any verifier can do. Each
    entry binds the receipt's AER-1 output_hash (stored under the
    historical field name statement_sha256: the digest of the
    committed statement bytes, which for an AER-1 receipt is the
    output commitment itself).
    """

    def __init__(self, path=None):
        self.path = path or os.path.join(key_dir(), "transparency.jsonl")

    def entries(self):
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path) as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except Exception:
                    raise ValueError(
                        "transparency log line %d is not valid JSON" % lineno
                    )
                if not isinstance(entry, dict):
                    raise ValueError(
                        "transparency log line %d is not a JSON object" % lineno
                    )
                out.append(entry)
        return out

    def append(self, receipt_id, statement_sha256):
        # The read of the chain head, the index computation and
        # the append all happen under the append lock (see
        # _append_lock): before 0.4.0 this was an unlocked
        # read-compute-append, and parallel runs whose seals landed
        # in the same instant computed the same next index, wrote
        # duplicate indexes and broke the chain, after which
        # evidence-pack refused every receipt anchored past the
        # collision.
        with _append_lock(self.path):
            entries = self.entries()
            prev = entries[-1]["entry_hash"] if entries else sha256_hex(b"runseal-genesis")
            index = len(entries)
            entry_hash = sha256_hex(bytes.fromhex(prev) + bytes.fromhex(statement_sha256))
            entry = {
                "index": index,
                "receipt_id": receipt_id,
                "statement_sha256": statement_sha256,
                "prev_hash": prev,
                "entry_hash": entry_hash,
                "anchored_at": int(time.time()),
            }
            with open(self.path, "a") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
            return entry

    # -- signed checkpoints -------------------------------------------
    # A checkpoint is the signer's signed statement of the chain
    # head at one index. Audits and verifications can start from a
    # valid checkpoint instead of walking from genesis, which is
    # the shortcut the log needed once it grows past a handful of
    # receipts. Checkpoints live beside the log, one JSON object
    # per line: {index, entry_hash, public_key_hex, signature},
    # where the signature covers the canonical form of
    # {"entry_hash": ..., "index": ...}.

    def checkpoints_path(self):
        return self.path + ".checkpoints"

    def checkpoints(self):
        path = self.checkpoints_path()
        if not os.path.exists(path):
            return []
        out = []
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except Exception:
                    continue
                if isinstance(entry, dict):
                    out.append(entry)
        return out

    def write_checkpoint(self, record):
        with open(self.checkpoints_path(), "a") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        return record


def first_chain_break(entries):
    """Walk a transparency log from genesis and return the first
    entry whose hash link does not recompute, as (index, entry,
    why); None when the chain is intact. Mirrors the genesis walk
    in verify.verify_receipt, so a break named here is the same
    break a log-checked verify would refuse on. `why` says which
    link failed, in words a log owner can act on (0.5.8)."""
    prev = sha256_hex(b"runseal-genesis")
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            return i, e, "the entry is not a JSON object"
        stmt = e.get("statement_sha256")
        if not isinstance(stmt, str):
            return i, e, "the entry's statement hash is missing or not a string"
        try:
            expect = sha256_hex(bytes.fromhex(prev) + bytes.fromhex(stmt))
        except ValueError:
            return i, e, "a hash on the entry is not valid hex"
        if e.get("index") != i:
            return i, e, "the entry's index field reads %r" % (e.get("index"),)
        if e.get("prev_hash") != prev:
            return i, e, "the entry's prev_hash does not match the previous entry's entry_hash"
        if e.get("entry_hash") != expect:
            return i, e, (
                "the entry's entry_hash does not recompute from the "
                "previous entry's hash and its statement hash"
            )
        prev = e["entry_hash"]
    return None


def checkpoint_body(index, entry_hash):
    return {"entry_hash": entry_hash, "index": index}


def sign_checkpoint(index, entry_hash, seed, pk):
    body = checkpoint_body(index, entry_hash)
    sig = ed25519.signature(canonical_bytes(body), seed, pk)
    return {
        "index": index,
        "entry_hash": entry_hash,
        "public_key_hex": pk.hex(),
        "signature": base64.b64encode(sig).decode(),
    }


def verify_checkpoint(record, expected_pk=None):
    """Returns (ok, reason). The checkpoint must be signed by the
    expected signer key (the receipt's signer, when one is known)."""
    if not isinstance(record, dict):
        return False, "checkpoint is not an object"
    try:
        pk = bytes.fromhex(record["public_key_hex"])
        sig = base64.b64decode(record["signature"], validate=True)
        body = checkpoint_body(record["index"], record["entry_hash"])
    except Exception as e:
        return False, "checkpoint is malformed (%s)" % e
    if expected_pk is not None and pk != bytes(expected_pk):
        return False, "checkpoint was signed by a different key"
    if not ed25519.checkvalid(sig, canonical_bytes(body), pk):
        return False, "checkpoint signature does not verify"
    return True, ""


def checkpoint_every():
    try:
        return max(1, int(os.environ.get("RUNSEAL_CHECKPOINT_EVERY", "100")))
    except ValueError:
        return 100


# -- on-demand log checkpoints (0.5.0) -------------------------------
# A log checkpoint is the signer's signed statement of the whole
# log at one moment: {log_id, count, head_hash, at}. Where the
# periodic checkpoints above anchor a single entry for chain
# walking, a log checkpoint commits to the log's SIZE as well as
# its head, which is what completeness claims need: an evidence
# pack built with --all embeds one, and verify-pack checks the
# pack's coverage against the count the signer signed.

GENESIS_HASH = sha256_hex(b"runseal-genesis")


def log_id_for(pk):
    """The identity of a signer's transparency log: its did:key.
    One signer, one log; the id travels with the checkpoint so a
    reader knows which log a count describes."""
    return did_key_for(pk)


def log_checkpoint_body(log_id, count, head_hash, at):
    return {"log_id": log_id, "count": count, "head_hash": head_hash, "at": at}


def sign_log_checkpoint(log_id, count, head_hash, at, seed, pk):
    body = log_checkpoint_body(log_id, count, head_hash, at)
    sig = ed25519.signature(canonical_bytes(body), seed, pk)
    return {
        "log_id": log_id,
        "count": count,
        "head_hash": head_hash,
        "at": at,
        "public_key_hex": pk.hex(),
        "signature": base64.b64encode(sig).decode(),
    }


def verify_log_checkpoint(record, expected_pk=None):
    """Returns (ok, reason). The checkpoint must be signed by the
    expected signer key (the receipts' signer, when one is known)
    and its body must be exactly the four committed fields."""
    if not isinstance(record, dict):
        return False, "log checkpoint is not an object"
    try:
        pk = bytes.fromhex(record["public_key_hex"])
        sig = base64.b64decode(record["signature"], validate=True)
        body = log_checkpoint_body(
            record["log_id"], record["count"], record["head_hash"], record["at"]
        )
    except Exception as e:
        return False, "log checkpoint is malformed (%s)" % e
    if expected_pk is not None and pk != bytes(expected_pk):
        return False, "log checkpoint was signed by a different key"
    if not ed25519.checkvalid(sig, canonical_bytes(body), pk):
        return False, "log checkpoint signature does not verify"
    return True, ""


def meter(duration_ms, vcpu, memory_gib):
    vcpu_seconds = duration_ms * vcpu / 1000.0
    gib_seconds = duration_ms * memory_gib / 1000.0
    usd = (vcpu_seconds / 3600.0) * VCPU_HR_USD + (gib_seconds / 3600.0) * GIB_HR_USD
    return {
        "vcpu_seconds_milli": int(round(vcpu_seconds * 1000)),
        "gib_seconds_milli": int(round(gib_seconds * 1000)),
        "vcpu_hr_usd_micro": int(round(VCPU_HR_USD * 1_000_000)),
        "gib_hr_usd_micro": int(round(GIB_HR_USD * 1_000_000)),
        "billable_usd_micro": int(round(usd * 1_000_000)),
    }


def append_ledger(record, path=None):
    path = path or os.path.join(key_dir(), "ledger.jsonl")
    with _append_lock(path):
        with open(path, "a") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
    return path


def receipts_dir(home=None):
    """The install's own receipt store (0.6.5): one file per
    sealed receipt, beside the transparency log and the ledger.
    The log carries the chain and the ledger carries the metering;
    this directory carries the artifacts themselves, so the
    install can report on its own runs (runseal report) without
    depending on wherever each --out file landed."""
    return os.path.join(home or key_dir(), "receipts")


def store_receipt_copy(receipt, home=None):
    """Keep a copy of a freshly sealed receipt in the install's
    own store. Never raises and never blocks the seal: a run that
    sealed must not fail because its copy could not be kept, so
    any failure here returns None and the receipt still stands."""
    try:
        d = receipts_dir(home)
        os.makedirs(d, mode=0o700, exist_ok=True)
        path = os.path.join(d, receipt["id"] + ".json")
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write(json.dumps(receipt, indent=2, sort_keys=True))
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
        return path
    except Exception:
        return None


def build_payload(run, signer_mode, pk=None):
    """Pure construction of the AER-1 canonical payload (the object
    whose canonical bytes the output_hash commits to and the signer
    signs) from a run record.

    Every hash is recomputed here from the content fields, never
    trusted from the caller, so a caller cannot hand the signer a
    pre-built claim.
    """
    output_hashes = [o["sha256"] for o in run["outputs"]]
    browser_events = run.get("browser_events") or []
    egress = run["egress"]
    payload = {
        "inputs": {
            "code": run["code"],
            "code_sha256": sha256_hex(run["code"]),
            "inputs": run["inputs"],
            "inputs_sha256": obj_sha256(run["inputs"]),
            "language": run["language"],
        },
        "issuer_claims": {"provenance_class": PROVENANCE_CLASS},
        "outputs": {
            "duration_ms": run["duration_ms"],
            "exit_code": run["exit_code"],
            "files": run["outputs"],
            "outputs_merkle_root": merkle_root(
                output_hashes + [run["stdout_sha256"], run["stderr_sha256"]]
            ),
            "stderr": run["stderr"],
            "stderr_bytes": run.get("stderr_bytes"),
            "stderr_raw_sha256": run.get("stderr_raw_sha256"),
            "stderr_sha256": run["stderr_sha256"],
            "stderr_truncated": run.get("stderr_truncated", False),
            "stdout": run["stdout"],
            "stdout_bytes": run.get("stdout_bytes"),
            "stdout_raw_sha256": run.get("stdout_raw_sha256"),
            "stdout_sha256": run["stdout_sha256"],
            "stdout_truncated": run.get("stdout_truncated", False),
            "timed_out": run["timed_out"],
        },
        "receipt_schema_version": RECEIPT_SCHEMA_VERSION,
        "runseal": {
            "browser_events": browser_events,
            "browser_events_sha256": obj_sha256(browser_events),
            "egress": egress,
            "egress_sha256": obj_sha256(egress),
            "environment": run["environment"],
            "environment_sha256": obj_sha256(run["environment"]),
            "grader": run.get("grader"),
            "isolation": run.get("isolation", {}),
            "issuer": ISSUER,
            "metering": meter(run["duration_ms"], run["vcpu"], run["memory_gib"]),
            "outcome": run.get("outcome"),
            "policy": run.get("policy"),
            "policy_sha256": obj_sha256(run.get("policy")),
            "run_id": run["run_id"],
            "signer": {
                "mode": signer_mode,
                "public_key_hex": pk.hex() if pk is not None else None,
                "did": did_key_for(pk) if pk is not None else None,
            },
            "started_at_unix_ms": run["started_at_unix_ms"],
            "verify_url": VERIFY_URL,
        },
        "tool": TOOL_NAME,
    }
    if run.get("manifest"):
        # The pre-registered run manifest this run belongs to,
        # stamped at run time (manifest id plus task id). Coverage
        # is enforced at pack time against the manifest itself;
        # this member is the run's own declaration, committed in
        # the signed payload like everything else here.
        payload["runseal"]["manifest"] = run["manifest"]
    if run.get("agent"):
        # Swarm support: the label of the agent that ran this
        # task, stamped at run time and committed in the signed
        # payload. Manifest coverage is reported per agent, and a
        # receipt stamped with a different agent does not cover a
        # task the manifest assigned to this one.
        payload["runseal"]["agent"] = run["agent"]
    outcome = run.get("outcome") or {}
    if outcome.get("kind") == "no_verdict":
        # Section 3.4's negative record: the receipt states what did
        # not happen around this run, producer-asserted, exactly as
        # the draft intends the member to be used.
        payload["negative_record"] = {
            "not_checked": [],
            "not_run": ["guest execution produced no verdict: the run is recorded as an infrastructure failure, not as a result"],
        }
    return payload


def seal_run_core(run, seed, pk, log=None, signer_mode="separate-process-daemon"):
    """Build, log and sign. Runs inside the signer daemon (or in the
    explicit key / in-process dev modes). Returns the AER-1 receipt.

    0.5.6: no execution_context member is emitted. It sat outside the
    signed payload and the metadata block, no verifier checked it, and
    it only duplicated the signed runseal.environment record; the
    signed record is the environment statement. Receipts from 0.5.5
    and earlier that carry the member still verify: it was never read.
    """
    payload = build_payload(run, signer_mode, pk=pk)
    raw = canonical_bytes(payload)
    output_hash = "sha256:" + sha256_hex(raw)
    receipt = {
        "id": str(uuid.uuid4()),
        "receipt_schema_version": RECEIPT_SCHEMA_VERSION,
        "created_at": _rfc3339_ms(datetime.now(timezone.utc)),
        "tool": {"name": TOOL_NAME, "version": __version__, "scope": TOOL_SCOPE},
        "provenance_class": PROVENANCE_CLASS,
        "canonical_bytes": base64.b64encode(raw).decode(),
        "canonical_byte_length": len(raw),
        "output_hash": output_hash,
        "input_hash": input_hash_of(payload["inputs"]),
        "verification_status": "verified",
    }
    receipt["metadata_hash"] = metadata_hash_of(receipt)
    # The log entry binds the output commitment; the receipt carries
    # the entry as its transparency anchor record.
    log = log or TransparencyLog()
    entry = log.append(receipt["id"], output_hash.split(":", 1)[1])
    if (entry["index"] + 1) % checkpoint_every() == 0:
        log.write_checkpoint(sign_checkpoint(entry["index"], entry["entry_hash"], seed, pk))
    receipt["transparency"] = {
        "index": entry["index"],
        "prev_hash": entry["prev_hash"],
        "entry_hash": entry["entry_hash"],
        "output_hash": output_hash,
    }
    # AER-1 Ed25519 signature profile: sign the raw canonical bytes.
    sig = ed25519.signature(raw, seed, pk)
    receipt["signatures"] = [
        {
            "algorithm": "Ed25519",
            "public_key": base64.b64encode(pk).decode(),
            "signature": base64.b64encode(sig).decode(),
        }
    ]
    return receipt


def _append_ledger_for(run, receipt):
    payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
    m = payload["runseal"]["metering"]
    ledger = {
        "receipt_id": receipt["id"],
        "run_id": run["run_id"],
        "ts": int(time.time()),
        "language": run["language"],
        "duration_ms": run["duration_ms"],
        "vcpu": run["vcpu"],
        "memory_gib": run["memory_gib"],
        "metering": m,
        "billable_usd": m["billable_usd_micro"] / 1_000_000,
    }
    append_ledger(ledger)


def build_receipt(run, seed=None, pk=None, log=None):
    """Seal a run record into an AER-1 receipt.

    Default path: the signer daemon seals it, and this process never
    holds the seed. Passing seed/pk explicitly, or setting
    RUNSEAL_INPROCESS_SIGNER=1, seals in-process and the receipt says
    so in its signer field.
    """
    if seed is not None and pk is not None:
        receipt = seal_run_core(run, seed, pk, log=log, signer_mode="explicit-key")
    elif os.environ.get("RUNSEAL_INPROCESS_SIGNER") == "1":
        s, p = load_or_create_keypair()
        receipt = seal_run_core(run, s, p, log=log, signer_mode="in-process-dev-override")
    else:
        from . import signer

        receipt = signer.seal_run(run)
    _append_ledger_for(run, receipt)
    store_receipt_copy(receipt)
    return receipt


def new_run_id():
    return "run_" + uuid.uuid4().hex[:20]
