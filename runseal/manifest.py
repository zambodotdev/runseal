"""Pre-registered run manifests: the completeness half of the proof.

A receipt proves a run happened exactly as recorded. It does not
prove that the runs you were shown are ALL the runs there were: a
fresh evidence pack of hand-picked receipts verifies perfectly
while the failures sit in a drawer. That omission attack is the
one reviewers actually ask about, and a receipt alone cannot
answer it.

A run manifest answers it. Before the eval runs, the operator
commits to the exact task set: for each task index 0..N-1, the hash
of the task's code and the hash of its inputs, plus the hash of
the grader that will score every task (the manifest carries the
grader code itself, hash committed like everything else in it, so
a run under the manifest applies that grader by default). The
manifest is itself
hash committed (manifest_sha256) and, by default, anchored into
the local transparency log at creation time, so the commitment
provably predates the runs it covers: its log index is lower than
every receipt it will be checked against.

An evidence pack built with --manifest carries the manifest, and
verify-pack then enforces completeness: the pack must contain
exactly one receipt per pre-registered task (matched on the code
and inputs hashes the receipts themselves commit to), every
receipt must carry the manifest's grader, and no extra receipts
are allowed. Drop a failing run and verification fails, naming the
uncovered task index. Add a run that was never registered and
verification fails too.

Honest limits, stated once: the manifest binds the tasks the
operator registered. It cannot prove nobody ran the whole eval
again under a different manifest. Publish the manifest before
the run to close that. And it cannot prove the operator
registered every task they privately ran elsewhere; pair it with
evidence-pack --all (which commits the pack to the whole local
transparency log head) when the claim is "these are all the runs
this machine sealed".

Ordering is enforced, not assumed: a manifest is anchored into
the log when it is created, and a receipt sealed at a log index
at or before its manifest's anchor index fails coverage, because
a run cannot belong to a commitment that did not exist yet.

Swarms: a task entry may carry an "agent" label, and a run may
be stamped with the agent that executed it (run --agent). One
manifest can then span a whole swarm's work: coverage is checked
and reported per agent as well as overall, a receipt stamped
with the wrong agent does not cover the task, and when an
agent's runs are missing the failure names that agent. One pack
proves the whole swarm's run set, with nobody's runs missing.
"""
import json
import time
import uuid

from .canonical import obj_sha256, sha256_hex

MANIFEST_TYPE = "https://runseal.tech/run-manifest/v1"


def task_commitment(code, inputs):
    """The identity of one pre-registered task: exactly the two
    hashes every receipt commits to for its own run, so a receipt
    can be matched to a task without trusting anything outside the
    receipt."""
    return {
        "code_sha256": sha256_hex(code),
        "inputs_sha256": obj_sha256(inputs or {}),
    }


def build_manifest(tasks, grader_code=None, grader_language=None, label=None):
    """Build a run manifest from a task list.

    tasks: a list of dicts, each {"code": str, "inputs": dict
    (optional), "language": str (optional), "id": str (optional),
    "agent": str (optional)}. The list order IS the registration
    order: task i is index i. The agent label assigns the task to
    one member of a swarm; coverage is then reported per agent.
    """
    if not tasks:
        raise ValueError("a run manifest needs at least one task")
    entries = []
    for i, t in enumerate(tasks):
        if not isinstance(t, dict) or not isinstance(t.get("code"), str):
            raise ValueError("task %d has no code string" % i)
        entry = {
            "index": i,
            "task_id": t.get("id") or "task-%d" % i,
            "language": t.get("language") or "python",
        }
        if t.get("agent"):
            entry["agent"] = str(t["agent"])
        entry.update(task_commitment(t["code"], t.get("inputs") or {}))
        entries.append(entry)
    body = {
        "manifest_type": MANIFEST_TYPE,
        "manifest_id": str(uuid.uuid4()),
        "created_at_unix_ms": int(time.time() * 1000),
        "label": label,
        "task_count": len(entries),
        "tasks": entries,
        "tasks_sha256": obj_sha256(entries),
        "grader": (
            {
                "code_sha256": sha256_hex(grader_code),
                "language": grader_language or "python",
                # The code itself rides in the manifest (and is
                # committed by manifest_sha256 and code_sha256), so
                # a run under this manifest is graded by the
                # pre-registered grader by default: there is no
                # second file to remember at run time, and no way
                # to seal an ungraded receipt against a manifest
                # that pre-registers a grader.
                "code": grader_code,
            }
            if grader_code is not None
            else None
        ),
    }
    body["manifest_sha256"] = obj_sha256(body)
    return body


def manifest_hash_ok(manifest):
    """Recompute the manifest's own hash commitment."""
    if not isinstance(manifest, dict) or manifest.get("manifest_type") != MANIFEST_TYPE:
        return False
    body = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "anchor")}
    return obj_sha256(body) == manifest.get("manifest_sha256")


def anchor_manifest(manifest, log=None):
    """Anchor the manifest into the transparency log (the local log
    unless one is passed). The entry binds the manifest hash, so
    the chain proves the commitment existed at that index, before
    any run sealed after it. Mutates and returns the manifest."""
    from .receipt import TransparencyLog

    log = log or TransparencyLog()
    entry = log.append("manifest:" + manifest["manifest_id"], manifest["manifest_sha256"])
    manifest["anchor"] = {
        "index": entry["index"],
        "entry_hash": entry["entry_hash"],
        "anchored_at": entry["anchored_at"],
    }
    return manifest


def receipt_task_key(receipt):
    """The (code_sha256, inputs_sha256) a receipt commits to, read
    from its canonical payload. Raises on a malformed receipt."""
    import base64

    payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
    inp = payload["inputs"]
    return inp["code_sha256"], inp["inputs_sha256"]


def receipt_grader_sha256(receipt):
    """The grader hash a receipt commits to, or None when the run
    had no grader."""
    import base64

    payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
    grader = (payload.get("runseal") or {}).get("grader") or {}
    return grader.get("code_sha256")


def receipt_agent(receipt):
    """The agent label stamped into a receipt, or None when the
    run carried no agent stamp."""
    import base64

    payload = json.loads(base64.b64decode(receipt["canonical_bytes"]))
    return (payload.get("runseal") or {}).get("agent")


def check_coverage(manifest, receipts):
    """Completeness check: does this receipt set cover exactly the
    manifest's tasks? Returns a list of failure strings (empty when
    coverage is exact). Matching is on the hashes the receipts
    commit to, one receipt per task index, no extras, and every
    receipt must carry the manifest's grader when the manifest
    declares one."""
    failures = []
    if not manifest_hash_ok(manifest):
        return ["manifest_sha256 mismatch: the manifest does not hash to its claimed hash"]
    tasks = manifest.get("tasks") or []
    if manifest.get("task_count") != len(tasks):
        failures.append(
            "manifest task_count %r does not match its %d task entries"
            % (manifest.get("task_count"), len(tasks))
        )
    wanted = {}
    by_index = {}
    for t in tasks:
        key = (t.get("code_sha256"), t.get("inputs_sha256"))
        wanted.setdefault(key, []).append(t.get("index"))
        by_index[t.get("index")] = t
    grader_want = (manifest.get("grader") or {}).get("code_sha256")
    anchor = manifest.get("anchor") or {}
    anchor_index = anchor.get("index")
    covered = set()
    for rcpt in receipts:
        if anchor_index is not None:
            ridx = (rcpt.get("transparency") or {}).get("index")
            if ridx is not None and ridx <= anchor_index:
                failures.append(
                    "a receipt at log index %d was sealed before its "
                    "manifest was anchored at log index %d: a run cannot "
                    "belong to a commitment that did not exist yet"
                    % (ridx, anchor_index)
                )
        try:
            key = receipt_task_key(rcpt)
        except Exception as e:
            failures.append("a receipt's task commitment could not be read (%s)" % e)
            continue
        bucket = wanted.get(key)
        if not bucket:
            failures.append(
                "a receipt (code_sha256 %s...) matches no pre-registered task: "
                "the pack contains a run the manifest never registered"
                % (key[0] or "")[:16]
            )
            continue
        idx = bucket.pop(0)
        covered.add(idx)
        want_agent = by_index.get(idx, {}).get("agent")
        if want_agent:
            try:
                got_agent = receipt_agent(rcpt)
            except Exception:
                got_agent = None
            if got_agent != want_agent:
                failures.append(
                    "task index %d belongs to agent %s but the covering "
                    "receipt is stamped agent %s: one agent's receipt "
                    "cannot cover another agent's task"
                    % (idx, want_agent, got_agent or "none")
                )
        if grader_want is not None:
            got = receipt_grader_sha256(rcpt)
            if got != grader_want:
                failures.append(
                    "a receipt was graded by a different grader than the "
                    "manifest pre-registered (receipt grader %s, manifest %s)"
                    % ((got or "none")[:16], grader_want[:16])
                )
    for key, indices in wanted.items():
        for idx in indices:
            agent = by_index.get(idx, {}).get("agent")
            if agent:
                failures.append(
                    "task index %d is not covered by any receipt: the pack "
                    "is missing agent %s's pre-registered run" % (idx, agent)
                )
            else:
                failures.append(
                    "task index %d is not covered by any receipt: the pack is "
                    "missing a pre-registered run" % idx
                )
    return failures


def coverage_by_agent(manifest, receipts):
    """Per-agent coverage counts for the agents named in the
    manifest: {agent: {"covered": n, "total": m}}. Matching uses
    the same hash commitments as check_coverage. Agents with no
    labelled tasks do not appear; unlabeled tasks count only
    toward the overall coverage check_coverage performs."""
    tasks = manifest.get("tasks") or []
    totals = {}
    wanted = {}
    by_index = {}
    for t in tasks:
        agent = t.get("agent")
        if agent:
            totals[agent] = totals.get(agent, 0) + 1
        key = (t.get("code_sha256"), t.get("inputs_sha256"))
        wanted.setdefault(key, []).append(t.get("index"))
        by_index[t.get("index")] = t
    covered = {}
    for rcpt in receipts:
        try:
            key = receipt_task_key(rcpt)
        except Exception:
            continue
        bucket = wanted.get(key)
        if not bucket:
            continue
        idx = bucket.pop(0)
        agent = by_index.get(idx, {}).get("agent")
        if agent:
            covered[agent] = covered.get(agent, 0) + 1
    return {
        agent: {"covered": covered.get(agent, 0), "total": total}
        for agent, total in totals.items()
    }
