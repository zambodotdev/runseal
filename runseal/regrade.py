"""Re-grading: score a sealed run's outputs again, without
re-running the guest.

A sealed receipt carries everything a grader consumed the first
time: the guest's stdout, stderr, exit code and output files are
all committed in the signed payload. Re-grading rebuilds the
grader's working directory from those sealed bytes (the output
files under outputs/, guest_stdout.txt, guest_stderr.txt and
guest_result.json, exactly the shape the original grading used)
and runs a grader host-side against them: the grader the caller
supplies, which may be the original grader (does the sealed grade
reproduce?) or an independent one (does a second grader agree?).

The guest never re-runs, so a re-grade cannot be gamed by a
candidate that behaves differently the second time, and it works
on runs whose code is long gone. Re-grading authenticates first,
like replay: a receipt that does not verify is never graded and
never reported as graded.

Returns (status, details) where status is MATCH (the recomputed
grade equals the sealed grade), DIVERGED (it does not), GRADED
(the receipt sealed no grade; this grade is fresh), FAIL (the
receipt does not verify) or NO_VERDICT (the original run produced
no verdict, or the grader itself could not run, so no grade
exists to report).

The grade, here and everywhere in Runseal, is the grader's exit
code: MATCH means the recomputed grader exit code equals the
sealed grader exit code, nothing more and nothing less (swarm
finding C5, adjudicated). Grader stdout is commentary, not the
grade: an honest grader prints timings, paths and free text
that legitimately differ between two runs of the same code, so
stdout is never compared for the status. A different grader is
also a stated use (an independent grader agreeing), and its
code differs from the sealed grader's by design. For a caller
who wants the stricter reading, details always carries both
stdout hashes and both code hashes, plus the booleans
stdout_matches_sealed and grader_code_matches_sealed.
"""
import base64
import os
import shutil
import tempfile

from .aer1 import decode_payload
from .canonical import sha256_hex
from .verify import verify_receipt

# The name handed to the grader runner as the guest program's
# file. The re-grade workdir holds only sealed output files, and
# the runner skips this name when copying outputs, so it must be
# a name no sealed output can carry; output collection at run
# time never seals the guest program's own file.
_NO_GUEST_FILE = ".runseal-regrade-no-guest-file"


def _safe_relpath(name):
    """A sealed output name, made safe to write under a fresh
    directory: relative, no parent references, no absolute prefix.
    Returns the normalized relative path, or None when the name
    cannot be written safely. Output names are honest relative
    paths by construction (the collector records workdir-relative
    names), so a name that fails here came from a hand-built
    receipt and is refused, never followed."""
    if not isinstance(name, str) or not name:
        return None
    if name.startswith(("/", "\\")):
        return None
    parts = []
    for part in name.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    return os.path.join(*parts)


def _materialize_outputs(files, workdir):
    """Write the sealed output files into workdir, so the grader
    runner copies them into its outputs/ exactly as it did for
    the original run. Returns (supplied, not_supplied): the names
    written, and one {name, reason} per sealed file that could
    not be supplied (no content was sealed for it, or its name
    is not a safe relative path)."""
    supplied = []
    not_supplied = []
    for entry in files:
        if not isinstance(entry, dict):
            not_supplied.append({"name": repr(entry), "reason": "malformed output entry"})
            continue
        name = entry.get("name")
        rel = _safe_relpath(name)
        if rel is None:
            not_supplied.append(
                {"name": name, "reason": "the sealed name is not a safe relative path"}
            )
            continue
        content = entry.get("content")
        if content is None:
            not_supplied.append(
                {"name": name, "reason": "the receipt seals this file's hash but not its content"}
            )
            continue
        try:
            data = (
                base64.b64decode(content)
                if entry.get("content_encoding") == "base64"
                else content.encode("utf-8")
            )
        except Exception:
            not_supplied.append({"name": name, "reason": "the sealed content cannot be decoded"})
            continue
        dest = os.path.join(workdir, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        supplied.append(name)
    return supplied, not_supplied


def regrade_receipt(receipt, grader_code, language=None, timeout=60):
    """Re-grade one receipt. Returns (status, details)."""
    ok, reasons = verify_receipt(receipt)
    if not ok:
        return "FAIL", {"authenticated": False, "verify_reasons": reasons}
    payload = decode_payload(receipt)
    rs = payload["runseal"]
    inp = payload["inputs"]
    outp = payload["outputs"]
    outcome = rs.get("outcome") or {}
    if outcome.get("kind") == "no_verdict":
        return "NO_VERDICT", {
            "authenticated": True,
            "receipt_id": receipt.get("id"),
            "outcome": outcome,
            "note": "the original run produced NO VERDICT (infrastructure "
            "failure), so there are no task outputs to grade",
        }
    sealed = rs.get("grader")
    if not isinstance(sealed, dict) or not sealed.get("present"):
        sealed = None
    lang = (
        language
        or (sealed.get("language") if sealed else None)
        or inp.get("language")
        or "python"
    )
    workdir = tempfile.mkdtemp(prefix="runseal-regrade-")
    try:
        supplied, not_supplied = _materialize_outputs(outp.get("files") or [], workdir)
        guest = {
            "exit_code": outp.get("exit_code"),
            "timed_out": bool(outp.get("timed_out")),
            "stdout": outp.get("stdout") or "",
            "stderr": outp.get("stderr") or "",
        }
        from .runner import _run_grader

        record, infra = _run_grader(grader_code, lang, workdir, _NO_GUEST_FILE, guest, timeout)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    details = {
        "authenticated": True,
        "receipt_id": receipt.get("id"),
        "grader_language": lang,
        "grader_code_sha256": sha256_hex(grader_code),
        "outputs_supplied": supplied,
        "outputs_not_supplied": not_supplied,
        "sealed_grader": (
            {
                "exit_code": sealed.get("exit_code"),
                "code_sha256": sealed.get("code_sha256"),
                "stdout_sha256": sealed.get("stdout_sha256"),
            }
            if sealed
            else None
        ),
    }
    if infra is not None:
        details["infra"] = {"failure_kind": infra[0], "detail": infra[1]}
        details["recomputed"] = {
            "exit_code": record.get("exit_code"),
            "stdout": record.get("stdout"),
        }
        return "NO_VERDICT", details
    details["recomputed"] = {
        "exit_code": record.get("exit_code"),
        "stdout": record.get("stdout"),
        "stdout_sha256": record.get("stdout_sha256"),
        "duration_ms": record.get("duration_ms"),
        "guest_outputs_supplied": record.get("guest_outputs_supplied"),
    }
    if sealed is not None:
        # The stricter readings, for callers who want them
        # (see the module docstring): they inform, they never
        # gate the status.
        details["stdout_matches_sealed"] = (
            record.get("stdout_sha256") == sealed.get("stdout_sha256")
        )
        details["grader_code_matches_sealed"] = (
            details["grader_code_sha256"] == sealed.get("code_sha256")
        )
    if sealed is None:
        return "GRADED", details
    if record.get("exit_code") == sealed.get("exit_code"):
        return "MATCH", details
    return "DIVERGED", details
