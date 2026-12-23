"""runseal report (0.6.5): the install's own sealed runs, on one
page the owner can keep and show anyone.

The report reads the receipts this install has stored (a copy of
every receipt it seals, kept under $RUNSEAL_HOME/receipts since
0.6.5; explicit receipt files may also be passed) and renders a
single self-contained HTML file: every run listed with its time,
its command and its verdict. No verdict is cached: each one is
recomputed at generation time by the same verifier `runseal
verify` runs, against the install's own transparency log when the
receipt is anchored in it. A stored receipt whose bytes were
edited after it sealed therefore shows FAIL on the page, with the
check that caught the edit named in its verify detail.

A file passed explicitly is verified byte for byte as given
(0.6.8). Before 0.6.8 the stored copies were read first and the
dedup by receipt id let a stored copy shadow a passed file with
the same id, so a tampered file handed to report on the machine
that sealed it was judged by the genuine stored copy and showed
PASS. Now the passed files are read first and win the dedup; a
stored copy is cross-referenced (the transparency log anchor)
but never substituted, and when a passed file's bytes differ
from the stored copy under the same id the row says so.

Since 0.6.11 a second passed file carrying an id the first
already claimed is listed as a SKIPPED duplicate naming the
conflict, never dropped silently (swarm finding A-F2): the
first passed copy keeps the verdict row, and the skipped row
is excluded from the PASS/FAIL counts but named on the page.

The page is a snapshot. It does not update itself, and its footer
says so, next to the watched record that does stay current.
"""
import base64
import html
import json
import os
from datetime import datetime, timezone

from .receipt import TransparencyLog, public_key_hex, receipts_dir
from .verify import verify_receipt

PRICING_URL = "https://runseal.tech/sandbox-pricing-compared"
TRIAL_MAILTO = "mailto:rambozambo@muse.ai?subject=Runseal%20trial%20enrollment"

INTRO_LINE = (
    "Every verdict on this page was recomputed when the page was "
    "generated, against the receipts stored on this machine. A run "
    "whose stored bytes were edited after it sealed shows FAIL, "
    "with the check that caught it named."
)


def _now_stamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _payload_of(envelope):
    try:
        return json.loads(base64.b64decode(envelope["canonical_bytes"]))
    except Exception:
        return {}


def _command_label(payload):
    """The run's command, as the receipt records it: the language
    and the first line of the code that ran, trimmed to a label.
    The full code is inside the receipt; the page names the run
    the way its owner would."""
    inp = payload.get("inputs") or {}
    code = inp.get("code") or ""
    language = inp.get("language") or "python"
    first = ""
    for line in str(code).splitlines():
        if line.strip():
            first = line.strip()
            break
    if len(first) > 72:
        first = first[:69] + "..."
    return language, first


def _row_sort_key(row):
    idx = row.get("index")
    return (0, idx, "") if isinstance(idx, int) else (1, 0, row.get("created_at") or "")


def collect_rows(extra_paths=(), home=None):
    """Assemble the report's rows: the install's stored receipts
    plus any explicit receipt files, deduplicated by receipt id.

    Each row carries the envelope (or None when the stored copy no
    longer parses, which is itself a FAIL), the verify verdict
    recomputed now, and the reason lines the verifier returned."""
    log = TransparencyLog()
    try:
        entries = log.entries()
    except Exception:
        entries = []
    try:
        checkpoints = log.checkpoints()
    except Exception:
        checkpoints = []
    by_id = {}
    for e in entries:
        if isinstance(e, dict) and e.get("receipt_id"):
            by_id[e["receipt_id"]] = e

    # The stored copies, parsed, by receipt id, read once so a
    # passed file can be compared against the copy this install
    # kept under the same id (cross-reference only, never a
    # substitute for the bytes handed in). The comparison is on
    # the parsed receipt, so a file that merely reserializes the
    # same receipt counts as the same receipt.
    stored_env_by_id = {}
    stored_paths = []
    d = receipts_dir(home)
    if os.path.isdir(d):
        for name in sorted(os.listdir(d)):
            if name.endswith(".json"):
                stored_paths.append(os.path.join(d, name))
    for path in stored_paths:
        try:
            with open(path, "rb") as f:
                env = json.loads(f.read())
            if isinstance(env, dict) and env.get("id"):
                stored_env_by_id.setdefault(env["id"], env)
        except Exception:
            continue

    # Passed files come first: the dedup by receipt id below keeps
    # the first row per id, so a file handed to report is the row
    # that gets verified, byte for byte as given, and the stored
    # copy with the same id fills nothing in for it. Stored
    # receipts follow, for the ids nobody passed.
    sources = []  # (label, path, explicit)
    for p in extra_paths:
        sources.append((os.path.basename(p), p, True))
    for path in stored_paths:
        name = os.path.basename(path)
        sources.append((name[: -len(".json")], path, False))

    rows = []
    seen_ids = set()
    seen_from = {}
    for label, path, explicit in sources:
        try:
            with open(path, "rb") as f:
                raw = f.read()
            envelope = json.loads(raw)
            if not isinstance(envelope, dict):
                raise ValueError("not a JSON object")
        except Exception as e:
            rows.append(
                {
                    "id": label,
                    "created_at": None,
                    "index": None,
                    "command": "",
                    "language": "",
                    "ok": False,
                    "reasons": [
                        "FAIL: %s at %s is not a readable receipt "
                        "(%s); it cannot be verified, so it does not pass"
                        % (
                            "the file passed in" if explicit else "the stored copy",
                            path,
                            e,
                        )
                    ],
                    "output_hash": None,
                    "anchored": False,
                }
            )
            continue
        rid = envelope.get("id")
        payload = _payload_of(envelope)
        language, command = _command_label(payload)
        if rid is not None and rid in seen_ids:
            if explicit:
                # A file handed in under a receipt id another
                # handed-in file already carries (swarm finding
                # A-F2): it is never dropped silently. The first
                # copy keeps the verdict row; this one is listed
                # as a skipped duplicate naming the conflict, so
                # a user auditing a disputed receipt can see
                # that two different files carried the id. A
                # stored copy under an already-seen id stays a
                # silent fill-in: nobody handed it in.
                rows.append(
                    {
                        "id": rid,
                        "created_at": envelope.get("created_at"),
                        "index": None,
                        "command": command,
                        "language": language,
                        "ok": False,
                        "skipped_duplicate": True,
                        "reasons": [
                            "SKIPPED: the file %s was handed in under "
                            "receipt id %s, which %s already carried. "
                            "Two different files carrying one receipt "
                            "id cannot both be the receipt, so this "
                            "copy was not verified; the row for %s "
                            "carries the verdict, computed on that "
                            "file byte for byte."
                            % (
                                label,
                                rid,
                                seen_from.get(rid, "another file"),
                                seen_from.get(rid, "the first file"),
                            )
                        ],
                        "output_hash": envelope.get("output_hash"),
                        "anchored": False,
                    }
                )
            continue
        if rid is not None:
            seen_ids.add(rid)
            seen_from[rid] = ("the file %s" % label) if explicit else ("the stored copy %s" % label)
        entry = by_id.get(rid)
        t = envelope.get("transparency") or {}
        anchored = bool(
            entry is not None
            and isinstance(t.get("index"), int)
            and entry.get("index") == t.get("index")
        )
        if anchored:
            ok, reasons = verify_receipt(
                envelope, log_entries=entries, checkpoints=checkpoints
            )
        else:
            ok, reasons = verify_receipt(envelope)
            reasons = list(reasons) + [
                "note: this receipt is not anchored in this install's "
                "transparency log, so it was verified standalone; its log "
                "position is unproven here"
            ]
        if explicit:
            stored_env = stored_env_by_id.get(rid)
            if stored_env is not None and stored_env != envelope:
                reasons = list(reasons) + [
                    "note: the bytes of the file passed in differ from "
                    "the copy this install stored under the same receipt "
                    "id; the verdict above is computed on the file as "
                    "passed, byte for byte"
                ]
        rows.append(
            {
                "id": rid,
                "created_at": envelope.get("created_at"),
                "index": t.get("index") if isinstance(t.get("index"), int) else None,
                "command": command,
                "language": language,
                "ok": ok,
                "reasons": reasons,
                "output_hash": envelope.get("output_hash"),
                "anchored": anchored,
            }
        )
    rows.sort(key=_row_sort_key)
    return rows, len(entries)


_CSS = """
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:0;background:#0d1117;color:#e6edf3}
main{max-width:860px;margin:0 auto;padding:32px 20px 56px}
h1{font-size:26px;margin:0 0 6px}
.sub{color:#9aa7b4;margin:0 0 4px}
.headline{font-size:19px;margin:22px 0 6px}
table{width:100%;border-collapse:collapse;margin-top:14px}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid #26303c;vertical-align:top;font-size:14px}
th{color:#9aa7b4;font-weight:600}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;word-break:break-all}
.pass{color:#3fb950;font-weight:700}
.fail{color:#f85149;font-weight:700}
.skip{color:#d29922;font-weight:700}
details{margin-top:4px}
summary{cursor:pointer;color:#9aa7b4;font-size:12.5px}
pre{white-space:pre-wrap;word-break:break-word;background:#161b22;border:1px solid #26303c;border-radius:6px;padding:10px;font-size:12px}
footer{margin-top:36px;border-top:1px solid #26303c;padding-top:18px;color:#c6d0da;font-size:14.5px;line-height:1.55}
a{color:#58a6ff}
"""


def render_report(rows, log_count, generated=None):
    """Render the rows as one self-contained HTML page. Every
    dynamic string is escaped; the page carries no scripts and no
    external references, so it reads the same offline, forwarded
    or archived."""
    generated = generated or _now_stamp()
    skipped_rows = [r for r in rows if r.get("skipped_duplicate")]
    verdict_rows = [r for r in rows if not r.get("skipped_duplicate")]
    total = len(verdict_rows)
    passed = sum(1 for r in verdict_rows if r["ok"])
    failed = total - passed
    esc = html.escape
    parts = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append("<title>Runseal report: this install's sealed runs</title>")
    parts.append("<style>%s</style></head><body><main>" % _CSS)
    parts.append("<h1>Runseal report</h1>")
    parts.append('<p class="sub">The sealed runs of this install, on one page.</p>')
    try:
        pk = public_key_hex()
    except Exception:
        pk = None
    if pk:
        parts.append('<p class="sub">Signer public key: <code>%s</code></p>' % esc(pk))
    parts.append('<p class="sub">Generated %s.</p>' % esc(generated))
    parts.append(
        '<p class="headline">%d sealed run%s. Recomputed just now: %d %s, %d %s.</p>'
        % (
            total,
            "" if total == 1 else "s",
            passed,
            "verifies" if passed == 1 else "verify",
            failed,
            "fails" if failed == 1 else "fail",
        )
    )
    parts.append("<p>%s</p>" % esc(INTRO_LINE))
    if skipped_rows:
        parts.append(
            "<p>%d handed-in file%s skipped as a duplicate: another "
            "file with the same receipt id was verified in its place. "
            "Each skipped file is listed below, marked SKIPPED, with "
            "the conflict named.</p>"
            % (len(skipped_rows), "" if len(skipped_rows) == 1 else "s")
        )
    if log_count > total:
        parts.append(
            "<p>The transparency log of this install holds %d sealed runs. "
            "Receipts sealed before runsealtech 0.6.5 were not kept on the "
            "machine, so %d of them are not listed here; pass their receipt "
            "files to runseal report to include them.</p>"
            % (log_count, log_count - total)
        )
    parts.append("<table><thead><tr><th>Sealed</th><th>Run</th><th>Verdict</th></tr></thead><tbody>")
    for r in rows:
        if r.get("skipped_duplicate"):
            verdict = '<span class="skip">SKIPPED</span>'
        else:
            verdict = (
                '<span class="pass">PASS</span>' if r["ok"] else '<span class="fail">FAIL</span>'
            )
        detail = []
        detail.append("receipt id: %s" % (r["id"] or "unknown"))
        if r["index"] is not None:
            detail.append("transparency log index: %d" % r["index"])
        if r["output_hash"]:
            detail.append("output_hash: %s" % r["output_hash"])
        detail.extend(r["reasons"])
        parts.append(
            "<tr><td>%s</td><td>%s<br><code>%s</code></td><td>%s"
            "<details><summary>verify detail</summary><pre>%s</pre></details></td></tr>"
            % (
                esc(r["created_at"] or "unknown time"),
                esc(r["language"] or ""),
                esc(r["command"] or ""),
                verdict,
                esc("\n".join(detail)),
            )
        )
    parts.append("</tbody></table>")
    parts.append(
        "<footer>"
        "<p>This page is a snapshot you generated on %s. It does not update "
        "itself. The watched record is the version that stays current: an "
        "enrolled project's receipts are re-verified every day on a named "
        "collection page anyone can open, and the dated record is kept from "
        "the day of enrollment (it cannot be backdated).</p>"
        "<p>The trial: a first project's first 25 receipts watched free for "
        "72 hours from enrollment, no card. Enroll by email to "
        "rambozambo@muse.ai, subject &quot;Runseal trial enrollment&quot;, "
        "with your project name and the receipt ids.</p>"
        "<p>When the window ends, a plan keeps the record running: Starter "
        "$12/mo, Pro $49/mo, Eval $299/mo. Checking a receipt costs nothing "
        "and needs no account: anyone holding a receipt file can re-check "
        "it with runseal verify.</p>"
        '<p>The trial and the plans, side by side: <a href="%s">%s</a></p>'
        "</footer>" % (esc(generated), PRICING_URL, PRICING_URL)
    )
    parts.append("</main></body></html>")
    return "\n".join(parts) + "\n"
