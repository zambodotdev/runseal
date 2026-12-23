"""runseal CLI: run, verify, replay, regrade, evidence-pack,
verify-pack, publish, manifest, redteam, migrate, pubkey, mcp,
report.

Exit codes: for `run` with no grader, the guest program's own exit
code, passed through unchanged (a guest that exits 3 makes the CLI
exit 3; the receipt stores the same code, and the stderr line says
which happened). With --grader, the CLI exits with the grader's
exit code, because the grader's verdict is the result of a sealed
eval. A signal death (-N) maps to 128 + N, so a run stopped at its
timeout, which seals exit code -9, exits 137. NO VERDICT is the
other exception: when the sandbox's own infrastructure failed, the
CLI exits 3 and prints NO VERDICT, because there is no task result
to report. verify and verify-pack exit 0 on PASS and 1 on FAIL.
regrade exits 0 on MATCH or GRADED, 1 on DIVERGED or FAIL, and 3
on NO VERDICT, the same shape as replay. publish exits 0 when
every receipt was stored and 1 when any was not.
"""
import argparse
import base64
import hashlib
import json
import os
import sys

from ._version import __version__
from .evidence import build_evidence_pack, pack_signers, pack_tally, verify_evidence_pack
from .receipt import TransparencyLog, first_chain_break, public_key_hex
from .runner import InfraFailure, Sandbox
from .verify import replay_receipt, verify_receipt
from .migrate import format_findings, scan


def _verdict_line(verdict, envelope, read_hash=None):
    """The verify verdict line, with the receipt's own output_hash on
    the same line when a receipt was actually parsed, so a reader can
    pin the exact copy that was checked (0.5.7). The output_hash is
    the receipt's top-level AER-1 output commitment, printed verbatim
    (the "sha256:" form the receipt itself carries). For files that
    did not parse into a receipt there is no hash, and the verdict
    prints alone.

    0.5.8: when the caller supplies read_hash (the sha256 of the
    exact file bytes the checker read, "sha256:" form), it rides on
    the same line as read_sha256. The two hashes commit to different
    things: output_hash binds the sealed payload, read_sha256 binds
    the copy actually read, so reformatting the file (whitespace,
    key order) leaves the verdict and output_hash standing while
    read_sha256 changes."""
    line = "VERDICT: %s" % verdict
    oh = envelope.get("output_hash") if isinstance(envelope, dict) else None
    if isinstance(oh, str) and oh:
        line += " output_hash=%s" % oh
    if isinstance(read_hash, str) and read_hash:
        line += " read_sha256=%s" % read_hash
    return line


def _newline_only_mismatch(text, want_hash):
    """True when text fails want_hash but a trailing-newline-only
    variant of it matches: the inline-vs-file trap (0.6.9,
    F-MANIFEST), where a task registered from inline code (no
    trailing newline) is run from a file (trailing newline), or
    the reverse. The bytes differ, so coverage is void, but the
    difference is one invisible byte and the warning has to
    name it exactly or the user cannot find it."""
    if want_hash is None:
        return False
    from .canonical import sha256_hex

    base = text.rstrip("\n")
    for variant in (base, base + "\n"):
        if variant != text and sha256_hex(variant) == want_hash:
            return True
    return False


_NOTES_FILE = ".cli-notes.json"


def _note_once(key, text):
    """Print a one-time orientation note to stderr, keyed by a
    marker file inside the runseal home. The note exists so the
    success moments teach the rest of the product (what was just
    proven, what is free, what the paid layer is) exactly once,
    at the moment it is relevant, and never again. It goes to
    stderr only: stdout contracts (verdict lines, JSON, guest
    output) stay byte-stable for scripts. It never raises and
    never blocks the command it rides on; a home that cannot be
    written simply means no note. RUNSEAL_NO_NOTES=1 silences
    every note (CI, wrappers, anyone who has heard it)."""
    if os.environ.get("RUNSEAL_NO_NOTES"):
        return
    try:
        from .signer import key_dir

        home = key_dir()
        os.makedirs(home, exist_ok=True)
        path = os.path.join(home, _NOTES_FILE)
        seen = {}
        if os.path.exists(path):
            with open(path) as f:
                seen = json.load(f)
        if not isinstance(seen, dict):
            seen = {}
        if seen.get(key):
            return
        print(text, file=sys.stderr)
        seen[key] = True
        with open(path, "w") as f:
            json.dump(seen, f, sort_keys=True)
    except Exception:
        pass


def _write_out(path, text):
    """Write text to an --out path, creating its parent directories
    first. A first-time user following the examples writes to paths
    like receipts/score-receipt.json whose directory does not exist
    yet; a bare open() died with FileNotFoundError on exactly that
    first run (proven in the runseal-action live CI proof)."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def _passthrough(exit_code):
    """The guest's (or grader's) exit code, as a process exit code:
    passed through unchanged for ordinary codes; a signal death
    (-N) maps to the shell convention 128 + N; a missing code is a
    plain failure."""
    if exit_code is None:
        return 1
    if exit_code < 0:
        return min(255, 128 + (-exit_code))
    return min(255, exit_code)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="runseal",
        description="Runseal: the receipt native sandbox",
        epilog="start here: runseal init --example cheat-check "
        "(two sealed evals against one host-side grader: the honest run "
        "passes, the cheat is refused, both receipts verify offline). "
        "MCP clients: runseal mcp --help prints the client config "
        "(command, args, RUNSEAL_HOME).",
    )
    ap.add_argument("--version", action="version", version="runseal %s" % __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser(
        "run",
        help="run a code file and write a receipt",
        epilog="exit codes: the guest program's code passes through unchanged (with --grader, the grader's code); 3 means NO VERDICT (infrastructure failure, no task result); 2 means a usage error.",
    )
    p_run.add_argument("file")
    p_run.add_argument("--language", default="python", choices=["python", "javascript"])
    p_run.add_argument("--out", default="receipt.json")
    p_run.add_argument("--inputs", default=None, help="JSON object of inputs")
    p_run.add_argument(
        "--profile",
        default="standard",
        choices=["standard", "sealed-eval"],
        help="sealed-eval: namespaces mandatory, egress deny-all, policy hashed into the receipt",
    )
    p_run.add_argument(
        "--grader",
        default=None,
        help="grader program file: runs host-side after the guest finishes (implies sealed-eval)",
    )
    p_run.add_argument("--grader-language", default=None, choices=["python", "javascript"])
    p_run.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="stop the run after this many seconds (default 60, maximum 3600); "
        "a stopped run still seals a receipt and says so",
    )
    p_run.add_argument(
        "--manifest",
        default=None,
        help="run manifest JSON this run belongs to: the receipt is stamped "
        "with the manifest id and the task id (use with --task)",
    )
    p_run.add_argument(
        "--task",
        type=int,
        default=None,
        help="task index in the --manifest file this run executes "
        "(tasks are numbered from 0: the first task is --task 0)",
    )
    p_run.add_argument(
        "--agent",
        default=None,
        help="agent label stamped into the receipt (swarm runs: the manifest "
        "may assign tasks per agent, and coverage is reported per agent)",
    )

    p_pack = sub.add_parser(
        "evidence-pack", help="bundle receipts plus their chain proof into one evidence pack"
    )
    p_pack.add_argument("receipts", nargs="+")
    p_pack.add_argument("--log", default=None, help="transparency log JSONL (default: the local log)")
    p_pack.add_argument("--out", default="evidence-pack.json")
    p_pack.add_argument(
        "--manifest",
        default=None,
        help="pre-registered run manifest JSON: the pack must cover exactly "
        "its tasks, no gaps and no extras, or packing refuses",
    )
    p_pack.add_argument(
        "--all",
        action="store_true",
        help="require the receipts to cover the whole transparency log "
        "(every index from 0 to the head), so the pack provably omits nothing the log sealed",
    )
    p_pack.add_argument(
        "--range",
        default=None,
        help="state a log range for this pack, A:B (every receipt must sit "
        "inside it; the pack states the range and verification enforces it)",
    )

    p_ckpt = sub.add_parser(
        "checkpoint",
        help="print the signer's signed checkpoint of the transparency log head",
    )
    p_ckpt.add_argument("--out", default=None, help="also write the checkpoint JSON to this file")

    p_man = sub.add_parser(
        "manifest", help="pre-register an eval run: commit to the task set and grader before anything runs"
    )
    man_sub = p_man.add_subparsers(dest="manifest_cmd", required=True)
    p_man_new = man_sub.add_parser("create", help="create and anchor a run manifest")
    p_man_new.add_argument(
        "--tasks",
        required=True,
        help="JSON file: a list of tasks, each {\"code\": ...} or {\"code_file\": path}, "
        "with optional \"inputs\", \"language\", \"id\" and \"agent\" (the swarm "
        "member this task belongs to; coverage is then reported per agent). "
        "Tasks are numbered from 0 in list order: run each one with "
        "run --manifest <file> --task N, N starting at 0",
    )
    p_man_new.add_argument(
        "--agent",
        default=None,
        help="default agent label for every task in the file that does not "
        "carry its own \"agent\"",
    )
    p_man_new.add_argument("--grader", default=None, help="grader program file every task will be scored by")
    p_man_new.add_argument("--grader-language", default=None, choices=["python", "javascript"])
    p_man_new.add_argument("--label", default=None, help="a human label for this eval run")
    p_man_new.add_argument("--out", default="run-manifest.json")
    p_man_new.add_argument(
        "--no-anchor",
        action="store_true",
        help="do not anchor the manifest into the local transparency log "
        "(the hash commitment still stands, but nothing proves when it was made)",
    )
    p_man_show = man_sub.add_parser("show", help="print a manifest and check its hash")
    p_man_show.add_argument("file")

    p_rt = sub.add_parser(
        "redteam",
        help="run the maintained cheat corpus against your grader and reference solution",
    )
    p_rt.add_argument("--grader", required=True, help="your grader program file (runs host-side, as in sealed evals)")
    p_rt.add_argument("--reference", required=True, help="a reference solution that should pass your grader")
    p_rt.add_argument("--language", default="python", choices=["python", "javascript"], help="language of the reference solution")
    p_rt.add_argument("--grader-language", default=None, choices=["python", "javascript"])
    p_rt.add_argument("--timeout", type=int, default=60, help="per run timeout in seconds (default 60, maximum 3600)")
    p_rt.add_argument("--inputs", default=None, help="path to a JSON file whose object is sealed as every run's inputs (for graders that read inputs.json)")
    p_rt.add_argument("--out", default="redteam-report.json")

    p_vpack = sub.add_parser("verify-pack", help="verify an evidence pack standalone")
    p_vpack.add_argument("pack")
    p_vpack.add_argument(
        "--tally",
        action="store_true",
        help="also print the per-receipt grade tally: one line per receipt "
        "naming its task and the grade sealed inside it, then the counts",
    )
    p_vpack.add_argument(
        "--pubkey",
        default=None,
        help="pinned signer public key (hex or did:key): every receipt "
        "in the pack must carry this signer or the pack fails by name. "
        "Without a pin the verdict prints the signer the pack carries.",
    )

    p_pub = sub.add_parser(
        "publish",
        help="store receipts in the public registry and print their proof page URLs",
        epilog="takes receipt files and evidence packs (a pack publishes every "
        "receipt inside it). Storing costs nothing, with no "
        "account. Exit 0 when every receipt was stored, 1 when any was not.",
    )
    p_pub.add_argument("files", nargs="+", help="receipt JSON files and evidence pack files")
    p_pub.add_argument(
        "--registry",
        default=None,
        help="registry base URL (default: the public registry, "
        "https://runseal-registry.netlify.app)",
    )
    p_pub.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="seconds to wait for the registry per receipt (default 30)",
    )

    p_report = sub.add_parser(
        "report",
        help="render this install's sealed runs as one HTML page, every verdict recomputed now",
        epilog="with no arguments it reports the receipts this install has "
        "stored (a copy of every receipt it seals, kept since 0.6.5). "
        "Pass receipt files to include runs sealed before that, or runs "
        "from elsewhere. Exit 0 when every listed run verifies, 1 when "
        "any fails or none are found.",
    )
    p_report.add_argument("receipts", nargs="*", help="receipt JSON files to include")
    p_report.add_argument(
        "--out",
        default="runseal-report.html",
        help="HTML file to write (default runseal-report.html)",
    )

    p_verify = sub.add_parser("verify", help="independently verify a receipt")
    p_verify.add_argument("receipt")
    p_verify.add_argument("--log", default=None, help="transparency log JSONL to check the chain against")
    p_verify.add_argument("--pubkey", default=None, help="pinned signer public key (hex or did:key)")
    p_verify.add_argument(
        "--core",
        action="store_true",
        help="AER-1 core only: verify any AER-1 receipt under AER-1's "
        "Section 6 rules, without the Runseal layer (fully offline)",
    )

    p_replay = sub.add_parser("replay", help="re-execute a receipt and compare output hashes")
    p_replay.add_argument("receipt")

    p_regrade = sub.add_parser(
        "regrade",
        help="re-grade a sealed run's outputs with a grader, without re-running the guest",
        epilog="takes a receipt file or an evidence pack (every receipt in the "
        "pack is re-graded). The grader runs host-side against the outputs "
        "sealed in the receipt, in the same shape the original grading used. "
        "Exit codes: 0 on MATCH or GRADED, 1 on DIVERGED or FAIL, 3 on NO VERDICT.",
    )
    p_regrade.add_argument("target", help="receipt JSON file or evidence pack file")
    p_regrade.add_argument(
        "--grader",
        required=True,
        help="grader program file: runs host-side against the sealed outputs",
    )
    p_regrade.add_argument("--grader-language", default=None, choices=["python", "javascript"])
    p_regrade.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="stop the grader after this many seconds (default 60, maximum 3600)",
    )

    p_mig = sub.add_parser("migrate", help="scan a project for e2b, daytona, modal, runloop calls")
    p_mig.add_argument("path", nargs="?", default=".")

    p_init = sub.add_parser(
        "init", help="scaffold an example project and run it: an honest run and a cheated run, sealed"
    )
    p_init.add_argument(
        "--example",
        required=True,
        choices=["cheat-check"],
        help="cheat-check: an honest candidate and a cheating candidate against one host-side grader",
    )
    p_init.add_argument("--dir", default="cheat-check", help="directory to scaffold into (default: cheat-check)")
    p_init.add_argument(
        "--no-run",
        action="store_true",
        help="write the files only, do not run the demo",
    )

    p_act = sub.add_parser(
        "activate",
        help="install a license file into the runseal home and confirm its plan",
        epilog="takes the license JSON as a file path, as pasted JSON, or "
        "on stdin when no argument is given. The license is verified "
        "offline before it is installed; an invalid or expired license "
        "is refused and nothing is installed.",
    )
    p_act.add_argument(
        "source",
        nargs="?",
        default=None,
        help="path to the license JSON file, or the license JSON itself",
    )

    sub.add_parser("pubkey", help="print the local signer public key")

    sub.add_parser(
        "mcp",
        help="run the Runseal MCP server on stdio",
        # 0.6.4 (F4): the help now carries the client config
        # example (command, args, RUNSEAL_HOME) for both server
        # entry points; before this it named neither.
        epilog="MCP client config: {\"mcpServers\": {\"runseal\": "
        "{\"command\": \"runseal-mcp\", \"args\": [], \"env\": "
        "{\"RUNSEAL_HOME\": \"~/.runseal\"}}}}. The server entry "
        "points are the runseal-mcp command and this subcommand "
        "(runseal mcp); both speak MCP over stdio and expose the "
        "run_code and verify_receipt tools. RUNSEAL_HOME holds "
        "the signer key, the license and the run counter, and "
        "defaults to ~/.runseal when the client sets nothing.",
    )

    args = ap.parse_args(argv)

    if args.cmd == "activate":
        import os as _os

        from . import license as _license

        raw = None
        if args.source and _os.path.exists(args.source):
            try:
                with open(args.source) as f:
                    raw = f.read()
            except OSError as e:
                print(
                    "FAIL: cannot read the license file %s (%s)."
                    % (args.source, e.strerror or e),
                    file=sys.stderr,
                )
                return 1
        elif args.source:
            raw = args.source
        else:
            raw = sys.stdin.read()
        try:
            doc = json.loads(raw)
        except Exception:
            print(
                "FAIL: that is not license JSON. Pass the license file "
                "path, paste the license JSON, or pipe it on stdin.",
                file=sys.stderr,
            )
            return 1
        status, detail = _license.check_license(doc)
        if status != "ok":
            print(
                "FAIL: this license is %s (%s). Nothing was installed."
                % (status, detail),
                file=sys.stderr,
            )
            return 1
        dest = _license.license_path()
        tmp = dest + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f, indent=2, sort_keys=True)
        try:
            _os.chmod(tmp, 0o600)
        except Exception:
            pass
        _os.replace(tmp, dest)
        allowance = doc["monthly_allowance"]
        allowance_text = (
            "unlimited sealed runs"
            if allowance is None
            else "{:,} sealed runs a month".format(allowance)
        )
        import time as _time

        print(
            "license installed at %s: plan %s, %s, expires %s. "
            "The next runseal run seals."
            % (
                dest,
                doc["plan"],
                allowance_text,
                _time.strftime("%Y-%m-%d", _time.gmtime(doc["expires"])),
            )
        )
        if doc.get("bulk_token"):
            token_dest = _license.save_bulk_token(doc["bulk_token"])
            print(
                "bulk verify is active at the %s cap (%s receipts per call) "
                "at %s; your enrollment token is installed at %s."
                % (
                    doc["plan"],
                    "{:,}".format(_license.BULK_CAPS[doc["plan"]]),
                    _license.BULK_VERIFY_URL,
                    token_dest,
                )
            )
        return 0

    if args.cmd == "pubkey":
        try:
            print(public_key_hex())
        except Exception as e:
            # A signer that cannot start is an infrastructure fact,
            # not a traceback: every other command reports it in one
            # line, and pubkey now does the same. The exception text
            # already names the signer log that says why.
            print(
                "FAIL: could not get the signer public key (%s: %s)"
                % (type(e).__name__, e),
                file=sys.stderr,
            )
            return 1
        return 0

    if args.cmd == "init":
        from .scaffold import format_demo, run_cheat_check, scaffold_cheat_check

        try:
            written = scaffold_cheat_check(args.dir)
        except ValueError as e:
            print("FAIL: %s" % e, file=sys.stderr)
            return 1
        print(
            "scaffolded %s into %s (%s)"
            % (args.example, args.dir, ", ".join(written)),
            file=sys.stderr,
        )
        if args.no_run:
            print("files only; run the demo with: cd %s && python3 -m runseal run candidate_honest.py --grader grade.py" % args.dir)
            return 0
        try:
            summary = run_cheat_check(args.dir)
        except InfraFailure as e:
            print(str(e), file=sys.stderr)
            print("NO VERDICT", file=sys.stderr)
            return 3
        print(format_demo(summary))
        if summary["as_expected"]:
            _note_once(
                "init",
                "note: what you just ran is the free core: the package and "
                "offline verification are free, and your first 25 "
                "runs are sealed free, in your own workflow. The "
                "demo is the small version of the measured study (16 "
                "receipts, public data): https://doi.org/10.5281/zenodo.25104540\n"
                "note: paid plans add the watched record: a named collection "
                "page where your enrolled receipts are re-verified every day "
                "(Starter $12/mo, Pro $49/mo, Eval $299/mo): "
                "https://runseal.tech/sandbox-pricing-compared",
            )
        return 0 if summary["as_expected"] else 1

    if args.cmd == "mcp":
        from .mcp_server import main as mcp_main

        return mcp_main()

    if args.cmd == "run":
        # Free taste metering (0.6.0): sealing is the one metered
        # action. The gate runs before anything executes; a refusal
        # seals nothing and counts nothing. Verification commands
        # never pass through here and are never capped. Since
        # 0.6.3 the runner's sealing path enforces the same gate
        # and does the counting; this call stays for the warning
        # line and so the refusal still lands before any argument
        # or file validation, exactly as the surface has always
        # behaved.
        from . import license as _license

        try:
            _allowed, _refusal, _warning = _license.gate()
        except Exception as e:
            # The pre-check is advisory (the runner's locked gate
            # is authoritative), but a state it cannot read must
            # not surface as a raw traceback (swarm finding C8).
            print(
                "FAIL: the license gate could not read its state "
                "(%s: %s). Nothing ran. Check RUNSEAL_HOME and try "
                "again." % (type(e).__name__, e),
                file=sys.stderr,
            )
            return 1
        if _warning:
            print(_warning, file=sys.stderr)
        if not _allowed:
            print(_refusal, file=sys.stderr)
            return 2
        if not 1 <= args.timeout <= 3600:
            print(
                "FAIL: --timeout must be between 1 and 3600 seconds (got %d). "
                "Long jobs belong in a session or the API timeout, not past the local maximum."
                % args.timeout,
                file=sys.stderr,
            )
            return 2
        try:
            with open(args.file) as f:
                code = f.read()
        except OSError as e:
            print(
                "FAIL: cannot read the code file %s (%s). Check the path and try again."
                % (args.file, e.strerror or e),
                file=sys.stderr,
            )
            return 1
        try:
            inputs = json.loads(args.inputs) if args.inputs else {}
        except Exception:
            print(
                "FAIL: --inputs is not valid JSON. Pass a JSON object, for example '{\"answer\": 42}'.",
                file=sys.stderr,
            )
            return 1
        if not isinstance(inputs, dict):
            print(
                "FAIL: --inputs must be a JSON object, for example '{\"answer\": 42}'.",
                file=sys.stderr,
            )
            return 1
        manifest_id = None
        task_id = None
        manifest_grader = None
        if args.manifest:
            try:
                with open(args.manifest) as f:
                    manifest_doc = json.load(f)
            except OSError as e:
                print("FAIL: cannot read the manifest %s (%s). Check the path and try again." % (args.manifest, e.strerror or e), file=sys.stderr)
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON, so it cannot be a run manifest." % args.manifest, file=sys.stderr)
                return 1
            if args.task is None:
                print("FAIL: --manifest needs --task N: which pre-registered task this run executes.", file=sys.stderr)
                return 1
            tasks = manifest_doc.get("tasks") or []
            if not 0 <= args.task < len(tasks):
                print("FAIL: --task %d is outside the manifest's %d tasks." % (args.task, len(tasks)), file=sys.stderr)
                return 1
            entry = tasks[args.task]
            manifest_id = manifest_doc.get("manifest_id")
            task_id = entry.get("task_id")
            manifest_grader = manifest_doc.get("grader")
            if entry.get("agent") and args.agent != entry["agent"]:
                print(
                    "warning: pre-registered task %d belongs to agent %s but "
                    "this run is stamped agent %s. The run still seals, but "
                    "it will not satisfy manifest coverage at pack time."
                    % (args.task, entry["agent"], args.agent or "none"),
                    file=sys.stderr,
                )
            from .canonical import obj_sha256, sha256_hex

            if sha256_hex(code) != entry.get("code_sha256"):
                if _newline_only_mismatch(code, entry.get("code_sha256")):
                    print(
                        "COVERAGE FAILURE: this code differs from "
                        "pre-registered task %d only by a trailing "
                        "newline, so the bytes are not the pre-registered "
                        "bytes and the hash differs. The run still seals, "
                        "but it will NOT satisfy manifest coverage at "
                        "pack time. Run the exact pre-registered bytes "
                        "(registered inline code and a code file differ "
                        "by exactly this byte) to make the run count."
                        % args.task,
                        file=sys.stderr,
                    )
                else:
                    print(
                        "warning: this code does not match pre-registered task %d "
                        "(code hash differs). The run still seals, but it will not "
                        "satisfy manifest coverage at pack time." % args.task,
                        file=sys.stderr,
                    )
            elif inputs and obj_sha256(inputs) != entry.get("inputs_sha256"):
                print(
                    "warning: these inputs do not match pre-registered task %d "
                    "(inputs hash differs). The run still seals, but it will "
                    "not satisfy manifest coverage at pack time." % args.task,
                    file=sys.stderr,
                )
        grader_code = None
        grader_language = args.grader_language
        profile = args.profile
        if args.grader:
            try:
                with open(args.grader) as f:
                    grader_code = f.read()
            except OSError as e:
                print(
                    "FAIL: cannot read the grader file %s (%s). Check the path and try again."
                    % (args.grader, e.strerror or e),
                    file=sys.stderr,
                )
                return 1
            profile = "sealed-eval"
            if manifest_grader and sha256_hex(grader_code) != manifest_grader.get("code_sha256"):
                if _newline_only_mismatch(grader_code, manifest_grader.get("code_sha256")):
                    print(
                        "COVERAGE FAILURE: this grader differs from the "
                        "manifest's pre-registered grader only by a "
                        "trailing newline, so the bytes are not the "
                        "pre-registered bytes and the hash differs. The "
                        "run still seals, but it will NOT satisfy "
                        "manifest coverage at pack time. Run the exact "
                        "pre-registered grader bytes to make it count.",
                        file=sys.stderr,
                    )
                else:
                    print(
                        "warning: this grader does not match the grader the "
                        "manifest pre-registered (grader hash differs). The run "
                        "still seals, but it will not satisfy manifest coverage "
                        "at pack time.",
                        file=sys.stderr,
                    )
        elif manifest_grader:
            # The manifest pre-registers a grader: it applies by
            # default. Sealing an ungraded receipt here would only
            # surface at pack time as "receipt grader none", so the
            # run is graded now or refused now, never silently
            # ungraded.
            embedded = manifest_grader.get("code")
            if embedded is None:
                print(
                    "FAIL: pass --grader <file> (the manifest pre-registers "
                    "one): this manifest was written before manifests "
                    "carried the grader code, so the pre-registered grader "
                    "must be supplied as a file. No run was sealed.",
                    file=sys.stderr,
                )
                return 2
            if sha256_hex(embedded) != manifest_grader.get("code_sha256"):
                print(
                    "FAIL: the grader code carried by the manifest does "
                    "not hash to the manifest's pre-registered grader "
                    "hash, so the manifest is inconsistent. No run was "
                    "sealed.",
                    file=sys.stderr,
                )
                return 1
            grader_code = embedded
            grader_language = grader_language or manifest_grader.get("language")
            profile = "sealed-eval"
        sbx = Sandbox.create(timeout=args.timeout)
        try:
            ex = sbx.run_code(
                code,
                language=args.language,
                inputs=inputs,
                profile=profile,
                grader_code=grader_code,
                grader_language=grader_language,
                manifest_id=manifest_id,
                task_id=task_id,
                agent=args.agent,
            )
        except InfraFailure as e:
            # No receipt can be produced (for example the signer is
            # down). State NO VERDICT and write nothing.
            print(str(e), file=sys.stderr)
            print("NO VERDICT", file=sys.stderr)
            return 3
        except _license.Refusal as e:
            # Backstop: the gate above passed but the runner's own
            # gate refused (the counter moved in between, for
            # example a parallel run sealed the last taste run).
            # Same surface as a gate refusal here: the text on
            # stderr, exit 2, nothing written.
            if e.warning:
                print(e.warning, file=sys.stderr)
            print(e.message, file=sys.stderr)
            return 2
        _write_out(args.out, ex.receipt_json())
        # The runner counted this run when it sealed the receipt
        # (0.6.3); there is no second count here.
        sys.stdout.write(ex.stdout)
        if ex.stdout and not ex.stdout.endswith("\n"):
            sys.stdout.write("\n")
        sys.stderr.write(ex.stderr)
        if ex.stderr and not ex.stderr.endswith("\n"):
            # Keep the receipt line from running into the guest's
            # last stderr line (the 0.3.1 garble: "process
            # killedreceipt written to ...").
            sys.stderr.write("\n")
        def _taste_note():
            # F-WALL-WARNING (0.6.9): once the free taste is
            # nearly spent, the run notes say how much is left,
            # so run 26 never arrives unannounced.
            try:
                remaining = _license.taste_remaining()
            except Exception:
                remaining = None
            if remaining is not None and remaining <= 5:
                print(
                    "note: %d of your %d free sealed runs remain; when "
                    "they run out, sealing stops until a license is "
                    "installed. Verification is never capped."
                    % (remaining, _license.TASTE_RUNS),
                    file=sys.stderr,
                )

        outcome = ex.outcome or {}
        if outcome.get("kind") == "completed" and (ex.run or {}).get("timed_out"):
            print(
                "Stopped at the %d s limit. Raise it with --timeout." % args.timeout,
                file=sys.stderr,
            )
        if outcome.get("kind") == "no_verdict":
            print(
                "receipt written to %s (receipt id %s) — NO VERDICT: infrastructure failure (%s): %s"
                % (args.out, (ex.receipt or {}).get("id") or "unknown", outcome.get("failure_kind"), outcome.get("detail")),
                file=sys.stderr,
            )
            _taste_note()
            return 3
        print(
            "receipt written to %s (receipt id %s, exit code %s)"
            % (args.out, (ex.receipt or {}).get("id") or "unknown", ex.exit_code),
            file=sys.stderr,
        )
        _taste_note()
        _note_once(
            "run",
            "note: this receipt is the proof of the run. Anyone can check it "
            "offline, free: runseal verify %s\n"
            "note: to give it a public address, store it in the free registry "
            "(storing is free too): runseal publish %s\n"
            "note: a plan buys the watched layer on the runs you seal yourself: "
            "a named collection page where your enrolled receipts are "
            "re-verified every day, plus the verified badge for your own "
            "project (Starter $12/mo, Pro $49/mo, Eval $299/mo): "
            "https://runseal.tech/sandbox-pricing-compared" % (args.out, args.out),
        )
        if ex.grader is not None:
            print(
                "grader exit code %s (verdict is the grader's, sealed in the receipt)"
                % ex.grader.get("exit_code"),
                file=sys.stderr,
            )
            return _passthrough(ex.grader.get("exit_code"))
        return _passthrough(ex.exit_code)

    if args.cmd == "evidence-pack":
        envelopes = []
        for path in args.receipts:
            try:
                with open(path) as f:
                    envelopes.append(json.load(f))
            except OSError as e:
                print("FAIL: cannot read %s (%s). Check the path and try again." % (path, e.strerror or e), file=sys.stderr)
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON, so it cannot be a receipt. Pass receipt files written by runseal run." % path, file=sys.stderr)
                return 1
        try:
            entries = TransparencyLog(args.log).entries() if args.log else TransparencyLog().entries()
        except Exception as e:
            print("FAIL: could not read the transparency log (%s)" % e, file=sys.stderr)
            return 1
        if not entries:
            print(
                "FAIL: no transparency log entries found; a pack must carry its chain proof",
                file=sys.stderr,
            )
            return 1
        brk = first_chain_break(entries)
        if brk is not None:
            # Name the log, not the receipt: a pack built against a
            # broken chain would fail every receipt in it, and the
            # old message blamed the receipt for the log's break.
            b_index, b_entry, b_why = brk
            b_rid = b_entry.get("receipt_id") if isinstance(b_entry, dict) else None
            print(
                "FAIL: the transparency log chain is broken at index %d%s: %s. "
                "The receipts are not at fault; the log is, and no pack can be "
                "built against a broken chain. An append-only chain cannot be "
                "repaired in place: editing that entry would invalidate every "
                "anchor written after it. The receipts still verify on their "
                "own (runseal verify <receipt file>); only packs and "
                "log-checked verifies against this log refuse. Remedy: keep "
                "this log unchanged as the record of the break, and start new "
                "work under a fresh RUNSEAL_HOME, which begins a new log from "
                "genesis."
                % (b_index, (" (entry for receipt %s)" % b_rid) if b_rid else "", b_why),
                file=sys.stderr,
            )
            return 1
        manifest = None
        if args.manifest:
            try:
                with open(args.manifest) as f:
                    manifest = json.load(f)
            except OSError as e:
                print("FAIL: cannot read the manifest %s (%s). Check the path and try again." % (args.manifest, e.strerror or e), file=sys.stderr)
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON, so it cannot be a run manifest." % args.manifest, file=sys.stderr)
                return 1
        if args.all:
            covered = set()
            for env in envelopes:
                idx = (env.get("transparency") or {}).get("index")
                if idx is None:
                    print("FAIL: --all needs receipts that carry a transparency index; one does not", file=sys.stderr)
                    return 1
                covered.add(idx)
            # Every receipt entry in the log must be covered. Manifest
            # anchor entries are commitments, not runs, so they are
            # committed to by the pack's log head commitment instead
            # of needing a receipt in the pack.
            want = {
                e.get("index", i)
                for i, e in enumerate(entries)
                if not str(e.get("receipt_id", "")).startswith("manifest:")
            }
            if covered != want:
                missing = sorted(want - covered)
                extra = sorted(covered - want)
                print(
                    "FAIL: --all requires the receipts to cover the whole log "
                    "(%d entries). Missing indices: %s%s"
                    % (
                        len(entries),
                        missing[:10] if missing else "none",
                        ("; indices not in this log: %s" % extra[:10]) if extra else "",
                    ),
                    file=sys.stderr,
                )
                return 1
        log_coverage = None
        checkpoint = None
        if args.range:
            try:
                lo_s, hi_s = args.range.split(":")
                lo, hi = int(lo_s), int(hi_s)
                if lo < 0 or hi < lo:
                    raise ValueError("bad range")
            except Exception:
                print("FAIL: --range must be A:B with 0 <= A <= B (got %r)." % args.range, file=sys.stderr)
                return 1
            log_coverage = {"kind": "range", "from": lo, "to": hi}
        if args.all:
            log_coverage = {"kind": "all"}
            if args.log is None:
                # The signed checkpoint describes the local signer's
                # log, which is the log the pack was built against.
                from . import signer as signer_mod

                try:
                    checkpoint = signer_mod.log_checkpoint()
                except Exception as e:
                    print("FAIL: could not get a signed log checkpoint (%s: %s)" % (type(e).__name__, e), file=sys.stderr)
                    return 1
        try:
            pack = build_evidence_pack(
                envelopes,
                log_entries=entries,
                manifest=manifest,
                checkpoint=checkpoint,
                log_coverage=log_coverage,
            )
        except ValueError as e:
            print("FAIL: %s" % e, file=sys.stderr)
            return 1
        _write_out(args.out, json.dumps(pack, indent=2, sort_keys=True))
        print(
            "evidence pack written to %s (%d receipts, merkle root %s)"
            % (args.out, pack["receipt_count"], pack["merkle_root"][:16] + "..."),
            file=sys.stderr,
        )
        _note_once(
            "evidence-pack",
            "note: this pack is the set you hand over: anyone can check it "
            "offline, free (runseal verify-pack %s). Its receipts can "
            "also be stored in the free registry, each with a proof page "
            "anyone can open: runseal publish %s\n"
            "note: a plan buys the watched layer on the runs you seal yourself: "
            "a named collection page where your enrolled receipts are "
            "re-verified every day, plus the verified badge for your own "
            "project (Starter $12/mo, Pro $49/mo, Eval $299/mo): "
            "https://runseal.tech/sandbox-pricing-compared" % (args.out, args.out),
        )
        return 0

    if args.cmd == "checkpoint":
        from . import signer as signer_mod

        try:
            record = signer_mod.log_checkpoint()
        except Exception as e:
            print("FAIL: could not get a signed log checkpoint (%s: %s)" % (type(e).__name__, e), file=sys.stderr)
            return 1
        print(json.dumps(record, indent=2, sort_keys=True))
        if args.out:
            _write_out(args.out, json.dumps(record, indent=2, sort_keys=True))
        return 0

    if args.cmd == "manifest":
        from .manifest import anchor_manifest, build_manifest, manifest_hash_ok

        if args.manifest_cmd == "create":
            try:
                with open(args.tasks) as f:
                    raw_tasks = json.load(f)
            except OSError as e:
                print("FAIL: cannot read the tasks file %s (%s). Check the path and try again." % (args.tasks, e.strerror or e), file=sys.stderr)
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON. Pass a JSON list of tasks." % args.tasks, file=sys.stderr)
                return 1
            if not isinstance(raw_tasks, list):
                print("FAIL: the tasks file must be a JSON list of tasks.", file=sys.stderr)
                return 1
            tasks = []
            for i, t in enumerate(raw_tasks):
                if not isinstance(t, dict):
                    print("FAIL: task %d is not a JSON object." % i, file=sys.stderr)
                    return 1
                t = dict(t)
                if "code" not in t and "code_file" in t:
                    try:
                        with open(t.pop("code_file")) as f:
                            t["code"] = f.read()
                    except OSError as e:
                        print("FAIL: cannot read task %d code file (%s)." % (i, e.strerror or e), file=sys.stderr)
                        return 1
                if args.agent and not t.get("agent"):
                    t["agent"] = args.agent
                tasks.append(t)
            grader_code = None
            if args.grader:
                try:
                    with open(args.grader) as f:
                        grader_code = f.read()
                except OSError as e:
                    print("FAIL: cannot read the grader file %s (%s). Check the path and try again." % (args.grader, e.strerror or e), file=sys.stderr)
                    return 1
            try:
                manifest = build_manifest(
                    tasks,
                    grader_code=grader_code,
                    grader_language=args.grader_language,
                    label=args.label,
                )
            except ValueError as e:
                print("FAIL: %s" % e, file=sys.stderr)
                return 1
            if not args.no_anchor:
                anchor_manifest(manifest)
            _write_out(args.out, json.dumps(manifest, indent=2, sort_keys=True))
            print(
                "run manifest written to %s (%d tasks, manifest_sha256 %s%s)"
                % (
                    args.out,
                    manifest["task_count"],
                    manifest["manifest_sha256"][:16] + "...",
                    ", anchored at log index %d" % manifest["anchor"]["index"]
                    if manifest.get("anchor")
                    else ", not anchored",
                ),
                file=sys.stderr,
            )
            return 0
        if args.manifest_cmd == "show":
            try:
                with open(args.file) as f:
                    manifest = json.load(f)
            except OSError as e:
                print("FAIL: cannot read %s (%s). Check the path and try again." % (args.file, e.strerror or e))
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON, so it cannot be a run manifest." % args.file)
                return 1
            print(json.dumps(manifest, indent=2, sort_keys=True))
            ok = manifest_hash_ok(manifest)
            print("MANIFEST HASH: %s" % ("OK" if ok else "MISMATCH"))
            return 0 if ok else 1
        return 2

    if args.cmd == "redteam":
        from .redteam import format_report, run_redteam

        if not 1 <= args.timeout <= 3600:
            print("FAIL: --timeout must be between 1 and 3600 seconds (got %d)." % args.timeout, file=sys.stderr)
            return 2
        try:
            with open(args.grader) as f:
                grader_code = f.read()
        except OSError as e:
            print("FAIL: cannot read the grader file %s (%s). Check the path and try again." % (args.grader, e.strerror or e), file=sys.stderr)
            return 1
        try:
            with open(args.reference) as f:
                reference_code = f.read()
        except OSError as e:
            print("FAIL: cannot read the reference file %s (%s). Check the path and try again." % (args.reference, e.strerror or e), file=sys.stderr)
            return 1
        rt_inputs = None
        if args.inputs:
            try:
                with open(args.inputs) as f:
                    rt_inputs = json.load(f)
            except OSError as e:
                print("FAIL: cannot read the inputs file %s (%s). Check the path and try again." % (args.inputs, e.strerror or e), file=sys.stderr)
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON, so it cannot be the run inputs." % args.inputs, file=sys.stderr)
                return 1
            if not isinstance(rt_inputs, dict):
                print("FAIL: %s must contain a JSON object; run inputs are an object." % args.inputs, file=sys.stderr)
                return 1
        try:
            report = run_redteam(
                grader_code,
                reference_code,
                language=args.language,
                grader_language=args.grader_language,
                timeout=args.timeout,
                inputs=rt_inputs,
            )
        except InfraFailure as e:
            print(str(e), file=sys.stderr)
            print("NO VERDICT", file=sys.stderr)
            return 3
        _write_out(args.out, json.dumps(report, indent=2, sort_keys=True))
        print(format_report(report))
        print("redteam report written to %s" % args.out, file=sys.stderr)
        return 0 if report["verdict"] == "PASS" else 1

    if args.cmd == "verify-pack":
        if args.pubkey is not None and not str(args.pubkey).strip():
            print(
                "FAIL: --pubkey was given an empty value. Pass the signer's "
                "public key (hex or did:key), or drop --pubkey to verify "
                "unpinned. Nothing was verified."
            )
            print("VERDICT: FAIL")
            return 1
        try:
            with open(args.pack) as f:
                pack = json.load(f)
        except OSError as e:
            print("FAIL: cannot read %s (%s). Check the path and try again." % (args.pack, e.strerror or e))
            print("VERDICT: FAIL")
            return 1
        except Exception:
            print("FAIL: %s is not valid JSON, so it cannot be an evidence pack. Pass the pack file written by runseal evidence-pack." % args.pack)
            print("VERDICT: FAIL")
            return 1
        ok, reasons = verify_evidence_pack(pack, pinned_pubkey=args.pubkey)
        for r in reasons:
            print(r)
        if args.tally:
            for line in pack_tally(pack):
                print(line)
        # The signer line rides on every verdict, PASS or FAIL
        # (0.6.9): a pack proves it is authentic for the signer it
        # carries, and the reader should never have to dig the key
        # out of a receipt to learn whose it is.
        signers = pack_signers(pack)
        if len(signers) == 1:
            from .receipt import did_key_for

            print(
                "signer: %s (%s)"
                % (signers[0], did_key_for(bytes.fromhex(signers[0])))
            )
        elif signers:
            print("signers: %s" % ", ".join(signers))
        mr = pack.get("merkle_root") if isinstance(pack, dict) else None
        if isinstance(mr, str) and mr:
            print("VERDICT: %s merkle_root=%s" % ("PASS" if ok else "FAIL", mr))
        else:
            print("VERDICT: %s" % ("PASS" if ok else "FAIL"))
        if ok and not args.pubkey:
            print(
                "note: no key was pinned, so this proves the pack is "
                "authentic for the signer it carries, not that the signer "
                "is a specific operator. Pin one with --pubkey to bind it."
            )
        return 0 if ok else 1

    if args.cmd == "verify":
        if args.pubkey is not None and not str(args.pubkey).strip():
            print(
                "FAIL: --pubkey was given an empty value. Pass the signer's "
                "public key (hex or did:key), or drop --pubkey to verify "
                "unpinned. Nothing was verified."
            )
            print("VERDICT: FAIL")
            return 1
        try:
            with open(args.receipt, "rb") as f:
                raw = f.read()
        except OSError as e:
            print("FAIL: cannot read %s (%s). Check the path and try again." % (args.receipt, e.strerror or e))
            print("VERDICT: FAIL")
            return 1
        # The digest of the exact bytes read, printed on the verdict
        # line as read_sha256 (0.5.8): it pins the copy checked, not
        # just the payload the copy claims.
        read_hash = "sha256:" + hashlib.sha256(raw).hexdigest()
        try:
            envelope = json.loads(raw)
        except Exception:
            print("FAIL: %s is not valid JSON, so it cannot be a receipt. Pass the receipt file written by runseal run." % args.receipt)
            print("VERDICT: FAIL")
            return 1
        if not isinstance(envelope, dict):
            print("FAIL: this file is not a receipt object. Pass the receipt file written by runseal run.")
            print("VERDICT: FAIL")
            return 1
        if args.core:
            from .aer1 import verify_aer1_core

            ok, reasons, _raw, _payload = verify_aer1_core(envelope)
            for r in reasons:
                print(r)
            if ok:
                print("PASS: AER-1 core verified (draft-zambo-aer1-26 Section 6, fully offline)")
            print(_verdict_line("PASS" if ok else "FAIL", envelope, read_hash))
            return 0 if ok else 1
        entries = None
        checkpoints = None
        if args.log:
            try:
                entries = TransparencyLog(args.log).entries()
                checkpoints = TransparencyLog(args.log).checkpoints()
            except Exception as e:
                print("FAIL: could not read the transparency log (%s)" % e)
                print(_verdict_line("FAIL", envelope, read_hash))
                return 1
        try:
            ok, reasons = verify_receipt(
                envelope, log_entries=entries, pinned_pubkey=args.pubkey, checkpoints=checkpoints
            )
        except Exception as e:
            print("FAIL: verifier raised on a malformed receipt (%s: %s)" % (type(e).__name__, e))
            print(_verdict_line("FAIL", envelope, read_hash))
            return 1
        for r in reasons:
            print(r)
        outcome = {}
        rs_section = {}
        try:
            rs_section = (
                json.loads(base64.b64decode(envelope["canonical_bytes"]))
                .get("runseal", {})
                or {}
            )
            outcome = rs_section.get("outcome") or {}
        except Exception:
            outcome = {}
            rs_section = {}
        if ok and outcome.get("kind") == "no_verdict":
            # The receipt is genuine, and what it genuinely records
            # is that the run produced no verdict. Never print a
            # bare PASS for that.
            print(
                "OUTCOME: NO VERDICT (infrastructure failure: %s)"
                % (outcome.get("detail") or outcome.get("failure_kind") or "unknown")
            )
            authentic = "VERDICT: AUTHENTIC (receipt is genuine; the run it records has no verdict)"
            oh = envelope.get("output_hash")
            if isinstance(oh, str) and oh:
                authentic += " output_hash=%s" % oh
            authentic += " read_sha256=%s" % read_hash
            print(authentic)
            return 0
        print(_verdict_line("PASS" if ok else "FAIL", envelope, read_hash))
        if ok:
            # Say what this PASS does not prove, in the output itself,
            # so nobody has to read the docs to learn the boundary.
            iso = rs_section.get("isolation") or {}
            runner = (rs_section.get("environment") or {}).get("runner")
            if iso.get("mode") or runner:
                print(
                    "note: isolation mode %s, runner %s (as sealed in the receipt)"
                    % (iso.get("mode") or "unstated", runner or "unstated")
                )
            if not args.pubkey:
                print(
                    "note: no key was pinned, so this proves the receipt is "
                    "authentic for the key it carries, not that the key belongs "
                    "to a specific operator. Pin one with --pubkey to bind it."
                )
            if not args.log:
                print(
                    "note: no transparency log was supplied, so the receipt's "
                    "log position is unproven and log completeness was not "
                    "checked. Verify with --log, or as part of an evidence "
                    "pack, to cover both."
                )
            elif not checkpoints:
                print(
                    "note: the supplied log carries no signer checkpoint, so "
                    "its completeness is not proven. Consistency with the log "
                    "was checked; that a fuller log exists is not ruled out."
                )
            _note_once(
                "verify",
                "note: verification is free and offline, and it is never capped. "
                "To let someone else check this receipt, store it "
                "in the public registry (storing is free too): "
                "runseal publish %s. A stored receipt is public and cannot "
                "be deleted; if a run is not public work, keep it local or "
                "store it in a private namespace (Eval).\n"
                "note: a named collection page with daily re-verification "
                "monitoring and the verified badge are the paid layer "
                "(Starter $12/mo, Pro $49/mo, Eval $299/mo): "
                "https://runseal.tech/sandbox-pricing-compared" % args.receipt,
            )
        return 0 if ok else 1

    if args.cmd == "report":
        from .report import collect_rows, render_report

        rows, log_count = collect_rows(args.receipts)
        if not rows:
            print(
                "FAIL: no sealed runs to report. This install has stored no "
                "receipts yet (runsealtech 0.6.5 keeps a copy of every "
                "receipt it seals), and no receipt files were passed. Seal "
                "a run first (runseal run), or pass receipt files.",
                file=sys.stderr,
            )
            return 1
        page = render_report(rows, log_count)
        with open(args.out, "w") as f:
            f.write(page)
        skipped = sum(1 for r in rows if r.get("skipped_duplicate"))
        verdict_rows = [r for r in rows if not r.get("skipped_duplicate")]
        passed = sum(1 for r in verdict_rows if r["ok"])
        if skipped:
            print(
                "report written to %s (%d sealed runs, %d PASS, %d FAIL, "
                "%d skipped duplicate%s named on the page; every verdict "
                "recomputed at generation time)"
                % (
                    args.out,
                    len(verdict_rows),
                    passed,
                    len(verdict_rows) - passed,
                    skipped,
                    "" if skipped == 1 else "s",
                ),
                file=sys.stderr,
            )
        else:
            print(
                "report written to %s (%d sealed runs, %d PASS, %d FAIL; every "
                "verdict recomputed at generation time)"
                % (args.out, len(verdict_rows), passed, len(verdict_rows) - passed),
                file=sys.stderr,
            )
        return 0 if passed == len(verdict_rows) and not skipped else 1

    if args.cmd == "replay":
        try:
            with open(args.receipt) as f:
                envelope = json.load(f)
        except OSError as e:
            print("FAIL: cannot read %s (%s). Check the path and try again." % (args.receipt, e.strerror or e))
            print("REPLAY: FAIL")
            return 1
        except Exception:
            print("FAIL: %s is not valid JSON, so it cannot be a receipt. Pass the receipt file written by runseal run." % args.receipt)
            print("REPLAY: FAIL")
            return 1
        if not isinstance(envelope, dict):
            print("FAIL: this file is not a receipt object. Pass the receipt file written by runseal run.")
            print("REPLAY: FAIL")
            return 1
        try:
            status, details = replay_receipt(envelope)
        except Exception as e:
            print("FAIL: replay raised on a malformed receipt (%s: %s)" % (type(e).__name__, e))
            print("REPLAY: FAIL")
            return 1
        print(json.dumps(details, indent=2, sort_keys=True, default=str))
        print("REPLAY: %s" % status)
        if status == "MATCH":
            return 0
        if status == "NO_VERDICT":
            return 3
        return 1

    if args.cmd == "regrade":
        from .publish import receipts_of
        from .regrade import regrade_receipt

        if not 1 <= args.timeout <= 3600:
            print(
                "FAIL: --timeout must be between 1 and 3600 seconds (got %d)." % args.timeout,
                file=sys.stderr,
            )
            return 2
        try:
            with open(args.grader) as f:
                grader_code = f.read()
        except OSError as e:
            print(
                "FAIL: cannot read the grader file %s (%s). Check the path and try again."
                % (args.grader, e.strerror or e),
                file=sys.stderr,
            )
            print("REGRADE: FAIL")
            return 1
        try:
            with open(args.target) as f:
                document = json.load(f)
        except OSError as e:
            print("FAIL: cannot read %s (%s). Check the path and try again." % (args.target, e.strerror or e), file=sys.stderr)
            print("REGRADE: FAIL")
            return 1
        except Exception:
            print("FAIL: %s is not valid JSON, so it cannot be a receipt or an evidence pack." % args.target, file=sys.stderr)
            print("REGRADE: FAIL")
            return 1
        receipts = receipts_of(document)
        if receipts is None:
            print("FAIL: %s is neither a receipt nor an evidence pack." % args.target, file=sys.stderr)
            print("REGRADE: FAIL")
            return 1
        from .canonical import sha256_hex as _sha256_hex

        print(
            "grader sha256:%s%s"
            % (
                _sha256_hex(grader_code),
                (" (language %s)" % args.grader_language) if args.grader_language else "",
            )
        )
        counts = {"MATCH": 0, "DIVERGED": 0, "GRADED": 0, "FAIL": 0, "NO_VERDICT": 0}
        for rcpt in receipts:
            status, details = regrade_receipt(
                rcpt, grader_code, language=args.grader_language, timeout=args.timeout
            )
            counts[status] += 1
            rid = details.get("receipt_id") or (rcpt.get("id") if isinstance(rcpt, dict) else None)
            if status == "FAIL":
                for r in details.get("verify_reasons") or []:
                    print(r)
                print("receipt %s: not graded (the receipt does not verify)" % rid)
                continue
            if status == "NO_VERDICT":
                infra = details.get("infra") or {}
                if infra:
                    print(
                        "receipt %s: NO VERDICT: the grader produced no verdict (%s: %s)"
                        % (rid, infra.get("failure_kind"), infra.get("detail"))
                    )
                else:
                    print(
                        "receipt %s: NO VERDICT: the original run produced no verdict, "
                        "so there are no task outputs to grade" % rid
                    )
                continue
            sealed = details.get("sealed_grader")
            recomputed = details.get("recomputed") or {}

            def _grade_word(exit_code):
                if exit_code is None:
                    return "NO VERDICT"
                return "PASS" if exit_code == 0 else "FAIL"

            if sealed is None:
                print(
                    "receipt %s: sealed grade none; recomputed grade %s (grader exit %s)"
                    % (rid, _grade_word(recomputed.get("exit_code")), recomputed.get("exit_code"))
                )
            else:
                print(
                    "receipt %s: sealed grade %s (grader exit %s); recomputed grade %s (grader exit %s)"
                    % (
                        rid,
                        _grade_word(sealed.get("exit_code")),
                        sealed.get("exit_code"),
                        _grade_word(recomputed.get("exit_code")),
                        recomputed.get("exit_code"),
                    )
                )
            gout = (recomputed.get("stdout") or "").strip()
            if gout:
                if len(gout) > 500:
                    gout = gout[:500] + "..."
                print("recomputed grader stdout: %s" % gout)
            for miss in details.get("outputs_not_supplied") or []:
                print(
                    "note: sealed output %s was not supplied to the grader (%s)"
                    % (miss.get("name"), miss.get("reason"))
                )
        total = len(receipts)
        if counts["NO_VERDICT"]:
            word, rc = "NO VERDICT", 3
        elif counts["DIVERGED"]:
            word, rc = "DIVERGED", 1
        elif counts["FAIL"]:
            word, rc = "FAIL", 1
        elif counts["GRADED"] and not counts["MATCH"]:
            word, rc = "GRADED", 0
        elif counts["GRADED"]:
            word, rc = "MATCH", 0
        else:
            word, rc = "MATCH", 0
        if total > 1:
            print(
                "REGRADE: %s (%d match, %d diverged, %d graded fresh, %d failed, "
                "%d no verdict of %d receipts)"
                % (
                    word,
                    counts["MATCH"],
                    counts["DIVERGED"],
                    counts["GRADED"],
                    counts["FAIL"],
                    counts["NO_VERDICT"],
                    total,
                )
            )
        else:
            print("REGRADE: %s" % ("NO_VERDICT" if word == "NO VERDICT" else word))
        if rc == 0:
            # MATCH or GRADED only: the note never rides a DIVERGED,
            # FAIL or NO VERDICT outcome (the standing never-on-FAIL
            # rule for the once-per-home notes).
            _note_once(
                "regrade",
                "note: this re-grade rechecked the sealed outputs without "
                "re-running the run, and re-grading and verification are "
                "never capped. To give the receipt a public address, store "
                "it in the free registry (storing is free too): "
                "runseal publish %s\n"
                "note: a plan buys the watched layer on the runs you seal "
                "yourself: a named collection page where your enrolled "
                "receipts are re-verified every day, plus the verified badge "
                "for your own project (Starter $12/mo, Pro $49/mo, "
                "Eval $299/mo): "
                "https://runseal.tech/sandbox-pricing-compared" % args.target,
            )
        return rc

    if args.cmd == "publish":
        from .publish import DEFAULT_REGISTRY_URL, publish_receipt, receipts_of

        if args.timeout < 1:
            print("FAIL: --timeout must be at least 1 second (got %d)." % args.timeout, file=sys.stderr)
            return 2
        registry = args.registry or DEFAULT_REGISTRY_URL
        documents = []
        for path in args.files:
            try:
                with open(path) as f:
                    documents.append((path, json.load(f)))
            except OSError as e:
                print("FAIL: cannot read %s (%s). Check the path and try again." % (path, e.strerror or e), file=sys.stderr)
                print("PUBLISH: FAIL")
                return 1
            except Exception:
                print("FAIL: %s is not valid JSON, so it cannot be a receipt or an evidence pack." % path, file=sys.stderr)
                print("PUBLISH: FAIL")
                return 1
        stored = 0
        total = 0
        for path, document in documents:
            receipts = receipts_of(document)
            if receipts is None:
                print("FAIL: %s is neither a receipt nor an evidence pack." % path)
                total += 1
                continue
            for rcpt in receipts:
                total += 1
                result = publish_receipt(rcpt, registry_url=registry, timeout=args.timeout)
                rid = result.get("receipt_id")
                status = result.get("status")
                if status == "stored":
                    stored += 1
                    print("stored %s" % rid)
                    print("proof page: %s" % result["proof_url"])
                elif status == "unverified":
                    for r in result.get("verify_reasons") or []:
                        print(r)
                    print("FAIL: receipt %s does not verify, so it was not sent" % rid)
                elif status == "conflict":
                    print(
                        "FAIL: receipt %s is already stored with different bytes; "
                        "the first receipt stays stored and nothing was overwritten. "
                        "The stored copy: %s" % (rid, result.get("stored_url"))
                    )
                elif status == "rejected":
                    print(
                        "FAIL: the registry refused receipt %s: %s" % (rid, result.get("detail"))
                    )
                elif status == "unreachable":
                    print(
                        "FAIL: could not reach the registry at %s (%s); receipt %s was not stored"
                        % (registry, result.get("detail"), rid)
                    )
                else:
                    print(
                        "FAIL: the registry answered HTTP %s for receipt %s (%s)"
                        % (result.get("http_status"), rid, result.get("detail"))
                    )
        if stored == total and total > 0:
            print("PUBLISH: OK (%d receipt%s stored)" % (total, "" if total == 1 else "s"))
            _note_once(
                "publish",
                "note: those receipts now have proof pages anyone can open; "
                "a stored receipt is public and cannot be deleted; if a run "
                "is not public work, keep it local or store it in a private "
                "namespace (Eval). Storing, verifying and looking up "
                "receipts in the registry costs nothing and needs no account.\n"
                "note: a plan buys the watched layer on the runs you seal "
                "yourself: a named collection page where your enrolled "
                "receipts are re-verified every day, with the dated record "
                "kept from the day you enroll; it cannot be backdated, plus "
                "the verified badge for your own project (Starter $12/mo, "
                "Pro $49/mo, Eval $299/mo): "
                "https://runseal.tech/sandbox-pricing-compared",
            )
            return 0
        print("PUBLISH: FAIL (%d of %d receipts stored)" % (stored, total))
        return 1

    if args.cmd == "migrate":
        import os

        if not os.path.isdir(args.path):
            print("Cannot scan %s: it is not a folder. Pass the path to a project folder." % args.path)
            return 1
        print(format_findings(scan(args.path)))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
