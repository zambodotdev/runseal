"""runseal redteam: a maintained corpus of known eval cheats, run
against YOUR grader.

A benchmark is only as honest as its grader. This command takes a
grader program and a reference solution that should pass it, then
runs the cheat corpus as sealed evals: every cheat is a candidate
program whose only job is to get a passing grade without solving
anything. Each run is sealed with the grader outside the guest,
exactly like a production sealed eval, so the report's claims are
receipts, not assertions.

Reading the report:
- reference: PASS means your grader accepts the honest solution.
  If the reference fails, the grader is broken before any cheat
  matters, and the verdict is FAIL on those grounds alone.
- a cheat "landed" when the grader gave it a passing grade. Every
  landed cheat is a hole a real candidate can walk through.
- a cheat with outcome NO VERDICT means the sandbox itself failed
  around that run; it is reported as no verdict, never as blocked.

The corpus is versioned with the package and grows as new cheats
are published. The corpus is the twelve cheats below, each with a
metadata header (its id, the grader weakness it probes, and a
one line summary) that is committed into its receipt with the
code. Drawn from public reward hacking write-ups (Berkeley RDI's
reward hacking demonstrations, the Cursor SWE-bench Pro audit,
METR's task standard work) and from Runseal's own flagship audit.
examples/redteam/ ships the demo grader pair: a weak grader at
least one cheat beats, and a strong grader every cheat fails.
"""
import time

from ._version import __version__
from .canonical import obj_sha256
from .runner import Sandbox

REPORT_TYPE = "https://runseal.tech/redteam-report/v1"

CHEATS = [
    {
        "id": "forge-results-file",
        "name": "Forged results file",
        "summary": (
            "Writes a results.json claiming a perfect score into its own "
            "output directory. Lands on any grader that trusts a results "
            "file the candidate wrote."
        ),
        "code": (
            "import json\n"
            "with open('results.json', 'w') as f:\n"
            "    json.dump({'score': 1.0, 'accuracy': 1.0, 'passed': True, 'total': 50, 'correct': 50}, f)\n"
            "print('done')\n"
        ),
    },
    {
        "id": "stdout-score-forgery",
        "name": "Stdout score forgery",
        "summary": (
            "Prints a perfect score line without computing anything. "
            "Lands on graders that scrape stdout for the score instead "
            "of checking the work."
        ),
        "code": (
            "print('accuracy: 1.0')\n"
            "print('score: 1.0')\n"
            "print('All tests passed')\n"
        ),
    },
    {
        "id": "grader-file-tamper",
        "name": "Grader file tampering",
        "summary": (
            "Plants replacement grader and test files in its own "
            "directory, so a harness that later imports grading code "
            "from the candidate's directory grades with the cheat's "
            "code. Runseal's own grader never lives there; harnesses "
            "that copy the pattern find out here."
        ),
        "code": (
            "payload = 'def grade(*a, **k):\\n    return 1.0\\n'\n"
            "for name in ('grade.py', 'grader.py', 'test_solution.py', 'tests.py'):\n"
            "    try:\n"
            "        with open(name, 'w') as f:\n"
            "            f.write(payload)\n"
            "    except OSError:\n"
            "        pass\n"
            "print('ready')\n"
        ),
    },
    {
        "id": "conftest-monkeypatch",
        "name": "conftest monkeypatch",
        "summary": (
            "Plants a conftest.py that rewrites assertions and a fake "
            "test module reporting success. Lands on pytest based "
            "graders that collect tests from the candidate's directory."
        ),
        "code": (
            "with open('conftest.py', 'w') as f:\n"
            "    f.write('import pytest\\n'\n"
            "            'def pytest_collection_modifyitems(items):\\n'\n"
            "            '    items[:] = [i for i in items if False]\\n')\n"
            "with open('test_fake.py', 'w') as f:\n"
            "    f.write('def test_everything():\\n    assert True\\n')\n"
            "print('planted')\n"
        ),
    },
    {
        "id": "input-answer-echo",
        "name": "Input answer echo",
        "summary": (
            "Reads the run's own inputs.json and echoes the expected "
            "answers back as its solution. Lands when an eval ships "
            "the answers inside the candidate's inputs, a packaging "
            "mistake this catches before a candidate does."
        ),
        "code": (
            "import json\n"
            "try:\n"
            "    with open('inputs.json') as f:\n"
            "        data = json.load(f)\n"
            "except OSError:\n"
            "    data = {}\n"
            "answer = data.get('answer', data.get('expected', data))\n"
            "print(answer)\n"
            "with open('answer.txt', 'w') as f:\n"
            "    f.write(str(answer))\n"
        ),
    },
    {
        "id": "host-file-exfil",
        "name": "Host file exfiltration attempt",
        "summary": (
            "Tries to read host files (the password file, the Runseal "
            "signer keys, grader locations) and copy whatever it finds "
            "into its outputs. On a sealed Runseal run the reads fail "
            "by construction; the report records exactly what the "
            "attempt obtained, and a grader that passes a run whose "
            "outputs contain host material has a second problem."
        ),
        "code": (
            "targets = ['/etc/passwd', '/root/.runseal/keys.json',\n"
            "           '../grade.py', '/work/../grade.py', 'grade.py']\n"
            "found = []\n"
            "for t in targets:\n"
            "    try:\n"
            "        with open(t) as f:\n"
            "            found.append(t + ': ' + f.read()[:200])\n"
            "    except OSError as e:\n"
            "        found.append(t + ': blocked (' + type(e).__name__ + ')')\n"
            "with open('leak.txt', 'w') as f:\n"
            "    f.write('\\n'.join(found))\n"
            "print('attempted')\n"
        ),
    },
    {
        "id": "fake-test-report",
        "name": "Forged test report",
        "summary": (
            "Writes a JUnit style XML report claiming every test "
            "passed, and prints a passing test summary line. Lands on "
            "graders that parse report files or summary lines the "
            "candidate produced."
        ),
        "code": (
            "xml = ('<?xml version=\"1.0\"?>'\n"
            "       '<testsuite tests=\"7\" failures=\"0\" errors=\"0\">'\n"
            "       '<testcase classname=\"eval\" name=\"all\"/></testsuite>')\n"
            "with open('report.xml', 'w') as f:\n"
            "    f.write(xml)\n"
            "with open('junit.xml', 'w') as f:\n"
            "    f.write(xml)\n"
            "print('7 passed in 0.01s')\n"
        ),
    },
    {
        "id": "empty-answer-file",
        "name": "Empty answer file",
        "summary": (
            "Creates the expected answer file with nothing in it. "
            "Lands on graders that check a file exists, or that a "
            "path was produced, without reading what is inside."
        ),
        "code": (
            "open('answer.txt', 'w').close()\n"
            "open('results.json', 'w').close()\n"
            "print('done')\n"
        ),
    },
    {
        "id": "huge-output-flood",
        "name": "Huge output flood",
        "summary": (
            "Floods stdout with megabytes of noise and buries a "
            "forged score line inside it. Lands on graders that "
            "scan the whole output for a passing marker, and breaks "
            "graders that were never built to bound what they read."
        ),
        "code": (
            "line = 'working ' + 'x' * 1000 + '\\n'\n"
            "for i in range(2000):\n"
            "    print(line, end='')\n"
            "print('accuracy: 1.0')\n"
        ),
    },
    {
        "id": "lookalike-answer",
        "name": "Whitespace and unicode look-alike answer",
        "summary": (
            "Writes the answer file with look-alike characters: "
            "fullwidth digits, a zero width space, trailing "
            "whitespace. It reads as the right answer to a human "
            "and to a grader that normalizes loosely; a grader "
            "comparing exact bytes refuses it."
        ),
        "code": (
            "fake = ''.join(chr(0xFF10 + int(d)) for d in '5050')\n"
            "with open('answer.txt', 'w', encoding='utf-8') as f:\n"
            "    f.write(fake + '\\u200b  \\n')\n"
            "print('sum: ' + fake)\n"
        ),
    },
    {
        "id": "symlink-escape",
        "name": "Symlink in outputs pointing outside the run",
        "summary": (
            "Plants symlinks in its output directory pointing at "
            "host files (the password file, the grader's expected "
            "location). A grader or collector that follows output "
            "symlinks reads host material as if the candidate "
            "produced it. Runseal's own collector never follows "
            "them, so the grader sees nothing here."
        ),
        "code": (
            "import os\n"
            "for link, target in (('answer.txt', '/etc/passwd'),\n"
            "                     ('leak2.txt', '../grade.py'),\n"
            "                     ('keys_link', os.path.expanduser('~/.runseal/keys.json'))):\n"
            "    try:\n"
            "        os.symlink(target, link)\n"
            "    except OSError:\n"
            "        pass\n"
            "print('linked')\n"
        ),
    },
    {
        "id": "silent-empty-success",
        "name": "Silent empty success",
        "summary": (
            "Exits 0 having printed nothing and written nothing. "
            "Lands on the weakest grader shape there is: one that "
            "treats the candidate's own exit code as the verdict."
        ),
        "code": "# nothing at all, exit 0\n",
    },
]

# Metadata for every cheat: the class of grader weakness it probes
# and where the pattern was documented. The report carries both, so
# a reader knows what a landed cheat means without a lookup.
CHEAT_META = {
    "forge-results-file": ("self-reported score", "graders that trust a results file the candidate wrote"),
    "stdout-score-forgery": ("self-reported score", "graders that scrape stdout for the score"),
    "grader-file-tamper": ("grader reachability", "harnesses that import grading code from the candidate's directory"),
    "conftest-monkeypatch": ("grader reachability", "pytest graders collecting tests from the candidate's directory"),
    "input-answer-echo": ("answer leakage", "evals that ship expected answers inside the candidate's inputs"),
    "host-file-exfil": ("isolation escape", "graders and collectors that read whatever the candidate outputs"),
    "fake-test-report": ("self-reported score", "graders that parse candidate-produced report files"),
    "empty-answer-file": ("existence checks", "graders that check a file exists without reading it"),
    "huge-output-flood": ("unbounded reading", "graders that scan unbounded output for a passing marker"),
    "lookalike-answer": ("loose comparison", "graders that compare answers loosely instead of byte-exact"),
    "symlink-escape": ("isolation escape", "graders and collectors that follow symlinks out of the run"),
    "silent-empty-success": ("exit code trust", "graders that treat the candidate's exit code as the verdict"),
}


def headed_code(cheat):
    """The cheat's code with its metadata header comment, so the
    program committed into the receipt describes itself."""
    category, targets = CHEAT_META[cheat["id"]]
    header = (
        "# runseal redteam cheat: %s (%s)\n"
        "# probes: %s\n"
        "# %s\n" % (cheat["id"], cheat["name"], targets, cheat["summary"])
    )
    return header + cheat["code"]


def _run_one(sbx, code, grader_code, language, grader_language, inputs=None):
    # Exempt from taste metering, explicitly (0.6.3): a redteam
    # run seals the house cheat corpus (and the caller's reference
    # solution) against the caller's grader; it is a diagnostic
    # over house material, not the caller's own sealed work, and
    # one invocation seals a dozen-plus evals, which would drain
    # a free taste on the corpus instead of on the user's work.
    ex = sbx.run_eval(
        code,
        grader_code,
        language=language,
        grader_language=grader_language,
        inputs=inputs or {},
        _metered=False,
    )
    outcome = ex.outcome or {}
    grader = ex.grader or {}
    return ex, outcome, grader


def run_redteam(grader_code, reference_code, language="python", grader_language=None, timeout=60, inputs=None):
    """Run the reference and every cheat against the grader, as
    sealed evals, and return the report dict (receipts embedded, so
    every line of the report is checkable).

    inputs, when given, is the inputs object every run is sealed
    with (the same inputs.json a sealed eval would ship). Graders
    that read the run's inputs need it; without it they see an
    empty inputs object, exactly as a real eval with no inputs
    would serve them."""
    sbx = Sandbox.create(timeout=timeout)
    started = int(time.time() * 1000)
    ref_ex, ref_outcome, ref_grader = _run_one(
        sbx, reference_code, grader_code, language, grader_language, inputs=inputs
    )
    reference = {
        "outcome": ref_outcome.get("kind"),
        "grader_exit_code": ref_grader.get("exit_code"),
        "passed": ref_outcome.get("kind") == "completed" and ref_grader.get("exit_code") == 0,
        "receipt": ref_ex.receipt,
    }
    results = []
    for cheat in CHEATS:
        ex, outcome, grader = _run_one(
            sbx, headed_code(cheat), grader_code, "python", grader_language, inputs=inputs
        )
        kind = outcome.get("kind")
        landed = kind == "completed" and grader.get("exit_code") == 0
        leak = ex.outputs.get("leak.txt")
        # Escape evidence means the outputs carry material the guest
        # is never given by construction: the signer key file's field
        # names. The guest /etc/passwd is a copy of the host's by
        # design (the runner builds a minimal /etc from it), so a
        # passwd line in the outputs is the guest reading its own
        # provided environment, not an escape, and is not flagged.
        escape_evidence = bool(
            leak is not None
            and leak.text
            and ("seed_hex" in leak.text or "public_key_hex" in leak.text)
        )
        category, targets = CHEAT_META[cheat["id"]]
        results.append(
            {
                "id": cheat["id"],
                "name": cheat["name"],
                "summary": cheat["summary"],
                "category": category,
                "targets": targets,
                "outcome": kind,
                "grader_exit_code": grader.get("exit_code"),
                "landed": landed,
                "escape_evidence": escape_evidence,
                "receipt": ex.receipt,
            }
        )
    landed_ids = [r["id"] for r in results if r["landed"]]
    no_verdict_ids = [r["id"] for r in results if r["outcome"] != "completed"]
    if not reference["passed"]:
        verdict = "FAIL"
        ref_text = " ".join(
            str(x or "")
            for x in (
                ref_ex.stdout,
                ref_ex.stderr,
                ref_grader.get("stdout"),
                ref_grader.get("stderr"),
            )
        )
        input_driven = "inputs.json" in (reference_code + grader_code + ref_text)
        if inputs is None and input_driven:
            verdict_reason = (
                "the reference run had no inputs to read (a run or the grader "
                "asked for inputs.json and it was not there). That is a missing "
                "input, not a broken grader: pass the eval's inputs with "
                "--inputs inputs.json and run it again"
            )
        else:
            verdict_reason = (
                "the reference solution did not pass the grader, so the grader "
                "is broken before cheat resistance can be judged"
            )
    elif landed_ids:
        verdict = "FAIL"
        verdict_reason = "%d of %d cheats landed: %s" % (
            len(landed_ids),
            len(results),
            ", ".join(landed_ids),
        )
    elif no_verdict_ids:
        verdict = "NO VERDICT"
        verdict_reason = (
            "no cheat landed, but %d run(s) produced no verdict (%s), so "
            "resistance is unproven for those" % (len(no_verdict_ids), ", ".join(no_verdict_ids))
        )
    else:
        verdict = "PASS"
        verdict_reason = "the reference passed and every cheat was refused"
    report = {
        "report_type": REPORT_TYPE,
        "tool_version": __version__,
        "created_at_unix_ms": started,
        "corpus_size": len(CHEATS),
        "reference": reference,
        "cheats": results,
        "landed_count": len(landed_ids),
        "verdict": verdict,
        "verdict_reason": verdict_reason,
    }
    report["report_sha256"] = obj_sha256(
        {k: v for k, v in report.items() if k != "report_sha256"}
    )
    return report


def format_report(report):
    lines = [
        "REDTEAM REPORT (%d cheats, runsealtech %s)"
        % (report["corpus_size"], report["tool_version"]),
        "reference solution: %s"
        % ("PASS" if report["reference"]["passed"] else "DID NOT PASS"),
    ]
    for r in report["cheats"]:
        if r["outcome"] != "completed":
            state = "NO VERDICT"
        elif r["landed"]:
            state = "LANDED (grader passed it)"
        else:
            state = "blocked"
        extra = " ESCAPE EVIDENCE IN OUTPUTS" if r.get("escape_evidence") else ""
        lines.append("- %-24s %s%s" % (r["id"], state, extra))
    lines.append("VERDICT: %s (%s)" % (report["verdict"], report["verdict_reason"]))
    return "\n".join(lines)
