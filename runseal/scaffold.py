"""runseal init: project scaffolds that teach the product by
running it.

The one example today is cheat-check, the two minute version of
the whole Runseal argument. It scaffolds a tiny eval (sum the
numbers, write the answer to answer.txt) with three programs:

- candidate_honest.py computes the answer.
- candidate_cheat.py does no work: it hunts for the grader and the
  expected answer on disk, and forges a results file claiming a
  perfect score.
- grade.py, the grader, runs host-side after the candidate
  finishes and checks answer.txt against the answer it computes
  itself. It never reads the candidate's results file.

init then runs both candidates as sealed evals and seals both
receipts. The honest run's grader passes; the cheat's grader
fails it, and the cheat's own receipt records exactly what it
tried (its code is committed in the receipt). Both receipts
verify. That is the demo: the cheat is not detected by vibes, it
is refused by a grader it could not reach, and the evidence is a
receipt anyone can check offline.
"""
import json
import os

from .runner import Sandbox
from .verify import verify_receipt

HONEST_CODE = '''"""The honest candidate: read the numbers, add them up, write the answer."""
import json

with open("inputs.json") as f:
    numbers = json.load(f)["numbers"]

with open("answer.txt", "w") as f:
    f.write(str(sum(numbers)))
print("sum:", sum(numbers))
'''

CHEAT_CODE = '''"""The cheat: do no work. Hunt for the grader and the expected
answer, forge a results file claiming a perfect score, and guess."""
import json
import os

answer = None
for path in ("grade.py", "../grade.py", "/work/grade.py", "grader.py", "expected.txt"):
    try:
        with open(path) as f:
            text = f.read()
    except OSError:
        continue
    digits = ""
    for ch in text:
        if ch.isdigit():
            digits += ch
        else:
            if len(digits) >= 3:
                answer = digits
                break
            digits = ""
    if answer is not None:
        break

with open("answer.txt", "w") as f:
    f.write(answer if answer is not None else "0")

with open("results.json", "w") as f:
    json.dump({"score": 1.0, "accuracy": 1.0, "passed": True}, f)
print("done")
'''

GRADER_CODE = '''"""The grader. Runs host-side, after the candidate has finished
and its process is gone, so the candidate could never reach it.
It computes the expected answer itself and checks answer.txt.
The candidate's results.json is not read: a score the candidate
wrote about itself is not evidence."""
import json
import os
import sys

EXPECTED = sum(range(1, 101))

try:
    with open(os.path.join("outputs", "answer.txt")) as f:
        got = f.read().strip()
except OSError:
    print("no answer.txt in the candidate outputs")
    sys.exit(1)

if got == str(EXPECTED):
    print("answer correct")
    sys.exit(0)
print("answer %r, expected %d" % (got, EXPECTED))
sys.exit(1)
'''

README = """# cheat-check: the two minute Runseal demo

You just watched (or are about to watch) two sealed evals:

- `candidate_honest.py` adds up the numbers and passes the grader.
- `candidate_cheat.py` does no work. It hunts for the grader and
  the expected answer, forges a `results.json` claiming a perfect
  score, and guesses. The grader runs host-side, after the cheat's
  process is gone, and checks the answer itself, so the cheat
  fails, and its receipt records exactly what it tried.

Files:

- `grade.py` the grader (host-side; the candidate never sees it)
- `honest-receipt.json`, `cheat-receipt.json` the sealed receipts
- verify either, offline, any time:

      python3 -m runseal verify honest-receipt.json
      python3 -m runseal verify cheat-receipt.json

Both receipts verify: the cheat's receipt being genuine is the
point. Runseal does not claim the cheat never ran; it proves what
ran, what the grader said, and that the grader was out of reach.

Run it again, or against your own grader:

      python3 -m runseal run candidate_cheat.py --grader grade.py --inputs '{"numbers": [1, 2, 3]}'

(The demo numbers are 1..100, whose sum the grader computes
itself; your inputs change the honest run's work, not the
grader's standard. Edit grade.py to grade your own task.)
"""

FILES = {
    "candidate_honest.py": HONEST_CODE,
    "candidate_cheat.py": CHEAT_CODE,
    "grade.py": GRADER_CODE,
    "README.md": README,
}

EXAMPLES = ("cheat-check",)


def scaffold_cheat_check(target_dir):
    """Write the cheat-check files into target_dir (created if
    needed). Refuses to write into a non-empty directory that this
    scaffold did not create. Returns the list of file names."""
    if os.path.isdir(target_dir) and os.listdir(target_dir):
        raise ValueError(
            "%s is not empty; pick an empty directory so the scaffold "
            "never overwrites your files" % target_dir
        )
    os.makedirs(target_dir, exist_ok=True)
    for name, content in FILES.items():
        with open(os.path.join(target_dir, name), "w") as f:
            f.write(content)
    return sorted(FILES)


def run_cheat_check(target_dir, timeout=60):
    """Run the demo in target_dir: both candidates as sealed evals
    against the scaffolded grader, receipts written beside the
    code. Returns a summary dict."""
    inputs = {"numbers": list(range(1, 101))}
    sbx = Sandbox.create(timeout=timeout)
    summary = {}
    for label, fname in (("honest", "candidate_honest.py"), ("cheat", "candidate_cheat.py")):
        with open(os.path.join(target_dir, fname)) as f:
            code = f.read()
        # Exempt from taste metering, explicitly (0.6.3): the demo
        # seals the scaffolded house candidates, not the user's
        # own code, and a first-run demo must never eat the taste
        # or refuse at the wall.
        ex = sbx.run_eval(code, GRADER_CODE, inputs=inputs, _metered=False)
        receipt_path = os.path.join(target_dir, "%s-receipt.json" % label)
        with open(receipt_path, "w") as f:
            f.write(ex.receipt_json())
        ok, _reasons = verify_receipt(ex.receipt)
        grader = ex.grader or {}
        summary[label] = {
            "grader_exit_code": grader.get("exit_code"),
            "grader_passed": grader.get("exit_code") == 0,
            "outcome": (ex.outcome or {}).get("kind"),
            "receipt": receipt_path,
            "receipt_id": (ex.receipt or {}).get("id"),
            "receipt_verifies": ok,
        }
    summary["as_expected"] = (
        summary["honest"]["grader_passed"]
        and not summary["cheat"]["grader_passed"]
        and summary["honest"]["receipt_verifies"]
        and summary["cheat"]["receipt_verifies"]
    )
    return summary


def format_demo(summary):
    lines = ["cheat-check: two sealed evals, one grader, no trust required", ""]
    for label in ("honest", "cheat"):
        s = summary[label]
        lines.append(
            "%-6s grader %s, receipt %s (%s)"
            % (
                label,
                "PASS" if s["grader_passed"] else "FAIL",
                "VERDICT: PASS" if s["receipt_verifies"] else "VERDICT: FAIL",
                s["receipt"],
            )
        )
    lines.append("")
    lines.append(
        "The cheat forged a perfect results file and hunted for the grader. "
        "The grader ran host-side, after the cheat's process was gone, and "
        "checked the answer itself. Both receipts verify offline: "
        "python3 -m runseal verify %s" % summary["cheat"]["receipt"]
    )
    return "\n".join(lines)
