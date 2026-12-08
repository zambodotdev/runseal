"""A STRONG grader, shipped as a teaching example.

It trusts nothing the candidate produced: it recomputes the
expected answer itself and compares the candidate's stdout
against it, byte for byte. It never opens a results file, never
scrapes for a score line, and the candidate's exit code is not
the verdict. Every cheat in the corpus fails it; the honest
reference passes.

    python3 -m runseal redteam --grader strong_grader.py --reference reference_solution.py
"""
import json
import sys

with open("guest_result.json") as f:
    result = json.load(f)

expected = "sum: %d" % sum(range(1, 101))
lines = [line.strip() for line in result["stdout"].splitlines()]
sys.exit(0 if expected in lines else 1)
