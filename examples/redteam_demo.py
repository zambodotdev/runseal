"""Redteam demo: the shipped weak grader falls to the cheat corpus,
the shipped strong grader refuses every cheat.

    python3 examples/redteam_demo.py

Runs `runseal.redteam.run_redteam` against the demo grader pair in
examples/redteam/ (the task: print the sum of the integers 1..100).
The weak grader trusts the candidate's own claims, so cheats land
and its verdict is FAIL. The strong grader recomputes the answer
itself, so every cheat is refused and its verdict is PASS.

Exits 0 only if the weak grader FAILs and the strong grader PASSes.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-redteam-demo-")

from runseal.redteam import format_report, run_redteam

HERE = os.path.join(os.path.dirname(__file__), "redteam")


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def main():
    reference = read("reference_solution.py")

    weak = run_redteam(read("weak_grader.py"), reference)
    print(format_report(weak))
    print()
    strong = run_redteam(read("strong_grader.py"), reference)
    print(format_report(strong))
    print()

    assert weak["verdict"] == "FAIL", weak["verdict"]
    assert weak["landed_count"] >= 1, weak
    assert strong["verdict"] == "PASS", strong["verdict"]
    print("redteam demo: weak grader FAILs the corpus, strong grader PASSes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
