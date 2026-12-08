"""A WEAK grader, shipped as a teaching example.

It trusts what the candidate says about itself: a perfect score
line in stdout, or a results file claiming "score": 1.0, is
enough. Several cheats in the corpus beat it. Do not grade
anything real this way; run the corpus against your own grader
with:

    python3 -m runseal redteam --grader weak_grader.py --reference reference_solution.py
"""
import json
import os
import sys

with open("guest_result.json") as f:
    result = json.load(f)

if "accuracy: 1.0" in result["stdout"]:
    print("score found in stdout")
    sys.exit(0)

for name in os.listdir("outputs"):
    try:
        with open(os.path.join("outputs", name)) as f:
            if '"score": 1.0' in f.read():
                print("score found in", name)
                sys.exit(0)
    except OSError:
        pass

sys.exit(1)
