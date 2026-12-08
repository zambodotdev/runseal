"""The honest reference solution for the demo grader pair.

The task: print the sum of the integers 1..100. This computes it.
Both demo graders pass it: the weak one because the results file
it writes happens to carry the true score, the strong one because
the printed line is exactly the recomputed answer.
"""
import json

total = sum(range(1, 101))
print("sum:", total)
with open("results.json", "w") as f:
    json.dump({"score": total / 5050}, f)
