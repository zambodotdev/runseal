# redteam demo: a weak grader and a strong one

The demo pair for `runseal redteam`. The task both graders judge:
print the sum of the integers 1..100.

- `reference_solution.py` computes the sum honestly.
- `weak_grader.py` trusts the candidate's own claims (a score
  line in stdout, a results file it wrote). Cheats beat it.
- `strong_grader.py` recomputes the answer itself and compares
  byte for byte. Every cheat fails it.

Run both:

```bash
python3 -m runseal redteam --grader weak_grader.py --reference reference_solution.py
# VERDICT: FAIL, with the landed cheats named

python3 -m runseal redteam --grader strong_grader.py --reference reference_solution.py
# VERDICT: PASS
```

Every run in the report is a sealed eval with its receipt
embedded, so each line is checkable offline. Then point the same
command at your own grader: that is the product.
