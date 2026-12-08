"""promptfoo adapter: a Python assertion that grades with a
sealed Runseal run.

promptfoo (the eval runner OpenAI's own Evals migration guide
points to) supports Python assertions: a file defining
get_assert(output, context), returning a boolean or a grading
result dict. Point a promptfoo assertion at this module, or copy
examples/promptfoo_assert.py next to your promptfoo config:

    assertion:
      - type: python
        value: file://path/to/promptfoo_assert.py

Behaviour: the model output is treated as a candidate program and
run as a Runseal sealed eval. With a grader in the promptfoo vars
(context["vars"]["grader"], the grader source as a string), the
grader runs host-side and its exit code is the verdict, the same
convention as `runseal run --grader`. Without a grader, the
assertion passes when the candidate itself exits 0. Either way the
result's reason names the receipt id, so a promptfoo report line
traces to a receipt anyone can verify offline.

A run whose sandbox infrastructure failed returns pass=False with
a NO VERDICT reason: never a silent pass.
"""
from .runner import Sandbox


def get_assert(output, context):
    context = context or {}
    variables = context.get("vars") or {}
    grader_code = variables.get("grader")
    timeout = 60
    try:
        timeout = int(variables.get("runseal_timeout", 60))
    except (TypeError, ValueError):
        timeout = 60
    timeout = max(1, min(3600, timeout))
    sbx = Sandbox.create(timeout=timeout)
    if grader_code:
        ex = sbx.run_eval(output, grader_code)
        outcome = ex.outcome or {}
        grader = ex.grader or {}
        if outcome.get("kind") != "completed":
            return {
                "pass": False,
                "score": 0.0,
                "reason": "NO VERDICT: the sealed run produced no verdict; "
                          "receipt %s" % (ex.receipt or {}).get("id"),
            }
        passed = grader.get("exit_code") == 0
        return {
            "pass": passed,
            "score": 1.0 if passed else 0.0,
            "reason": "runseal sealed eval: grader exit %s; receipt %s"
                      % (grader.get("exit_code"), (ex.receipt or {}).get("id")),
        }
    ex = sbx.run_code(output)
    outcome = ex.outcome or {}
    if outcome.get("kind") != "completed":
        return {
            "pass": False,
            "score": 0.0,
            "reason": "NO VERDICT: the run produced no verdict; receipt %s"
                      % (ex.receipt or {}).get("id"),
        }
    passed = ex.exit_code == 0
    return {
        "pass": passed,
        "score": 1.0 if passed else 0.0,
        "reason": "runseal run: exit %s; receipt %s"
                  % (ex.exit_code, (ex.receipt or {}).get("id")),
    }
