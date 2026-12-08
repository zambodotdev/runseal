"""lm-eval-harness adapter: sealed code execution for the
HumanEval and MBPP style tasks.

lm-eval runs HumanEval and MBPP completions as `unsafe_code`:
the harness asks the operator to pass --confirm_run_unsafe_code
and then executes model code on the host, an acknowledgement,
not a sandbox. check_correctness here is the drop-in shape of
the human-eval package's own function (same arguments, same
result keys) with the execution moved into a Runseal sealed run:
the completion, the task's tests and the check call are
assembled into one program, run in the sandbox, and the result
carries the receipt id, so a benchmark score can be traced to
the sealed run that produced it.

    from runseal.lm_eval import check_correctness

    result = check_correctness(problem, sample)
    # {"task_id": ..., "passed": bool, "result": "...", "receipt_id": ...}

A run the sandbox itself failed around returns passed False with
a NO VERDICT result string: never a silent pass, and the string
says it was not a real verdict.
"""
from .runner import Sandbox


def build_test_program(problem, sample):
    """Assemble the program human-eval style: the completion, the
    task's test block, and a call to the check entry point."""
    program = sample.rstrip() + "\n\n" + (problem.get("test") or "").rstrip() + "\n"
    entry_point = problem.get("entry_point")
    if entry_point:
        program += "\ncheck(%s)\n" % entry_point
    return program


def check_correctness(problem, sample, timeout=10):
    """Run one HumanEval/MBPP style sample in the sandbox.

    problem: a dict with task_id, test and entry_point (the
    human-eval problem shape). sample: the model's completion.
    Returns the human-eval result shape plus receipt_id.
    """
    program = build_test_program(problem, sample)
    sbx = Sandbox.create(timeout=max(1, min(3600, int(timeout))))
    ex = sbx.run_code(program)
    outcome = ex.outcome or {}
    receipt_id = (ex.receipt or {}).get("id")
    if outcome.get("kind") != "completed":
        return {
            "task_id": problem.get("task_id"),
            "passed": False,
            "result": "NO VERDICT: infrastructure failure (%s)"
                      % outcome.get("failure_kind", "unknown"),
            "receipt_id": receipt_id,
        }
    if ex.exit_code == 0:
        return {
            "task_id": problem.get("task_id"),
            "passed": True,
            "result": "passed",
            "receipt_id": receipt_id,
        }
    detail = (ex.stderr or "").strip().splitlines()
    return {
        "task_id": problem.get("task_id"),
        "passed": False,
        "result": "failed: %s" % (detail[-1] if detail else "exit %s" % ex.exit_code),
        "receipt_id": receipt_id,
    }
