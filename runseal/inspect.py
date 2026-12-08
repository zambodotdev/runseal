"""Inspect AI adapter: a sealed scorer for the UK AISI Inspect
framework.

    from runseal.inspect import sealed_scorer

    @task
    def my_eval():
        return Task(
            dataset=...,
            solver=...,
            scorer=sealed_scorer(grader_code=GRADER_CODE),
        )

The scorer takes the model's completion as the candidate program,
runs it as a Runseal sealed eval (namespaces mandatory, egress
deny-all, the grader host-side where the candidate cannot reach
it), and scores 1.0 when the grader passes it, 0.0 when the
grader refuses it. The receipt id and the grader's exit code ride
in the Score explanation, so every score in an Inspect log can be
traced to the sealed receipt that produced it, and the receipt
verifies offline with `runseal verify`.

A run whose sandbox infrastructure failed scores 0.0 with a
NO VERDICT explanation: it is never silently a pass, and the
explanation says it was not a real score.

inspect_ai is an optional dependency: this module imports it only
when it is installed. Without it, sealed_scorer returns the same
async scorer function undecorated, which the end to end tests (and
any duck-typed harness) can call directly.
"""
from .runner import Sandbox


def grade_completion(code, grader_code, language="python", grader_language=None, timeout=60):
    """Run one candidate program against one grader as a sealed
    eval. Returns a plain dict: passed (bool), no_verdict (bool),
    grader_exit_code, receipt_id, and the full receipt."""
    sbx = Sandbox.create(timeout=timeout)
    ex = sbx.run_eval(
        code,
        grader_code,
        language=language,
        grader_language=grader_language,
    )
    outcome = ex.outcome or {}
    grader = ex.grader or {}
    no_verdict = outcome.get("kind") != "completed"
    return {
        "passed": (not no_verdict) and grader.get("exit_code") == 0,
        "no_verdict": no_verdict,
        "outcome": outcome,
        "grader_exit_code": grader.get("exit_code"),
        "receipt_id": (ex.receipt or {}).get("id"),
        "receipt": ex.receipt,
    }


def _completion_of(state):
    """The candidate program from an Inspect TaskState: the model
    completion, falling back to the last assistant message text."""
    output = getattr(state, "output", None)
    completion = getattr(output, "completion", None) if output is not None else None
    if completion:
        return completion
    messages = getattr(state, "messages", None) or []
    for msg in reversed(messages):
        content = getattr(msg, "content", None)
        if isinstance(content, str) and content.strip():
            return content
    return ""


def sealed_scorer(grader_code=None, grader_file=None, language="python",
                  grader_language=None, timeout=60):
    """Build an Inspect scorer that grades completions as sealed
    Runseal evals. Pass the grader source directly, or a path to
    it. The grader follows the Runseal grader convention: it runs
    host-side after the candidate finishes, with the candidate's
    output files under outputs/, guest_stdout.txt, guest_stderr.txt
    and guest_result.json in its working directory, and its exit
    code is the verdict."""
    if grader_code is None:
        if grader_file is None:
            raise ValueError("sealed_scorer needs grader_code or grader_file")
        with open(grader_file) as f:
            grader_code = f.read()

    async def score(state, target):
        code = _completion_of(state)
        result = grade_completion(
            code,
            grader_code,
            language=language,
            grader_language=grader_language,
            timeout=timeout,
        )
        if result["no_verdict"]:
            explanation = (
                "NO VERDICT: the sealed run produced no verdict "
                "(infrastructure failure); receipt %s" % result["receipt_id"]
            )
            value = 0.0
        else:
            explanation = (
                "runseal sealed eval: grader exit %s; receipt %s "
                "(verify offline: runseal verify)"
                % (result["grader_exit_code"], result["receipt_id"])
            )
            value = 1.0 if result["passed"] else 0.0
        try:
            from inspect_ai.scorer import Score

            return Score(value=value, answer=code, explanation=explanation)
        except ImportError:
            return {"value": value, "answer": code, "explanation": explanation}

    try:
        from inspect_ai.scorer import accuracy, scorer, stderr
    except ImportError:
        return score

    # inspect_ai's @scorer decorator wraps a factory: the decorated
    # callable is invoked and must return the async score callable,
    # which the decorator then tags with registry info and metrics.
    # Decorating the async function itself makes inspect call it as
    # the factory and reject the coroutine it gets back (TypeError:
    # "not declared as an async callable"), so the factory below
    # takes the resolved configuration and returns score.
    def _factory(
        grader_code=grader_code,
        language=language,
        grader_language=grader_language,
        timeout=timeout,
    ):
        return score

    create = scorer(metrics=[accuracy(), stderr()], name="runseal_sealed")(_factory)
    return create(
        grader_code=grader_code,
        language=language,
        grader_language=grader_language,
        timeout=timeout,
    )
