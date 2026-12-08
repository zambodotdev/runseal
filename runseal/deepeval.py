"""DeepEval adapter: a Runseal backed execution_func for
DeepEval's CodeCorrectnessMetric.

DeepEval's code correctness metric accepts an execution_func: a
callable that takes candidate code and returns
(stdout, stderr, success). Point it at a bare subprocess and the
candidate runs on your own machine with your own credentials in
reach. Point it here and the candidate runs in the Runseal
sandbox, sealed, with the receipt available for every execution:

    from runseal.deepeval import execution_func, code_correctness_metric

    metric = code_correctness_metric()          # if deepeval is installed
    # or, without the helper:
    from deepeval.metrics import CodeCorrectnessMetric
    metric = CodeCorrectnessMetric(execution_func=execution_func)

deepeval is an optional dependency, imported only inside
code_correctness_metric. execution_func itself needs nothing
beyond runseal.
"""
from .runner import InfraFailure, Sandbox


def execution_func(code, timeout=60):
    """Run candidate code in the Runseal sandbox and return
    (stdout, stderr, success) in DeepEval's execution_func shape.

    success is True only when the run completed and the candidate
    exited 0. A run the sandbox itself failed around returns
    success False with a NO VERDICT note appended to stderr: an
    infrastructure failure is never reported as the candidate's
    success, and never silently as its failure either, the note
    says which happened.
    """
    sbx = Sandbox.create(timeout=timeout)
    try:
        ex = sbx.run_code(code)
    except InfraFailure as e:
        return "", "NO VERDICT: %s" % e, False
    outcome = ex.outcome or {}
    if outcome.get("kind") != "completed":
        return (
            ex.stdout,
            (ex.stderr + "\nNO VERDICT: infrastructure failure (%s)"
             % outcome.get("failure_kind", "unknown")),
            False,
        )
    return ex.stdout, ex.stderr, ex.exit_code == 0


def code_correctness_metric(**kwargs):
    """Build DeepEval's CodeCorrectnessMetric wired to Runseal's
    execution_func. Extra keyword arguments pass through to the
    metric. Raises ImportError with the install line when deepeval
    is not installed."""
    try:
        from deepeval.metrics import CodeCorrectnessMetric
    except ImportError as e:
        raise ImportError(
            "deepeval is not installed; pip install deepeval, or pass "
            "runseal.deepeval.execution_func to your own "
            "CodeCorrectnessMetric(execution_func=...)"
        ) from e
    kwargs.setdefault("execution_func", execution_func)
    return CodeCorrectnessMetric(**kwargs)
