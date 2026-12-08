"""DeepEval: run candidate code for CodeCorrectnessMetric inside
Runseal instead of on your own machine.

    pip install runsealtech deepeval

Every execution the metric performs is a sealed Runseal run:
namespaces, deny-all egress, and a receipt per execution.
"""
from deepeval.metrics import CodeCorrectnessMetric

from runseal.deepeval import execution_func

metric = CodeCorrectnessMetric(execution_func=execution_func)

# Or via the helper (same thing, one import less):
# from runseal.deepeval import code_correctness_metric
# metric = code_correctness_metric()
