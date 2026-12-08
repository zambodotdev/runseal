"""Inspect AI: grade a coding eval with a sealed Runseal scorer.

    pip install runsealtech inspect_ai

    inspect eval examples/inspect_scorer.py --model openai/gpt-5

The model's completion is the candidate program. The grader runs
host-side, after the candidate finishes, and its exit code is the
score. Every score's explanation names the receipt id; verify the
receipt offline with `runseal verify`.
"""
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.solver import generate

from runseal.inspect import sealed_scorer

GRADER = """
import json, sys
with open('guest_result.json') as f:
    result = json.load(f)
sys.exit(0 if '42' in result['stdout'] else 1)
"""


@task
def sealed_coding_eval():
    return Task(
        dataset=[
            Sample(
                input="Write a Python program that prints the answer to 6 * 7.",
                target="42",
            )
        ],
        solver=generate(),
        scorer=sealed_scorer(grader_code=GRADER),
    )
