"""lm-eval-harness / human-eval shape: check one completion in a
sealed Runseal run instead of executing it on the host.

problem is the human-eval problem dict (task_id, prompt, test,
entry_point); sample is the model's completion. The result keeps
the human-eval keys and adds the receipt id.
"""
from runseal.lm_eval import check_correctness

problem = {
    "task_id": "HumanEval/0",
    "prompt": "def add(a, b):\n    '''Return the sum of a and b.'''\n",
    "entry_point": "add",
    "test": "def check(candidate):\n"
            "    assert candidate(2, 3) == 5\n"
            "    assert candidate(-1, 1) == 0\n",
}

sample = "def add(a, b):\n    return a + b\n"

if __name__ == "__main__":
    print(check_correctness(problem, sample))
    # {'task_id': 'HumanEval/0', 'passed': True, 'result': 'passed',
    #  'receipt_id': '...'}
