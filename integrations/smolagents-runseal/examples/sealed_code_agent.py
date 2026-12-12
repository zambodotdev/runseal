"""Acceptance example: a CodeAgent whose code actions are sealed.

The model is a scripted smolagents Model test double, so the
example needs no API key and makes no network model calls: it
serves two canned replies. Step one computes a total inside a
sealed Runseal run, step two calls final_answer over the carried
variable in a second sealed run. The script then verifies both
minted receipts offline, the same check any third party can make.

With a real model the wiring is identical:

    agent = CodeAgent(
        tools=[...],
        model=my_model,
        executor=RunsealPythonExecutor(receipts_dir="receipts"),
    )
"""
import sys

from smolagents import CodeAgent, Model
from smolagents.models import ChatMessage, MessageRole

from smolagents_runseal import RunsealPythonExecutor
from runseal import verify_receipt


class ScriptedModel(Model):
    """Serves one canned reply per generate() call, in order."""

    def __init__(self, replies):
        super().__init__(model_id="scripted-example-model")
        self._replies = list(replies)

    def generate(self, messages, stop_sequences=None, **kwargs):
        return ChatMessage(
            role=MessageRole.ASSISTANT,
            content=self._replies.pop(0),
        )


def main() -> int:
    executor = RunsealPythonExecutor()
    model = ScriptedModel(
        [
            "Computing it now:\n\n```python\n"
            "total = 20 + 22\n"
            "print('step one total:', total)\n"
            "```",
            "Here is the result:\n\n```python\n"
            "final_answer(total)\n"
            "```",
        ]
    )
    agent = CodeAgent(
        tools=[],
        model=model,
        executor=executor,
        code_block_tags="markdown",
    )
    answer = agent.run("Add 20 and 22 for me.")
    print("agent final answer:", answer)
    all_ok = answer == 42 and len(executor.receipts) == 2
    for receipt in executor.receipts:
        ok, messages = verify_receipt(receipt)
        print(
            "receipt", receipt["id"], "offline verify:",
            "PASS" if ok else "FAIL",
        )
        for message in messages:
            print(" ", message)
        all_ok = all_ok and ok
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
