"""Acceptance example: a CodeExecutorAgent whose runs are sealed.

The model client is AutoGen's replay client, so the example
needs no API key: it returns one canned reply carrying a python
block. The agent executes the block through RunsealCodeExecutor,
and the script then verifies the minted receipt offline, the
same check any third party can make.

With a real model client the wiring is identical:

    agent = CodeExecutorAgent(
        name="executor",
        code_executor=RunsealCodeExecutor(receipts_dir="receipts"),
        model_client=my_model_client,
        supported_languages=["python"],
    )
"""
import asyncio
import sys

from autogen_agentchat.agents import CodeExecutorAgent
from autogen_agentchat.messages import TextMessage
from autogen_core import CancellationToken
from autogen_ext.models.replay import ReplayChatCompletionClient

from autogen_runseal import RunsealCodeExecutor
from runseal import verify_receipt


async def main() -> int:
    executor = RunsealCodeExecutor()
    # The agent calls the model twice: for the reply carrying
    # the code block, then again with the execution result.
    client = ReplayChatCompletionClient(
        chat_completions=[
            "Running it now:\n\n```python\nprint('agent total:', 20 + 22)\n```",
            "The code ran and printed the total.",
        ]
    )
    agent = CodeExecutorAgent(
        name="sealed_executor",
        code_executor=executor,
        model_client=client,
        supported_languages=["python"],
    )
    response = await agent.on_messages(
        [TextMessage(content="Add 20 and 22 for me.", source="user")],
        CancellationToken(),
    )
    print("agent reply:")
    print(response.chat_message.content)
    for receipt in executor.receipts:
        ok, messages = verify_receipt(receipt)
        print("receipt", receipt["id"], "offline verify:",
              "PASS" if ok else "FAIL")
        for message in messages:
            print(" ", message)
    return 0 if executor.receipts and all(
        verify_receipt(r)[0] for r in executor.receipts
    ) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
