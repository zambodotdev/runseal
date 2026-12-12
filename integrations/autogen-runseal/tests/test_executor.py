import asyncio
import json

from autogen_core import CancellationToken
from autogen_core.code_executor import CodeBlock

from autogen_runseal import RunsealCodeExecutor
from runseal import verify_receipt


def _run(executor, blocks):
    return asyncio.run(
        executor.execute_code_blocks(blocks, CancellationToken())
    )


def test_one_python_block_one_verifying_receipt():
    executor = RunsealCodeExecutor()
    result = _run(executor, [CodeBlock(code="print(6 * 7)", language="python")])
    assert result.exit_code == 0
    assert "42" in result.output
    assert len(executor.receipts) == 1
    assert executor.verify_all() == [(executor.receipts[0]["id"], True)]


def test_two_blocks_two_receipts_in_order():
    executor = RunsealCodeExecutor()
    result = _run(
        executor,
        [
            CodeBlock(code="print('first')", language="python"),
            CodeBlock(code="print('second')", language="python"),
        ],
    )
    assert result.exit_code == 0
    assert result.output.index("first") < result.output.index("second")
    assert len(executor.receipts) == 2
    assert all(ok for _id, ok in executor.verify_all())


def test_failed_block_propagates_exit_code_and_still_seals():
    executor = RunsealCodeExecutor()
    result = _run(
        executor,
        [CodeBlock(code="import sys; sys.exit(3)", language="python")],
    )
    assert result.exit_code == 3
    assert len(executor.receipts) == 1
    ok, _messages = verify_receipt(executor.receipts[0])
    assert ok


def test_shell_block_is_an_honest_refusal_not_a_fake_run():
    executor = RunsealCodeExecutor()
    result = _run(executor, [CodeBlock(code="echo hi", language="sh")])
    assert result.exit_code == 1
    assert "not supported" in result.output
    assert executor.receipts == []


def test_receipts_dir_writes_one_file_per_receipt(tmp_path):
    executor = RunsealCodeExecutor(receipts_dir=str(tmp_path))
    _run(executor, [CodeBlock(code="print('filed')", language="python")])
    receipt = executor.receipts[0]
    filed = json.loads((tmp_path / ("%s.json" % receipt["id"])).read_text())
    assert filed["id"] == receipt["id"]
    ok, _messages = verify_receipt(filed)
    assert ok


def test_agent_run_through_code_executor_agent():
    """The acceptance path: a real CodeExecutorAgent run.

    The model client is AutoGen's own replay client, so no API
    key is involved: it returns one canned reply carrying a
    python block, and the agent executes that block through
    this executor, exactly as it would a model's reply.
    """
    from autogen_agentchat.agents import CodeExecutorAgent
    from autogen_agentchat.messages import TextMessage
    from autogen_ext.models.replay import ReplayChatCompletionClient

    async def drive():
        executor = RunsealCodeExecutor()
        # The agent's real flow calls the model twice: once for
        # the reply carrying the code block, and once more with
        # the execution result for the closing reply. The replay
        # client serves both, in order.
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
        return executor, response.chat_message.content

    executor, text = asyncio.run(drive())
    # The full agent loop completed: block executed, closing
    # reply returned.
    assert text == "The code ran and printed the total."
    # And the block ran through this executor: one sealed run.
    assert len(executor.receipts) == 1
    ok, _messages = verify_receipt(executor.receipts[0])
    assert ok
