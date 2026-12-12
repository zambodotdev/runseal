import json

import pytest

from smolagents import CodeAgent, Model
from smolagents.default_tools import FinalAnswerTool
from smolagents.local_python_executor import (
    CodeOutput,
    InterpreterError,
    PythonExecutor,
)
from smolagents.models import ChatMessage, MessageRole
from smolagents.tools import Tool

from smolagents_runseal import RunsealPythonExecutor
from runseal import verify_receipt


class AddNumbersTool(Tool):
    name = "add_numbers"
    description = "Add two integers and return the sum."
    inputs = {
        "a": {"type": "integer", "description": "First addend."},
        "b": {"type": "integer", "description": "Second addend."},
    }
    output_type = "integer"

    def forward(self, a: int, b: int) -> int:
        return a + b


class ScriptedModel(Model):
    """A smolagents Model test double: canned replies, no network.

    Serves one reply per generate() call, in order, exactly the
    surface CodeAgent drives. No API key exists anywhere in this
    file's world.
    """

    def __init__(self, replies):
        super().__init__(model_id="scripted-test-model")
        self._replies = list(replies)

    def generate(self, messages, stop_sequences=None, **kwargs):
        return ChatMessage(
            role=MessageRole.ASSISTANT,
            content=self._replies.pop(0),
        )


def test_executor_implements_the_smolagents_protocol():
    executor = RunsealPythonExecutor()
    assert isinstance(executor, PythonExecutor)
    result = executor("print('hello logs')\n6 * 7")
    assert isinstance(result, CodeOutput)
    assert result.output == 42
    assert result.logs == "hello logs\n"
    assert result.is_final_answer is False
    assert len(executor.receipts) == 1
    assert executor.verify_all() == [(executor.receipts[0]["id"], True)]


def test_state_carries_between_actions():
    executor = RunsealPythonExecutor()
    executor("total = 20 + 22")
    result = executor("total + 0")
    # The second action ran in a fresh sealed run; the value
    # arrived because the executor carried it, as data.
    assert result.output == 42
    assert len(executor.receipts) == 2
    assert all(ok for _id, ok in executor.verify_all())


def test_send_variables_are_visible_inside_the_run():
    executor = RunsealPythonExecutor()
    executor.send_variables({"seed": 21})
    result = executor("seed * 2")
    assert result.output == 42


def test_unserializable_variable_is_refused_plainly():
    executor = RunsealPythonExecutor()
    with pytest.raises(InterpreterError):
        executor.send_variables({"callback": lambda x: x})
    assert executor.receipts == []


def test_final_answer_marks_the_output_as_final():
    executor = RunsealPythonExecutor()
    executor.send_tools({"final_answer": FinalAnswerTool()})
    result = executor("final_answer(6 * 7)")
    assert result.is_final_answer is True
    assert result.output == 42
    assert len(executor.receipts) == 1
    ok, _messages = verify_receipt(executor.receipts[0])
    assert ok


def test_tool_runs_inside_the_sealed_run():
    executor = RunsealPythonExecutor()
    executor.send_tools(
        {"final_answer": FinalAnswerTool(), "add_numbers": AddNumbersTool()}
    )
    result = executor("add_numbers(a=20, b=22)")
    assert result.output == 42
    assert len(executor.receipts) == 1
    ok, _messages = verify_receipt(executor.receipts[0])
    assert ok


def test_failed_action_raises_and_still_seals():
    executor = RunsealPythonExecutor()
    with pytest.raises(InterpreterError) as excinfo:
        executor("raise ValueError('boom')")
    assert "boom" in str(excinfo.value)
    assert len(executor.receipts) == 1
    ok, _messages = verify_receipt(executor.receipts[0])
    assert ok


def test_unauthorized_import_is_refused_before_any_run():
    executor = RunsealPythonExecutor()
    with pytest.raises(InterpreterError) as excinfo:
        executor("import os\nos.getcwd()")
    assert "not allowed" in str(excinfo.value)
    # No run happened, so no receipt was minted for one.
    assert executor.receipts == []


def test_host_only_package_never_falls_back_to_the_host_interpreter():
    # smolagents is importable in this test process. Inside the
    # guest it does not exist: the run must fail plainly, sealed,
    # instead of quietly executing on the host.
    executor = RunsealPythonExecutor(
        additional_authorized_imports=["smolagents"]
    )
    with pytest.raises(InterpreterError) as excinfo:
        executor("import smolagents\nsmolagents.__version__")
    assert "smolagents" in str(excinfo.value)
    assert len(executor.receipts) == 1
    ok, _messages = verify_receipt(executor.receipts[0])
    assert ok


def test_receipts_dir_writes_one_file_per_receipt(tmp_path):
    executor = RunsealPythonExecutor(receipts_dir=str(tmp_path))
    executor("print('filed')")
    receipt = executor.receipts[0]
    filed = json.loads((tmp_path / ("%s.json" % receipt["id"])).read_text())
    assert filed["id"] == receipt["id"]
    ok, _messages = verify_receipt(filed)
    assert ok


def test_code_agent_run_through_runseal_executor():
    """The acceptance path: a real CodeAgent, a scripted model.

    Step one computes and stores a variable, step two answers
    with final_answer over the carried variable. Two code
    actions, two sealed runs, two receipts, and the agent's
    return value is the number the sealed runs produced.
    """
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
    assert answer == 42
    assert len(executor.receipts) == 2
    assert executor.verify_all() == [
        (receipt["id"], True) for receipt in executor.receipts
    ]
