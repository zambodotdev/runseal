"""The interpreter seals every execution, and the receipts verify."""
import base64
import json

import pytest
from dspy.primitives.python_interpreter import CodeInterpreterError

from dspy_runseal import RunsealPythonInterpreter, create_tool, run_code
from runseal import verify_receipt


def test_execute_seals_and_returns_stdout():
    interpreter = RunsealPythonInterpreter()
    result = interpreter.execute("print('sum:', 20 + 22)")
    assert result == "sum: 42"
    receipt = interpreter.last_receipt
    assert receipt is not None
    ok, _messages = verify_receipt(receipt)
    assert ok


def test_execute_variables_are_recorded_inputs():
    interpreter = RunsealPythonInterpreter()
    result = interpreter.execute(
        "import json\n"
        "v = json.load(open('inputs.json'))\n"
        "print(v['x'] * 2)\n",
        variables={"x": 21},
    )
    assert result == "42"
    payload = json.loads(
        base64.b64decode(interpreter.last_receipt["canonical_bytes"])
    )
    assert payload["inputs"]["inputs"] == {"x": 21}


def test_failed_program_raises_and_still_seals():
    interpreter = RunsealPythonInterpreter()
    with pytest.raises(CodeInterpreterError):
        interpreter.execute("raise SystemExit(3)")
    assert interpreter.last_receipt is not None
    ok, _messages = verify_receipt(interpreter.last_receipt)
    assert ok


def test_run_code_and_tool_carry_the_receipt():
    result = json.loads(run_code("print(6 * 7)"))
    assert result["stdout"] == "42\n"
    assert result["verdict"] == "PASS"
    tool_result = json.loads(create_tool()(code="print(1 + 1)"))
    assert tool_result["stdout"] == "2\n"
    assert tool_result["verdict"] == "PASS"
