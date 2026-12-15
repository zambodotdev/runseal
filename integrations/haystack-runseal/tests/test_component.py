"""The component seals every run, and the receipts verify."""
import pytest

from haystack import Pipeline

from haystack_runseal import RunsealCodeRunner, create_runseal_tool
from runseal import verify_receipt


def test_component_seals_and_verifies():
    outputs = RunsealCodeRunner().run(code="print(6 * 7)", language="python")
    assert outputs["stdout"] == "42\n"
    assert outputs["exit_code"] == 0
    assert outputs["verdict"] == "PASS"
    ok, _messages = verify_receipt(outputs["receipt"])
    assert ok


def test_component_in_pipeline():
    pipe = Pipeline()
    pipe.add_component("runner", RunsealCodeRunner())
    outputs = pipe.run({"runner": {"code": "print(1 + 1)"}})["runner"]
    assert outputs["stdout"] == "2\n"
    assert outputs["verdict"] == "PASS"


def test_tool_wraps_the_component():
    outputs = create_runseal_tool().invoke(code="print(2 + 3)")
    assert outputs["stdout"] == "5\n"
    assert outputs["verdict"] == "PASS"


def test_unsupported_language_raises():
    with pytest.raises(ValueError):
        RunsealCodeRunner().run(code="puts 1", language="ruby")
