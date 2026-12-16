"""Tests for google-adk-runseal against the real runsealtech core."""
import os

import pytest
from google.adk.tools import FunctionTool

from google_adk_runseal import RunsealCodeTool, create_runseal_tool, run_code
from runseal import verify_receipt


def test_run_code_seals_and_verifies():
    result = run_code("print(6 * 7)")
    assert result["stdout"].strip() == "42"
    assert result["exit_code"] == 0
    assert result["verdict"] == "PASS"
    ok, _messages = verify_receipt(result["receipt"])
    assert ok


def test_failed_program_still_seals():
    result = run_code("raise SystemExit(3)")
    assert result["exit_code"] == 3
    assert result["verdict"] == "PASS"
    ok, _messages = verify_receipt(result["receipt"])
    assert ok


def test_tool_keeps_receipts_and_writes_dir(tmp_path):
    tool = RunsealCodeTool(receipts_dir=str(tmp_path))
    result = tool.run_code("print('hello')")
    assert result["stdout"].strip() == "hello"
    assert len(tool.receipts) == 1
    assert tool.receipts[0]["id"] == result["receipt_id"]
    assert os.path.exists(os.path.join(str(tmp_path),
                                       "%s.json" % result["receipt_id"]))


def test_factory_returns_adk_function_tool():
    tool = create_runseal_tool()
    assert isinstance(tool, FunctionTool)
    assert tool.name == "run_code"


def test_unsupported_language_raises():
    with pytest.raises(ValueError):
        run_code("puts 1", language="ruby")
