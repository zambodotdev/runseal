import json

from llama_index.core.tools import BaseTool

from llamaindex_runseal import RunsealCodeTool, create_runseal_tool
from runseal import verify_receipt


def _call(tool, code, language="python"):
    raw = tool.call(code=code, language=language)
    return json.loads(raw)


def test_tool_is_a_llamaindex_tool():
    tool = RunsealCodeTool()
    assert isinstance(tool, BaseTool)
    assert tool.metadata.name == "runseal_run_code"
    assert tool.metadata.fn_schema is not None
    fields = tool.metadata.fn_schema.model_fields
    assert "code" in fields and "language" in fields


def test_run_returns_output_receipt_and_pass_verdict():
    tool = create_runseal_tool()
    result = _call(tool, "print(21 * 2)")
    assert result["exit_code"] == 0
    assert result["stdout"] == "42\n"
    assert result["verdict"] == "PASS"
    assert result["receipt_id"] == result["receipt"]["id"]
    ok, _messages = verify_receipt(result["receipt"])
    assert ok


def test_failed_program_still_seals_an_authentic_receipt():
    tool = RunsealCodeTool()
    result = _call(tool, "import sys; sys.exit(3)")
    assert result["exit_code"] == 3
    # The receipt is authentic; the run it records failed.
    assert result["verdict"] == "PASS"
    ok, _messages = verify_receipt(result["receipt"])
    assert ok


def test_receipts_dir_writes_one_file_per_receipt(tmp_path):
    tool = create_runseal_tool(receipts_dir=str(tmp_path))
    result = _call(tool, "print('filed')")
    path = tmp_path / ("%s.json" % result["receipt_id"])
    assert path.exists()
    filed = json.loads(path.read_text())
    assert filed["id"] == result["receipt_id"]
    ok, _messages = verify_receipt(filed)
    assert ok


def test_unsupported_language_is_an_honest_error_not_a_receipt():
    tool = RunsealCodeTool()
    result = _call(tool, "puts 1", language="ruby")
    assert result["receipt_id"] is None
    assert result["verdict"] is None
    assert "python" in result["error"]
