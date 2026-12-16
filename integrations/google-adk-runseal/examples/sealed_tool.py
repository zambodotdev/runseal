"""Seal a code run through the Google ADK tool, no model needed.

Runs one program through the RunsealCodeTool's own function (the
same function the ADK FunctionTool hands to an agent), prints the
output and the verdict, and writes the receipt beside this file's
working directory. No API key and no agent are involved: the tool
is the integration point.

    python examples/sealed_tool.py
"""
from google_adk_runseal import RunsealCodeTool

tool = RunsealCodeTool(receipts_dir="receipts")
result = tool.run_code("print(6 * 7)", language="python")
print("stdout:", result["stdout"].strip())
print("receipt:", result["receipt_id"])
print("verdict:", result["verdict"])

# Hand tool.tool to an agent when you have one:
#
#     from google.adk.agents import LlmAgent
#     agent = LlmAgent(name="sealed_coder", model="gemini-2.5-flash",
#                      tools=[tool.tool])
