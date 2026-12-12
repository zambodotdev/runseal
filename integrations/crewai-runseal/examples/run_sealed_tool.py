"""Acceptance example: drive the Runseal tool the way a crew does.

No LLM and no API key are involved: the tool is CrewAI's own
surface, so this script calls it through the tool's run path and
then verifies the receipt from the returned JSON offline, the
same check any third party can make.

In a real crew the wiring is the usual one:

    from crewai import Agent
    from crewai_runseal import RunsealCodeTool

    agent = Agent(
        role="Analyst",
        goal="Run the numbers and prove they ran",
        backstory="...",
        tools=[RunsealCodeTool(receipts_dir="receipts")],
    )

Every tool call that agent makes is then one sealed run.
"""
import json
import sys

from crewai_runseal import RunsealCodeTool
from runseal import verify_receipt


def main() -> int:
    tool = RunsealCodeTool()
    raw = tool._run(code="print('crew total:', 6 * 7)", language="python")
    result = json.loads(raw)
    print("stdout:", result["stdout"].strip())
    print("exit_code:", result["exit_code"])
    print("receipt_id:", result["receipt_id"])
    print("tool verdict:", result["verdict"])
    ok, messages = verify_receipt(result["receipt"])
    print("offline verify:", "PASS" if ok else "FAIL")
    for message in messages:
        print(" ", message)
    return 0 if ok and result["exit_code"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
