"""A Pydantic AI agent whose workspace commands are sealed runs.

Runs with the framework's FunctionModel, so it needs no API key:
the model double asks for one shell tool call, the tool runs the
command through the run's workspace (the Runseal backend supplied
by the capability), and every receipt the run produced is verified
offline at the end.

    python3 examples/sealed_workspace_agent.py
"""
import asyncio
import glob
import json
import sys
import tempfile

from pydantic_ai import Agent, RunContext
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from runseal import verify_receipt

from pydantic_ai_runseal import RunsealWorkspace


def scripted_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    for msg in messages:
        for part in msg.parts:
            if part.__class__.__name__ == "ToolReturnPart":
                return ModelResponse(parts=[TextPart("done")])
    return ModelResponse(
        parts=[ToolCallPart("run_shell", {"command": "echo sealed-by-agent && echo $((6 * 7))"})]
    )


async def main() -> int:
    base = tempfile.mkdtemp(prefix="runseal-pydantic-ai-example-")
    capability = RunsealWorkspace(base, receipts_dir=base + "/receipts")
    agent = Agent(FunctionModel(scripted_model), capabilities=[capability])

    @agent.tool
    async def run_shell(ctx: RunContext[None], command: str) -> str:
        result = await ctx.workspace.run(command, shell=True)
        return result.stdout

    result = await agent.run("Run the command in the workspace.")
    print("agent output:", result.output)

    ok_all = True
    for path in sorted(glob.glob(base + "/receipts/*.json")):
        receipt = json.load(open(path))
        ok, reasons = verify_receipt(receipt)
        print("receipt", receipt["id"], "verify:", "PASS" if ok else ("FAIL " + str(reasons)))
        ok_all = ok_all and ok
    print("receipts written under:", base + "/receipts")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
