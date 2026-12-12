"""Acceptance tests for openai-agents-runseal.

Run against the installed package (the packaged wheel), not the
source tree. Every test uses a fresh RUNSEAL_HOME so receipts anchor
to a clean transparency log.
"""
import asyncio
import io
import json
import os
import tempfile

os.environ["RUNSEAL_HOME"] = tempfile.mkdtemp(prefix="runseal-home-")

import pytest

from agents import Runner
from agents.run_config import RunConfig, SandboxRunConfig
from agents.sandbox import Manifest, SandboxAgent
from agents.sandbox.capabilities import Shell
from agents.sandbox.session import BaseSandboxClientOptions
from agents.testing import ModelStep, ScriptedModel, assistant_message, function_call

from runseal import verify_evidence_pack, verify_receipt

from openai_agents_runseal import (
    RunsealSandboxClient,
    RunsealSandboxClientOptions,
    RunsealSandboxSessionState,
)


def run(coro):
    return asyncio.run(coro)


def test_options_and_state_registration(tmp_path):
    opts = BaseSandboxClientOptions.parse({"type": "runseal", "timeout": 42})
    assert isinstance(opts, RunsealSandboxClientOptions)
    assert opts.timeout == 42

    client = RunsealSandboxClient(receipts_dir=str(tmp_path / "receipts"))

    async def make_state():
        session = await client.create()
        return client.serialize_session_state(session.state)

    payload = run(make_state())
    state = client.deserialize_session_state(payload)
    assert isinstance(state, RunsealSandboxSessionState)
    assert state.type == "runseal"


def test_session_execs_are_sealed(tmp_path):
    receipts_dir = tmp_path / "receipts"
    client = RunsealSandboxClient(receipts_dir=str(receipts_dir))

    async def scenario():
        session = await client.create()
        async with session:
            result = await session.exec(
                "echo hello-sealed > /workspace/hello.txt && cat /workspace/hello.txt"
            )
            assert result.ok()
            assert result.stdout == b"hello-sealed\n"
            stream = await session.read("/workspace/hello.txt")
            assert stream.read() == b"hello-sealed\n"
            await session.write(
                "/workspace/from-sdk.txt", io.BytesIO(b"written via the SDK")
            )
            result = await session.exec("cat /workspace/from-sdk.txt")
            assert result.stdout == b"written via the SDK"
        return session

    session = run(scenario())
    inner = session._inner
    receipts = inner.receipts
    assert len(receipts) >= 2
    for receipt in receipts:
        ok, reasons = verify_receipt(receipt)
        assert ok, reasons
    assert inner.latest_receipt_id == receipts[-1]["id"]

    session_dir = receipts_dir / str(session.state.session_id)
    pack = json.loads((session_dir / "session-evidence-pack.json").read_text())
    ok, reasons = verify_evidence_pack(pack)
    assert ok, reasons
    record = json.loads((session_dir / "session-record.json").read_text())
    assert record["latest_receipt_id"] == receipts[-1]["id"]
    run(client.delete(session))


def test_unsupported_features_are_rejected(tmp_path):
    client = RunsealSandboxClient(receipts_dir=str(tmp_path / "receipts"))

    from agents.sandbox.types import User

    with pytest.raises(ValueError, match="does not support"):
        run(client.create(manifest=Manifest(users=[User(name="alice")])))

    async def scenario():
        session = await client.create()
        async with session:
            with pytest.raises(ValueError, match="per-user"):
                await session.exec("true", user="alice")
            with pytest.raises(NotImplementedError):
                await session.pty_exec_start("true")
        return session

    session = run(scenario())
    run(client.delete(session))


def test_runner_path_with_scripted_model(tmp_path):
    receipts_dir = tmp_path / "receipts"
    client = RunsealSandboxClient(receipts_dir=str(receipts_dir))
    model = ScriptedModel(
        steps=[
            ModelStep(
                output=[
                    function_call(
                        "exec_command",
                        {
                            "cmd": "echo sealed-by-the-runner "
                            "> /workspace/runner.txt "
                            "&& cat /workspace/runner.txt"
                        },
                        call_id="call-1",
                    )
                ]
            ),
            ModelStep(output=[assistant_message("done")]),
        ]
    )
    agent = SandboxAgent(
        name="worker",
        instructions="Run the command you are given.",
        capabilities=[Shell()],
    )

    async def scenario():
        return await Runner.run(
            agent,
            "write the file",
            run_config=RunConfig(
                model=model,
                sandbox=SandboxRunConfig(client=client),
            ),
        )

    result = run(scenario())
    assert result.final_output == "done"
    # The runner's session execs were sealed: at least one pack with
    # at least one verifying receipt exists under the receipts dir.
    packs = list(receipts_dir.glob("*/session-evidence-pack.json"))
    assert packs, "no evidence pack written for the runner session"
    found = False
    for pack_path in packs:
        pack = json.loads(pack_path.read_text())
        ok, _reasons = verify_evidence_pack(pack)
        if ok and pack.get("receipts"):
            found = True
    assert found
