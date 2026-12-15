"""Tests for the Runseal Pydantic AI workspace backend and capability.

Every command in these tests is a real sealed Runseal run on this
machine, and the receipts are checked with Runseal's own offline
verifier. The agent acceptance test drives a real Pydantic AI agent
with the framework's FunctionModel (no API key): the model's tool
call runs through ctx.workspace, which the RunsealWorkspace
capability supplies.
"""
import asyncio
import os

import pytest

from pydantic_ai import Agent, RunContext
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.workspaces import (
    SupportsCommands,
    SupportsFilesystem,
    SupportsRealpath,
    SupportsRunInDirectory,
    Workspace,
    WorkspaceRef,
    WorkspaceTimeoutError,
    WorkspaceUnavailableError,
)

from runseal import verify_receipt

from pydantic_ai_runseal import RunsealWorkspace, RunsealWorkspaceBackend


def backend_at(tmp_path, **kwargs):
    return RunsealWorkspaceBackend(
        tmp_path / "ws", receipts_dir=tmp_path / "receipts", **kwargs
    )


def test_backend_conforms_to_the_protocols(tmp_path):
    backend = backend_at(tmp_path)
    assert isinstance(backend, SupportsCommands)
    assert isinstance(backend, SupportsFilesystem)
    assert isinstance(backend, SupportsRealpath)
    assert isinstance(backend, SupportsRunInDirectory)
    assert backend.ref.provider == "runseal"
    assert backend.ref.id == str(tmp_path / "ws")


def test_argv_run_is_a_sealed_run_with_a_verifiable_receipt(tmp_path):
    backend = backend_at(tmp_path)

    async def go():
        return await backend.run(["python3", "-c", "print(6 * 7)"])

    result = asyncio.run(go())
    assert result.exit_code == 0
    assert result.stdout.strip() == "42"
    assert len(backend.receipts) == 1
    ok, reasons = verify_receipt(backend.receipts[0])
    assert ok, reasons
    receipt_files = list((tmp_path / "receipts").glob("*.json"))
    assert len(receipt_files) == 1


def test_shell_run_and_facade(tmp_path):
    backend = backend_at(tmp_path)
    workspace = Workspace(backend)

    async def go():
        return await workspace.run("echo hello && echo $((6 * 7))", shell=True)

    result = asyncio.run(go())
    assert result.exit_code == 0
    assert "hello" in result.stdout
    assert "42" in result.stdout
    ok, reasons = verify_receipt(backend.receipts[0])
    assert ok, reasons


def test_missing_program_exits_127(tmp_path):
    backend = backend_at(tmp_path)

    async def go():
        return await backend.run(["definitely-not-a-program-xyz"])

    result = asyncio.run(go())
    assert result.exit_code == 127


def test_command_form_must_match_shell_flag(tmp_path):
    backend = backend_at(tmp_path)

    async def wrong_one():
        await backend.run("echo hi")

    async def wrong_two():
        await backend.run(["echo", "hi"], shell=True)

    with pytest.raises(TypeError):
        asyncio.run(wrong_one())
    with pytest.raises(TypeError):
        asyncio.run(wrong_two())


def test_timeout_raises_and_the_run_still_seals(tmp_path):
    backend = backend_at(tmp_path)

    async def go():
        await backend.run("echo started && sleep 30", shell=True, timeout=2)

    with pytest.raises(WorkspaceTimeoutError):
        asyncio.run(go())
    assert len(backend.receipts) == 1
    ok, reasons = verify_receipt(backend.receipts[0])
    assert ok, reasons


def test_filesystem_round_trip_binds_into_receipts(tmp_path):
    backend = backend_at(tmp_path)

    async def go():
        root = await backend.working_dir()
        await backend.write_bytes(root + "/data.txt", b"sealed data\n")
        assert await backend.read_bytes(root + "/data.txt") == b"sealed data\n"
        entry = await backend.stat(root + "/data.txt")
        assert not entry.is_dir and entry.size == len(b"sealed data\n")
        names = [e.name for e in await backend.list_dir(root)]
        assert "data.txt" in names
        result = await backend.run("cat data.txt && echo more > made.txt", shell=True)
        assert result.exit_code == 0
        assert "sealed data" in result.stdout
        assert await backend.read_bytes(root + "/made.txt") == b"more\n"
        assert await backend.exists(root + "/made.txt")
        await backend.remove(root + "/made.txt")
        assert not await backend.exists(root + "/made.txt")

    asyncio.run(go())
    assert len(backend.receipts) == 1
    ok, reasons = verify_receipt(backend.receipts[0])
    assert ok, reasons


def test_paths_outside_the_workspace_are_refused(tmp_path):
    backend = backend_at(tmp_path)

    async def go():
        root = await backend.working_dir()
        with pytest.raises(ValueError):
            await backend.read_bytes("/etc/hostname")
        with pytest.raises(ValueError):
            await backend.read_bytes(root + "/../outside.txt")
        with pytest.raises(ValueError):
            await backend.remove(root)

    asyncio.run(go())


def test_env_layers_backend_under_call(tmp_path):
    backend = backend_at(tmp_path, env={"RUNSEAL_TEST_LAYER": "backend"})

    async def go():
        return await backend.run(
            "echo $RUNSEAL_TEST_LAYER $RUNSEAL_TEST_CALL",
            shell=True,
            env={"RUNSEAL_TEST_CALL": "call"},
        )

    result = asyncio.run(go())
    assert result.stdout.split() == ["backend", "call"]


def test_run_in_directory(tmp_path):
    backend = backend_at(tmp_path)

    async def go():
        root = await backend.working_dir()
        await backend.make_dir(root + "/sub")
        return await backend.run_in_directory(
            "pwd", cwd=root + "/sub", shell=True
        )

    result = asyncio.run(go())
    assert result.exit_code == 0
    assert result.stdout.strip().endswith("/sub")


def test_tilde_in_backend_root_expands_to_home(tmp_path, monkeypatch):
    """Regression: "~/project" used to stage a literal ./~/project
    directory and seal a PASS receipt for the wrong workspace."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "note.txt").write_text("hello from home\n")
    backend = RunsealWorkspaceBackend(
        "~/project", receipts_dir=tmp_path / "receipts"
    )
    assert backend.ref.id == str(tmp_path / "project")

    async def go():
        return await backend.run(["cat", "note.txt"])

    result = asyncio.run(go())
    assert result.exit_code == 0
    assert "hello from home" in result.stdout
    ok, reasons = verify_receipt(backend.receipts[0])
    assert ok, reasons
    # No literal tilde directory was created anywhere under the cwd.
    assert not (tmp_path / "~").exists()


def test_tilde_in_capability_base_dir_expands_to_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    capability = RunsealWorkspace("~/project")
    backend = capability.get_workspace(None, ref=None)
    assert backend is not None
    assert backend.ref.id == str(tmp_path / "project")


def test_attach_to_a_gone_workspace_raises_unavailable(tmp_path):
    ref = WorkspaceRef(provider="runseal", id=str(tmp_path / "gone"))
    backend = RunsealWorkspaceBackend(ref=ref)

    async def go():
        await backend.working_dir()

    with pytest.raises(WorkspaceUnavailableError):
        asyncio.run(go())


def test_capability_declines_foreign_refs_and_serves_its_own(tmp_path):
    capability = RunsealWorkspace(tmp_path / "ws", receipts_dir=tmp_path / "receipts")
    foreign = WorkspaceRef(provider="local", id=str(tmp_path / "ws"))
    assert capability.get_workspace(None, ref=foreign) is None
    own = capability.get_workspace(None, ref=None)
    assert own is not None
    assert own.ref.provider == "runseal"
    attached = capability.get_workspace(None, ref=own.ref)
    assert attached is not None


def test_agent_acceptance_run_seals_through_ctx_workspace(tmp_path):
    capability = RunsealWorkspace(
        tmp_path / "ws", receipts_dir=tmp_path / "receipts"
    )

    def scripted(messages, info):
        for msg in messages:
            for part in msg.parts:
                if part.__class__.__name__ == "ToolReturnPart":
                    return ModelResponse(parts=[TextPart("done")])
        return ModelResponse(
            parts=[
                ToolCallPart(
                    "run_shell",
                    {"command": "echo sealed-by-agent && echo $((6 * 7))"},
                )
            ]
        )

    agent = Agent(FunctionModel(scripted), capabilities=[capability])

    @agent.tool
    async def run_shell(ctx: RunContext[None], command: str) -> str:
        result = await ctx.workspace.run(command, shell=True)
        return result.stdout

    result = asyncio.run(agent.run("Run the command in the workspace."))
    assert result.output == "done"
    receipt_files = sorted((tmp_path / "receipts").glob("*.json"))
    assert len(receipt_files) == 1
    import json

    receipt = json.loads(receipt_files[0].read_text())
    ok, reasons = verify_receipt(receipt)
    assert ok, reasons
