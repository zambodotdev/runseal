"""Tests for the Runseal Inspect sandbox provider.

The end to end test runs a real Inspect eval (mockllm model, no
network, no API key) whose solver executes commands through the
provider, then verifies the AER-1 receipts the eval produced with
Runseal's own offline verifier.
"""
import asyncio
import json
import os

from inspect_runseal import RunsealSandboxConfig, RunsealSandboxEnvironment
from runseal import verify_receipt


def _run(coro):
    return asyncio.run(coro)


async def _make_env():
    envs = await RunsealSandboxEnvironment.sample_init(
        "test-task", RunsealSandboxConfig(timeout=120), {}
    )
    return envs["default"]


def test_entry_point_registers_runseal_sandbox():
    from inspect_ai._util.entrypoints import ensure_entry_points
    from inspect_ai.util._sandbox.registry import registry_find_sandboxenv

    ensure_entry_points()
    assert registry_find_sandboxenv("runseal") is RunsealSandboxEnvironment


def test_exec_is_a_sealed_run_with_a_verifiable_receipt():
    async def main():
        env = await _make_env()
        try:
            await env.write_file("input.txt", "receipts\n")
            result = await env.exec(["sh", "-c", "cat input.txt && echo built > out.txt"])
            assert result.success
            assert "receipts" in result.stdout
            assert await env.read_file("out.txt") == "built\n"

            assert len(env.receipts) == 1
            ok, reasons = verify_receipt(env.receipts[0])
            assert ok, reasons

            # Workspace state persists across sealed runs, and a
            # deletion inside a run is a deletion outside it.
            await env.exec(["sh", "-c", "rm out.txt"])
            assert not os.path.exists(
                os.path.join(env.workspace_root, "out.txt")
            )
            assert len(env.receipts) == 2
            ok, reasons = verify_receipt(env.receipts[1])
            assert ok, reasons
        finally:
            await RunsealSandboxEnvironment.sample_cleanup(
                "test-task", RunsealSandboxConfig(), {"default": env}, False
            )

    _run(main())


def test_real_inspect_eval_through_the_provider(tmp_path):
    from inspect_ai import Task, eval
    from inspect_ai.dataset import Sample
    from inspect_ai.scorer import Score, accuracy, scorer, stderr
    from inspect_ai.solver import solver
    from inspect_ai.util import SandboxEnvironmentSpec, sandbox

    receipts_dir = str(tmp_path / "receipts")

    @solver
    def exec_solver():
        async def solve(state, generate):
            sbx = sandbox()
            await sbx.write_file("hello.txt", "sealed world")
            result = await sbx.exec(
                ["sh", "-c", "cat hello.txt && echo done > done.txt"]
            )
            state.metadata["exec_stdout"] = result.stdout
            state.metadata["done"] = await sbx.read_file("done.txt")
            return state

        return solve

    @scorer(metrics=[accuracy(), stderr()])
    def exec_scorer():
        async def score(state, target):
            ok = (
                state.metadata.get("exec_stdout", "").strip() == "sealed world"
                and state.metadata.get("done", "").strip() == "done"
            )
            return Score(value=1.0 if ok else 0.0, explanation="exec through runseal")

        return score

    task = Task(
        dataset=[Sample(input="run something sealed", target="")],
        solver=exec_solver(),
        scorer=exec_scorer(),
    )
    logs = eval(
        task,
        model="mockllm/model",
        sandbox=SandboxEnvironmentSpec(
            "runseal", RunsealSandboxConfig(timeout=120, receipts_dir=receipts_dir)
        ),
        log_dir=str(tmp_path / "logs"),
    )
    assert logs[0].status == "success"
    scores = logs[0].results.scores
    assert scores[0].metrics["accuracy"].value == 1.0

    receipt_files = [f for f in os.listdir(receipts_dir) if f.endswith(".json")]
    assert len(receipt_files) >= 1
    with open(os.path.join(receipts_dir, receipt_files[0])) as f:
        receipt = json.load(f)
    ok, reasons = verify_receipt(receipt)
    assert ok, reasons
