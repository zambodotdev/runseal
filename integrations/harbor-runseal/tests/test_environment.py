"""Tests for the Runseal Harbor environment provider.

The lifecycle test drives the environment the way Harbor's trial
does: start, an agent command, the verifier's tests upload, its
chmod, and its test execution in Harbor's own command shape. Every
step must produce a verifiable AER-1 receipt, the verifier phase
must land under a pre-registered manifest, and both evidence packs
must verify offline.
"""
import asyncio
import json
import os
import tempfile

os.environ.setdefault(
    "RUNSEAL_HOME",
    tempfile.mkdtemp(prefix="harbor-runseal-test-home-"),
)

from harbor.environments.factory import EnvironmentFactory
from harbor.models.task.config import EnvironmentConfig as TaskEnvironmentConfig
from harbor.models.trial.paths import TrialPaths
from runseal import verify_evidence_pack, verify_receipt

from harbor_runseal import RunsealEnvironment


def _run(coro):
    return asyncio.run(coro)


def _make_task(tmp_path):
    task = tmp_path / "task"
    (task / "environment").mkdir(parents=True)
    (task / "tests").mkdir()
    (task / "environment" / "Dockerfile").write_text(
        "FROM python:3.12-slim\nWORKDIR /app\nCOPY . /app\n"
    )
    (task / "environment" / "numbers.txt").write_text("3\n4\n5\n")
    (task / "tests" / "test.sh").write_text(
        "#!/bin/bash\n"
        'if [ "$(cat /app/answer.txt 2>/dev/null)" = "12" ]; then\n'
        "  echo 1 > /logs/verifier/reward.txt\n"
        "else\n"
        "  echo 0 > /logs/verifier/reward.txt\n"
        "fi\n"
    )
    return task


def _make_env(tmp_path, task):
    trial_paths = TrialPaths(trial_dir=tmp_path / "trial")
    trial_paths.mkdir()
    return EnvironmentFactory.create_environment_from_import_path(
        "harbor_runseal:RunsealEnvironment",
        environment_dir=task / "environment",
        environment_name="sample-task",
        session_id="sample__env",
        trial_paths=trial_paths,
        task_env_config=TaskEnvironmentConfig(workdir="/app"),
        receipts_dir=str(tmp_path / "evidence"),
    )


def test_factory_resolves_import_path():
    cls = EnvironmentFactory.get_environment_class(
        import_path="harbor_runseal:RunsealEnvironment"
    )
    assert cls is RunsealEnvironment
    assert RunsealEnvironment.type() == "runseal"
    caps = RunsealEnvironment.__dict__["capabilities"]
    assert caps is not None  # declared on the class as a property


def test_trial_lifecycle_seals_every_exec_and_the_verifier(tmp_path):
    async def main():
        task = _make_task(tmp_path)
        env = _make_env(tmp_path, task)
        await env.start(force_build=False)
        try:
            # Agent phase: one command, one sealed run. (Shell
            # builtins only: the sealed guest's /etc is scrubbed, so
            # /etc/alternatives symlinks like awk do not resolve
            # inside it.)
            result = await env.exec(
                "s=0; while read n; do s=$((s+n)); done "
                "< /app/numbers.txt; echo $s > /app/answer.txt"
            )
            assert result.return_code == 0, result.stderr
            assert len(env._workspace.receipts) == 1
            ok, reasons = verify_receipt(env._workspace.receipts[0])
            assert ok, reasons

            # Verifier phase, in Harbor's own call sequence.
            await env.upload_dir(task / "tests", "/tests")
            result = await env.exec("chmod +x '/tests/test.sh'", user="root")
            assert result.return_code == 0, result.stderr
            result = await env.exec(
                "(/tests/test.sh) > '/logs/verifier/test-stdout.txt' 2>&1"
            )
            assert result.return_code == 0, result.stderr

            # The reward reached the host the way Harbor reads it.
            out = tmp_path / "verifier-out"
            await env.download_dir("/logs/verifier", out)
            assert (out / "reward.txt").read_text().strip() == "1"

            # The verifier run is the graded, manifest-stamped one.
            verifier_receipt = env._workspace.receipts[-1]
            ok, reasons = verify_receipt(verifier_receipt)
            assert ok, reasons
            assert env._verifiers, "verifier phase was not recognised"
            record = env._verifiers[0]
            assert record["receipt_id"] == verifier_receipt["id"]
            assert record["checkpoint"]["tests_match_trial_start"] is True
        finally:
            await env.stop(delete=True)

        evidence = tmp_path / "evidence"
        trial_pack = json.loads(
            (evidence / "trial-evidence-pack.json").read_text()
        )
        ok, reasons = verify_evidence_pack(trial_pack)
        assert ok, reasons
        assert trial_pack["receipt_count"] == len(env._workspace.receipts)

        verifier_pack = json.loads(
            (evidence / "verifier-evidence-pack.json").read_text()
        )
        ok, reasons = verify_evidence_pack(verifier_pack)
        assert ok, reasons
        assert verifier_pack["manifest"] is not None
        assert verifier_pack["receipt_count"] == 1

        # A tampered copy of the trial pack must fail.
        import copy

        bad = copy.deepcopy(trial_pack)
        bad["receipts"][0]["id"] = "tampered-" + bad["receipts"][0]["id"]
        ok, _reasons = verify_evidence_pack(bad)
        assert not ok

    _run(main())


def test_workspace_persists_across_execs(tmp_path):
    async def main():
        task = _make_task(tmp_path)
        env = _make_env(tmp_path, task)
        await env.start(force_build=False)
        try:
            await env.upload_file(task / "environment" / "numbers.txt", "/app/in.txt")
            result = await env.exec("cat in.txt", cwd="/app")
            assert result.return_code == 0, result.stderr
            assert "3" in (result.stdout or "")
            result = await env.exec("echo done > marker.txt", cwd="/app")
            assert result.return_code == 0, result.stderr
            result = await env.exec("cat /app/marker.txt")
            assert (result.stdout or "").strip() == "done"
            assert len(env._workspace.receipts) == 3
            for receipt in env._workspace.receipts:
                ok, reasons = verify_receipt(receipt)
                assert ok, reasons
        finally:
            await env.stop(delete=True)

    _run(main())
