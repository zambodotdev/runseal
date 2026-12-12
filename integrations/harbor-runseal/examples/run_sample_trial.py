"""Run the sample task as a real Harbor trial through the Runseal
environment, with Harbor's oracle agent, and verify the evidence
packs the trial produced.

    python examples/run_sample_trial.py [trials-dir]

No model, no API key, no Docker: the oracle agent runs the task's
solution, Harbor's verifier runs the task's tests, and every
command executes as a sealed Runseal run. Exits nonzero unless the
trial reward is 1 and both evidence packs verify offline.
"""
import asyncio
import json
import sys
from pathlib import Path

from harbor.models.trial.config import (
    AgentConfig,
    EnvironmentConfig,
    TaskConfig,
    TrialConfig,
)
from harbor.trial.trial import Trial
from runseal import verify_evidence_pack


async def main() -> int:
    task_dir = Path(__file__).parent / "sample-task"
    trials_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("trials")
    config = TrialConfig(
        task=TaskConfig(path=task_dir),
        trial_name="runseal-sample-sum",
        trials_dir=trials_dir,
        agent=AgentConfig(name="oracle"),
        environment=EnvironmentConfig(
            import_path="harbor_runseal:RunsealEnvironment",
        ),
    )
    trial = await Trial.create(config)
    result = await trial.run()
    rewards = (
        result.verifier_result.rewards if result.verifier_result else None
    )
    print("trial reward:", rewards)
    if not rewards or rewards.get("reward") != 1:
        print("FAIL: expected reward 1 from the sample task")
        return 1

    trial_dir = trials_dir / config.trial_name
    evidence = trial_dir / "artifacts" / "runseal"
    for name in ("trial-evidence-pack.json", "verifier-evidence-pack.json"):
        pack = json.loads((evidence / name).read_text())
        ok, reasons = verify_evidence_pack(pack)
        print(name, "verify-pack:", "PASS" if ok else "FAIL %s" % (reasons,))
        if not ok:
            return 1
    print("sample trial complete: reward 1, both evidence packs verify")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
