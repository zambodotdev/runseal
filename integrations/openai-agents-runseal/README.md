# openai-agents-runseal

A Runseal sandbox provider for the [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/). Plug it into `SandboxRunConfig` and every command the SDK executes in the session runs sealed: a verifiable receipt (an AER-1 receipt, signed host-side with Ed25519) binds the exact command, the workspace snapshot it ran against, and its outputs, and the session's receipts collect into an evidence pack anyone can verify offline. No Runseal account and no Runseal API key, and no network at verify time. The Runner path below uses your own OpenAI API key, set `OPENAI_API_KEY` before you run it; the first sealed run further down needs no model and no key at all.

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

An agent session's commands are the part of the run nobody can check afterwards: the SDK reports the session's results and outputs, but nothing seals the actual commands that ran. In Runseal's published [differential study](https://runseal.tech/differential-study), the same 4 candidates over 2 tasks (8 runs per condition, 16 receipts, the same host-side grader in both conditions) scored 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one; the entire gap was an answer-echo cheat that the leaky pipeline passed and the sealed pipeline failed. Sealing does not make an agent honest, but it makes each command executed through Runseal checkable after the fact, to a customer, an auditor, or whoever has to sign off on the work.

```bash
pip install openai-agents-runseal
```

```python
import asyncio

from agents import Runner
from agents.run_config import RunConfig, SandboxRunConfig
from agents.sandbox import SandboxAgent

from openai_agents_runseal import RunsealSandboxClient


async def main():
    client = RunsealSandboxClient()
    result = await Runner.run(
        SandboxAgent(
            name="worker",
            instructions="You run commands in a sealed sandbox.",
        ),
        "Inspect the workspace and report what you find.",
        run_config=RunConfig(sandbox=SandboxRunConfig(client=client)),
    )
    print(result.final_output)


asyncio.run(main())
```

The receipts that session produces are written under the client's
receipts directory (next section): verify any one of them with
`runseal verify <receipt file>`, or the whole session at once with
`runseal verify-pack <session-evidence-pack.json>`.

A complete runnable example that needs no model and no API key ships
with the source distribution and this repo in
`examples/run_sealed_session.py`: it creates a session, execs
through the SDK's session API, then verifies every receipt and the
session evidence pack and prints each verdict. Run it from the
source tree:

```
python examples/run_sealed_session.py
```

The identical script is printed in full below, so you can save it
anywhere and run it against the installed package:

```python
"""Run one Agents SDK sandbox session through the Runseal provider
without any model: create a session, exec through the SDK's public
session API, and verify the evidence pack the session leaves behind.

    pip install openai-agents-runseal
    python run_sealed_session.py [receipts-dir]

No OpenAI API key is needed: this drives the sandbox session
directly. For the full Runner path with a model, pass the same
client through SandboxRunConfig as the README shows.
"""
import asyncio
import io
import json
import sys

from runseal import verify_evidence_pack, verify_receipt

from openai_agents_runseal import RunsealSandboxClient


async def main() -> int:
    receipts_dir = sys.argv[1] if len(sys.argv) > 1 else None
    client = RunsealSandboxClient(receipts_dir=receipts_dir)
    session = await client.create()
    async with session:
        result = await session.exec(
            "echo sealed-by-openai-agents-runseal > /workspace/proof.txt "
            "&& cat /workspace/proof.txt"
        )
        print("exec ok:", result.ok(), "stdout:", result.stdout)
        data = (await session.read("/workspace/proof.txt")).read()
        print("read back:", data)
        await session.write("/workspace/second.txt", io.BytesIO(b"via the SDK"))
        result = await session.exec("cat /workspace/second.txt")
        print("second exec stdout:", result.stdout)
    inner = session._inner
    for receipt in inner.receipts:
        ok, reasons = verify_receipt(receipt)
        print("receipt", receipt["id"], "verify:", ok, reasons or "")
    pack_path = inner.receipts_dir + "/session-evidence-pack.json"
    with open(pack_path) as f:
        pack = json.load(f)
    ok, reasons = verify_evidence_pack(pack)
    print("evidence pack verify:", ok, reasons or "")
    print("latest receipt id:", inner.latest_receipt_id)
    print("artifacts in:", inner.receipts_dir)
    await client.delete(session)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
```

## What a session produces

Receipts and packs are written under the client's receipts directory, one folder per session id: `$RUNSEAL_HOME/agents-sdk-receipts/<session-id>/` by default (or `~/.runseal/agents-sdk-receipts/`). Pass `receipts_dir=` to the client to choose the location.

| Artifact | What it is |
|---|---|
| `<receipt-id>.json` | One AER-1 receipt per exec: the command, the workspace snapshot hash, outputs, exit code, and the host-side signature. Verify with `runseal verify <file>` or `runseal.verify_receipt`. |
| `session-evidence-pack.json` | Every receipt of the session plus the transparency-log proofs. Written when the session stops. Verify with `runseal verify-pack <file>` or `runseal.verify_evidence_pack`. |
| `session-record.json` | The session id, manifest root, receipt ids in order, and the latest receipt id. |

The live session object exposes the same data: `session._inner.receipts` and `session._inner.latest_receipt_id` (the provider session behind the SDK's `SandboxSession` wrapper).

`runseal publish <session-folder>/session-evidence-pack.json` stores every receipt of the session in the public registry (free) and prints a proof page URL for each. Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

## How it works

The provider implements the SDK's provider contract (`BaseSandboxClient` / `BaseSandboxSession`) the way OpenAI's "Build a sandbox provider" guide prescribes. The client owns the staged workspace and the receipts directory as live configuration; serialized session state carries only the SDK's own fields (session id, manifest, snapshot), so a stored state can resume only through a live client your application constructs.

Each `exec` snapshots the workspace, binds the snapshot and the exact command string into a Runseal run, executes it inside the sandbox, and syncs the resulting files back, so the workspace persists across commands and every command's receipt commits to the state it actually saw. File reads and writes through the SDK's session API operate on the same staged workspace and are bound into the next exec's receipt. Workspace persistence between stop and resume runs through the SDK's tar-based `persist_workspace` / `hydrate_workspace`.

## Share the proof

Store a receipt in the public registry and it gets a proof page anyone can open:

```
runseal publish receipts/<receipt-id>.json
```

Embed the badge for a stored receipt. This one re-verifies the receipt every time it loads, and shows the date it last checked:

```
[![Receipt verified](https://runseal-x402.rambo-ops.workers.dev/badge/<receipt-id>.svg)](<proof page URL from publish>)
```

For a receipt that is not stored in the registry, use the static badge instead: https://runseal.tech/assets/badge-receipt-verified.svg

## What is not supported, stated plainly

Unsupported features are rejected with explicit errors, never silently routed to the host:

- **PTY sessions**: not supported; `supports_pty()` is false and PTY calls raise.
- **Exposed ports**: none are configured; resolving one raises the SDK's `ExposedPortUnavailableError`.
- **Per-user execution**: an exec, read or write with a user argument is rejected. Set no `run_as` on the agent. The single execution user is recorded on each receipt, not enforced.
- **Manifest mounts, extra path grants, users and groups**: a manifest carrying them is rejected at session creation. File and directory entries under the manifest root are applied normally.
- **Network**: every run executes with egress denied. Commands that need the network fail inside the sandbox.

## Honest limits

- The execution engine is Runseal's shipped local runner: a zero-dependency Python subprocess sandbox using PID, mount and network namespaces. It is not a container and not a microVM, and the receipts' environment section says exactly what ran.
- Each exec snapshots the whole workspace, so very large workspaces make each command slower and can hit the runner's per-file output caps; a file whose content exceeds the cap keeps its previous host copy rather than a truncated one.
- Absolute sandbox paths are rewritten to the staged tree by the wrapper program the receipts commit: on the command line, and inside script files at staging time (the guest root is read-only). The guest's /etc is scrubbed, so /etc/alternatives symlinks (awk is the common case) do not resolve inside a run; scripts should call real binaries or shell builtins.
- Resuming a session restores the workspace from the SDK snapshot flow; receipts from before the resume stay in the same session receipts directory, and new execs keep sealing.

## Configuration

| Client argument | Default | Meaning |
|---|---|---|
| `receipts_dir` | `$RUNSEAL_HOME/agents-sdk-receipts` | Where per-session receipt folders and evidence packs are written. |
| `timeout` | `300` | Default per-exec timeout in seconds. |

`RunsealSandboxClientOptions(timeout=...)` overrides the timeout for sessions created with those options through `SandboxRunConfig(options=...)`. The options type registers as `"runseal"` with the SDK's options and session-state registries, so serialized run state round-trips through the SDK's own parsing.

## The Runseal family

One core, one receipt format, a package for each stack:

- [runsealtech](https://pypi.org/project/runsealtech/): the core sandbox, CLI and MCP server. Every run seals a verifiable receipt.
- [inspect-runseal](https://pypi.org/project/inspect-runseal/): the sealed sandbox provider for Inspect AI evals.
- [langchain-runseal](https://pypi.org/project/langchain-runseal/): the sealed sandbox backend for LangChain Deep Agents.
- [harbor-runseal](https://pypi.org/project/harbor-runseal/): the sealed environment for Harbor trials and verifier runs.
- [openai-agents-runseal](https://pypi.org/project/openai-agents-runseal/): the sealed sandbox client for the OpenAI Agents SDK (this package).
- [crewai-runseal](https://pypi.org/project/crewai-runseal/): the sealed code tool for CrewAI.
- [autogen-runseal](https://pypi.org/project/autogen-runseal/): the sealed code executor for AutoGen.
- [smolagents-runseal](https://pypi.org/project/smolagents-runseal/): the sealed code executor for smolagents.
- [pydantic-ai-runseal](https://pypi.org/project/pydantic-ai-runseal/): the sealed workspace backend for Pydantic AI.
- [llamaindex-runseal](https://pypi.org/project/llamaindex-runseal/): the sealed code tool for LlamaIndex.
- [dspy-runseal](https://pypi.org/project/dspy-runseal/): the sealed code interpreter for DSPy.
- [haystack-runseal](https://pypi.org/project/haystack-runseal/): the sealed code runner component for Haystack.
- [google-adk-runseal](https://pypi.org/project/google-adk-runseal/): the sealed code tool for Google ADK.

Install only the package your stack uses. The receipts verify the same way everywhere.

## Pricing

Hobby is $0: this package, and your first 25 runs sealed in your own workflow, on your real sessions, with no demo mode. Checking a receipt costs nothing and needs no account.

Run 26 is the wall: sealing stops there until a license is installed, and getting one takes four steps:

1. Pay for the plan: Starter https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL, Pro https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W, Eval https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4 (Pro annual is $490 pay once: https://www.paypal.com/ncp/payment/P9N6VEX8KR43L).
2. Claim your license on the claim page: https://runseal.tech/claim. Enter your plan, the email you paid with, the amount, and the transaction ID on your PayPal receipt, and the license file downloads in the same visit. If the claim page cannot complete your claim, email rambozambo@muse.ai with your plan name and your PayPal receipt and support completes it.
3. Save the downloaded file as license.json.
4. Run `runseal activate license.json`. The very next run seals.

What the license adds:

- Starter $12/mo: 500 sealed runs a month, 1 collection page, daily re-verification monitoring of up to 25 receipts, the verified badge, bulk verify up to 25 receipts per call, and support with a first response within one business day.
- Pro $49/mo: 5,000 sealed runs a month, up to 10 collection pages, monitoring of up to 500 receipts, the monitoring history export, bulk verify up to 500 receipts per call, and the CI gate on your monitored packs (the action itself is free to run on any plan or none).
- Eval $299/mo: unlimited sealed runs, a collection page per benchmark, monitoring of up to 10,000 receipts, daily evidence-pack completeness re-checks on enrolled packs, private namespaces with deletion, and bulk verify up to 10,000 receipts per call.

Monitoring is an observation period: the dated record starts the day of enrollment and cannot be backdated, so the clock has to be running before an auditor, a customer review or a regulator asks for the record.

Bulk verify is live at https://runseal-bulkverify.rambo-ops.workers.dev: up to 10 receipts per call with no token, and the plan caps above with the enrollment token that rides inside the license file.

The CI gate is live, and the GitHub Action is free to run on any plan or none, like all Runseal verification: zambodotdev/runseal-action v2 runs verify-pack --tally on an evidence pack and fails the check on any FAIL. Set as a required status check, a run that does not seal does not merge. What Pro and Eval add is the sealing allowances (5,000 runs a month on Pro, unlimited on Eval) and the monitored evidence packs the gate guards.

Watched-record trial: your project's first 25 receipts can be watched free for 72 hours from enrollment, ending at 72 hours or the 25th enrolled receipt, whichever comes first; then monitoring pauses and a paid plan resumes it. Enroll by email to rambozambo@muse.ai with the subject Runseal trial enrollment; no card.

Plans: https://runseal.tech/pricing

## License

Apache-2.0. Runseal is built by Brennan Zambo. Receipts are AER-1 receipts, the open execution-receipt format.
