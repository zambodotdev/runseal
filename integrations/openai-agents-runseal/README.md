# openai-agents-runseal

A Runseal sandbox provider for the [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/). Plug it into `SandboxRunConfig` and every command the SDK executes in the session runs sealed: an Ed25519-signed AER-1 receipt binds the exact command, the workspace snapshot it ran against, and its outputs, and the session's receipts collect into an evidence pack anyone can verify offline. No Runseal account, no API key, no network at verify time.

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

## What a session produces

Receipts and packs are written under the client's receipts directory, one folder per session id: `$RUNSEAL_HOME/agents-sdk-receipts/<session-id>/` by default (or `~/.runseal/agents-sdk-receipts/`). Pass `receipts_dir=` to the client to choose the location.

| Artifact | What it is |
|---|---|
| `<receipt-id>.json` | One AER-1 receipt per exec: the command, the workspace snapshot hash, outputs, exit code, and the host-side signature. Verify with `runseal verify <file>` or `runseal.verify_receipt`. |
| `session-evidence-pack.json` | Every receipt of the session plus the transparency-log proofs. Written when the session stops. Verify with `runseal verify-pack <file>` or `runseal.verify_evidence_pack`. |
| `session-record.json` | The session id, manifest root, receipt ids in order, and the latest receipt id. |

The live session object exposes the same data: `session._inner.receipts` and `session._inner.latest_receipt_id` (the provider session behind the SDK's `SandboxSession` wrapper).

## How it works

The provider implements the SDK's provider contract (`BaseSandboxClient` / `BaseSandboxSession`) the way OpenAI's "Build a sandbox provider" guide prescribes. The client owns the staged workspace and the receipts directory as live configuration; serialized session state carries only the SDK's own fields (session id, manifest, snapshot), so a stored state can resume only through a live client your application constructs.

Each `exec` snapshots the workspace, binds the snapshot and the exact command string into a Runseal run, executes it inside the sandbox, and syncs the resulting files back, so the workspace persists across commands and every command's receipt commits to the state it actually saw. File reads and writes through the SDK's session API operate on the same staged workspace and are bound into the next exec's receipt. Workspace persistence between stop and resume runs through the SDK's tar-based `persist_workspace` / `hydrate_workspace`.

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

## Pricing

The local runner and receipt verification are free. Runseal's paid tiers (Starter $12/mo, Pro $49/mo, Eval $299/mo) buy hosted proof pages, a verified badge, and priority support at [runseal.tech](https://runseal.tech). The receipt registry is free for everyone.

## License

Apache-2.0. Runseal is built by Brennan Zambo. Receipts are AER-1 receipts, the open execution-receipt format.
