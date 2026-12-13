# pydantic-ai-runseal

A Runseal workspace backend for [Pydantic AI](https://ai.pydantic.dev):
every command an agent runs in its workspace is a sealed Runseal run
with a verifiable receipt. Pydantic AI's workspace API lets a backend
decide how commands execute; the framework's own local backend runs
them as plain host subprocesses and isolates nothing. This backend
executes each command inside the Runseal guest (PID, mount and
network namespaces, egress deny-all) and produces a verifiable AER-1
receipt: the command, the workspace state going in, and every file
coming out, bound together and checkable offline by anyone, free.

## Why

An agent's tool calls are the part of the run nobody can check
afterwards. In Runseal's published
[differential study](https://runseal.tech/differential-study), the
same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a
sealed one; the entire gap was an answer-echo cheat that the leaky
pipeline passed and the sealed pipeline failed. Sealing does not
make an agent honest, but it makes every command it ran provable
after the fact, to a customer, an auditor, or a benchmark
maintainer.

## Install

```
pip install pydantic-ai-runseal
```

From source instead:

```
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/pydantic-ai-runseal
```

## Quick start

As a capability, the shape Pydantic AI ships workspaces in:

```python
from pydantic_ai import Agent
from pydantic_ai_runseal import RunsealWorkspace

agent = Agent(
    "anthropic:claude-opus-5-5",
    capabilities=[RunsealWorkspace("~/project", receipts_dir="receipts")],
)
```

Or pass the backend to a run directly:

```python
import asyncio

from pydantic_ai_runseal import RunsealWorkspaceBackend

backend = RunsealWorkspaceBackend("~/project", receipts_dir="receipts")

async def main():
    result = await backend.run(["python3", "-c", "print(6 * 7)"])
    print(result.stdout)            # 42
    print(backend.receipts[-1]["id"])

asyncio.run(main())
```

The capability serves refs of provider `runseal` and declines every
other provider's ref. A backend built with a ref attaches to the
workspace it names and never creates a replacement: if that
directory is gone, the first operation raises
`WorkspaceUnavailableError`.

## How it works

The workspace is a staged directory on the host. Before every
command, its files are snapshotted and bound into the run as inputs;
the command runs inside the Runseal guest through a small wrapper
program; afterwards every file in the guest workdir is collected and
synced back, so files the command created or changed persist, and
files it deleted are removed. File operations (`read_bytes`,
`write_bytes`, `stat`, `list_dir`, `make_dir`, `remove`, `exists`,
`realpath`) act on the staged directory directly and are bound into
the next command's receipt rather than producing receipts of their
own. Timeouts raise the protocol's `WorkspaceTimeoutError` with the
partial output, and the timed-out run still seals its receipt. A
missing program exits 127.

Verify any receipt offline, with no account:

```
pip install runsealtech
runseal verify receipts/<receipt-id>.json
```

## Limitations, stated plainly

- Paths are confined to the workspace directory; a path outside it
  is refused with `ValueError`. Commands run in the guest against
  the staged copy of that directory, never against the wider host.
- The local runner is a namespace process sandbox, not a microVM.
  The receipt says exactly which isolation was applied, and a run
  whose namespaces are unavailable says that too.
- Command timeouts are whole seconds at the runner level; a
  fractional timeout is honored from one second up.

## The Runseal family

One core, one receipt format, a package for each stack:

- [runsealtech](https://pypi.org/project/runsealtech/): the core sandbox, CLI and MCP server. Every run seals a verifiable receipt.
- [inspect-runseal](https://pypi.org/project/inspect-runseal/): the sealed sandbox provider for Inspect AI evals.
- [langchain-runseal](https://pypi.org/project/langchain-runseal/): the sealed sandbox backend for LangChain Deep Agents.
- [harbor-runseal](https://pypi.org/project/harbor-runseal/): the sealed environment for Harbor trials and verifier runs.
- [openai-agents-runseal](https://pypi.org/project/openai-agents-runseal/): the sealed sandbox client for the OpenAI Agents SDK.
- [crewai-runseal](https://pypi.org/project/crewai-runseal/): the sealed code tool for CrewAI.
- [autogen-runseal](https://pypi.org/project/autogen-runseal/): the sealed code executor for AutoGen.
- [smolagents-runseal](https://pypi.org/project/smolagents-runseal/): the sealed code executor for smolagents.
- [pydantic-ai-runseal](https://pypi.org/project/pydantic-ai-runseal/): the sealed workspace backend for Pydantic AI (this package).

Install only the package your stack uses. The receipts verify the same way everywhere.

## Pricing

The package, the receipts and verification are free, and so are storing, verifying and looking up receipts in the registry. A named collection page with daily re-verification monitoring and the verified badge are the paid layer: Starter at $12/mo, Pro at $49/mo, Eval at $299/mo. Plans: https://runseal.tech/pricing

## License

Apache-2.0. Runseal is built by Brennan Zambo.
Source: https://github.com/zambodotdev/runseal
