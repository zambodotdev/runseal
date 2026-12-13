# langchain-runseal

A Runseal sandbox backend for LangChain Deep Agents, and a sandbox
provider for Deep Agents Code: a sandbox for LangChain agents with receipts.
Every command the agent runs executes as a sealed Runseal run and
produces a verifiable receipt: an AER-1 receipt binding the command,
the workspace state going in, and every file coming out, bound together
and checkable offline by anyone, free.

Guide: [sandbox for LangChain agents with receipts](https://runseal.tech/sandbox-for-langchain).

## Why

An agent's tool calls are the part of the run nobody can check afterwards.
In Runseal's published
[differential study](https://runseal.tech/differential-study), 4 candidates over 2 tasks (8 runs per condition) passed 4 of 8 in a
leaky pipeline and 2 of 8 in a sealed one;
the entire gap was an answer-echo cheat that the leaky pipeline passed and
the sealed pipeline failed. Sealing does not make an agent honest, but it
makes every command it ran provable after the fact, to a customer, an
auditor, or a benchmark maintainer.

## Install

```
pip install langchain-runseal
```

From source instead:

```
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/langchain-runseal
```

## Direct use, no model needed

The sandbox is useful on its own, in three lines:

```python
from langchain_runseal import RunsealSandbox

sandbox = RunsealSandbox()
result = sandbox.execute("echo hello && echo $((6 * 7))")
print(result.output)               # hello, then 42
print(sandbox.receipts[0]["id"])   # the sealed run's receipt id
```

Every `execute` is a sealed run; `sandbox.receipts` holds the receipt of
each one, checkable offline with `runseal verify`.

## Deep Agents backend

`RunsealSandbox` is a `deepagents` `BaseSandbox`: pass it anywhere Deep
Agents takes a sandbox backend.

```python
from deepagents import create_deep_agent
from langchain_runseal import RunsealSandbox

sandbox = RunsealSandbox()
agent = create_deep_agent(
    model="anthropic:claude-sonnet-4-5",
    backend=sandbox,
)

result = agent.invoke(
    {"messages": [{"role": "user", "content": "Run the test suite and fix what fails"}]}
)

# Every command the agent ran sealed a receipt.
for receipt in sandbox.receipts:
    print(receipt["id"])
```

The other backend operations (`ls`, `read`, `write`, `edit`, `grep`,
`glob`) ride on `execute()` and on file upload/download, the way the
framework's own backends work, so the full tool surface functions against
the sealed workspace.

## Deep Agents Code provider

Installing the package also registers a `runseal` provider under the
`deepagents_code.sandbox_providers` entry point group, the same mechanism
`langchain-e2b` uses for its `e2b` provider:

The dcode command comes from the Deep Agents Code package. With that package installed, this package registers a runseal provider for it:

```
dcode --sandbox runseal
```

Runseal sandboxes are local staged workspaces: no account, no API key, no
sandbox lifetime. `--sandbox-id` reattaches to an existing workspace with
its files intact. Snapshots are not supported.

## How it works

Each sandbox is a staged workspace on the host, rooted at the sandbox
working directory (`/work` by default). Before every command, the
workspace files are snapshotted and bound into the run as inputs; the
command runs inside the Runseal guest (PID, mount and network namespaces,
egress deny-all) through a small wrapper program; afterwards every file
in the guest workdir is collected and synced back, so files the command
created or changed persist, and files it deleted are removed. Each
execution seals an AER-1 receipt (Ed25519) over the run's code, inputs,
environment and outputs, with the command and the workspace state bound
into the inputs, and writes it as JSON under the sandbox's receipts
directory.

Verify any receipt offline, with no account:

```
pip install runsealtech
runseal verify <receipts-dir>/<receipt-id>.json
```

Share the proof: `runseal publish <receipts-dir>/<receipt-id>.json` stores the receipt in the public registry (free) and prints its proof page URL, a page anyone can open to check the run. Sealing through the runseal CLI is a taste: your first 25 runs, sealed, in your own workflow, are free, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. The paid layer is a named collection page with daily re-verification monitoring and the verified badge for your own project (see Pricing).

## Limitations, stated plainly

- Files are addressed under the sandbox working directory; paths outside
  it are refused. File uploads and downloads update the staged workspace
  and are bound into the next command's receipt rather than producing
  receipts of their own.
- The local runner is a namespace process sandbox, not a microVM. The
  receipt says exactly which isolation was applied, and a run whose
  namespaces are unavailable says that too.

## The Runseal family

One core, one receipt format, a package for each stack:

- [runsealtech](https://pypi.org/project/runsealtech/): the core sandbox, CLI and MCP server. Every run seals a verifiable receipt.
- [inspect-runseal](https://pypi.org/project/inspect-runseal/): the sealed sandbox provider for Inspect AI evals.
- [langchain-runseal](https://pypi.org/project/langchain-runseal/): the sealed sandbox backend for LangChain Deep Agents (this package).
- [harbor-runseal](https://pypi.org/project/harbor-runseal/): the sealed environment for Harbor trials and verifier runs.
- [openai-agents-runseal](https://pypi.org/project/openai-agents-runseal/): the sealed sandbox client for the OpenAI Agents SDK.

Install only the package your stack uses. The receipts verify the same way everywhere.

## Pricing

The package, the receipts and verification are free, and so are storing, verifying and looking up receipts in the registry. The paid layer is the watched layer: Starter $12/mo (a named collection page for one project, daily re-verification monitoring of up to 25 receipts, and the verified badge), Pro $49/mo (up to 10 collection pages, monitoring of up to 500 receipts, and the monitoring history export), Eval $299/mo (a collection page per benchmark, monitoring of up to 10,000 receipts, daily evidence-pack completeness re-checks on enrolled packs, and private namespaces with deletion). Support on paid plans answers with a first response within one business day. Plans: https://runseal.tech/sandbox-pricing-compared

## License

Apache-2.0. Runseal is built by Brennan Zambo.
Source: https://github.com/zambodotdev/runseal
