# langchain-runseal

A Runseal sandbox backend for LangChain Deep Agents, and a sandbox
provider for Deep Agents Code: a sandbox for LangChain agents with receipts.
Every command the agent runs executes as a sealed Runseal run and
produces a verifiable receipt: an AER-1 receipt binding the command,
the workspace state going in, and every file coming out, bound together
and checkable offline by anyone, free.

Guide: [sandbox for LangChain agents with receipts](https://runseal.tech/sandbox-for-langchain).

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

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

The install above also installs runsealtech, so the `runseal` command used below is already on your path.

From source instead:

```
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/langchain-runseal
```

## Direct use, no model needed

The sandbox is useful on its own, in three lines. Save them as
`sealed_run.py` and run the file:

```python
from langchain_runseal import RunsealSandbox

sandbox = RunsealSandbox()
result = sandbox.execute("echo hello && echo $((6 * 7))")
print(result.output)               # hello, then 42
print(sandbox.receipts[0]["id"])   # the sealed run's receipt id
```

```bash
python sealed_run.py
```

That first `execute` is your first sealed run, inside your own code. Swap
the command string for the command your workflow already runs.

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
directory. The receipts directory is the `receipts` folder inside the
sandbox's own folder, by default `<system temp dir>/langchain-runseal/<sandbox-id>/receipts`
(for example `/tmp/langchain-runseal/runseal-1a2b3c4d5e6f/receipts`),
and `sandbox.receipts_dir` returns its exact path.

Verify any receipt offline, with no account:

```
runseal verify <receipts-dir>/<receipt-id>.json
```

Share the proof: `runseal publish <receipts-dir>/<receipt-id>.json` stores the receipt in the public registry (free) and prints its proof page URL, a page anyone can open to check the run. Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

Embed the badge for a stored receipt. This one re-verifies the receipt every time it loads, and shows the date it last checked:

```
[![Receipt verified](https://runseal-x402.rambo-ops.workers.dev/badge/<receipt-id>.svg)](<proof page URL from publish>)
```

For a receipt that is not stored in the registry, use the static badge instead: https://runseal.tech/assets/badge-receipt-verified.svg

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

Hobby is $0: this package, and your first 25 runs sealed in your own workflow, on your real work, with no demo mode. Checking a receipt costs nothing and needs no account.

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

Plans: https://runseal.tech/sandbox-pricing-compared

## License

Apache-2.0. Runseal is built by Brennan Zambo.
Source: https://github.com/zambodotdev/runseal
