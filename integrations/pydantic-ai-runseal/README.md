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

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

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

The install above also installs runsealtech, so the `runseal` command used below is already on your path.

From source instead:

```
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/pydantic-ai-runseal
```

That installs the workspace backend, pydantic-ai-slim and
runsealtech. Provider packages are not included: if your agent uses
a model provider, install that provider's extra as well, for
example `pip install "pydantic-ai-slim[anthropic]"` (or this
package's own extra, `pip install "pydantic-ai-runseal[anthropic]"`,
which pulls in the same provider package), and set the provider's
API key in the environment. The backend itself, and the quick start
below, need no key and no provider package.

## Quick start

Start with the backend on its own: the direct run below is a complete
first sealed run, with no agent and no model. Pass the backend a path
to a directory that exists. A leading "~" is expanded to your home
directory before use.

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

Save that as `sealed_backend.py`, point the workspace at your own
project folder, and run it:

```bash
python sealed_backend.py
```

That run is your first sealed run, inside your own workspace.

Then wire the capability into your agent, the shape Pydantic AI ships
workspaces in:

```python
from pydantic_ai import Agent
from pydantic_ai_runseal import RunsealWorkspace

agent = Agent(
    "anthropic:claude-opus-5-5",
    capabilities=[RunsealWorkspace("~/project", receipts_dir="receipts")],
)
```

Run the agent the way you run any Pydantic AI agent, with your model's
API key set. The first workspace command it executes seals a receipt
into `receipts/`.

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
runseal verify receipts/<receipt-id>.json
```

Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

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

Plans: https://runseal.tech/pricing

## License

Apache-2.0. Runseal is built by Brennan Zambo.
Source: https://github.com/zambodotdev/runseal
