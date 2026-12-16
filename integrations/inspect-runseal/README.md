# inspect-runseal

A Runseal sandbox provider for [Inspect AI](https://inspect.aisi.org.uk):
Inspect AI evals with a verifiable receipt for every run.
Every command your eval's tools run executes as a sealed Runseal run and
produces a verifiable AER-1 receipt: the command, the workspace state going
in, and every file coming out, bound together and checkable offline by
anyone, free.

Docs: [eval framework adapters with a receipt for every run](https://runseal.tech/docs/framework-adapters).

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

A benchmark score is only as good as the run that produced it. In Runseal's
published [differential study](https://runseal.tech/differential-study), 4 candidates over 2 tasks (8 runs per condition) passed 4 of 8 in a
leaky pipeline and 2 of 8 in a sealed one. The entire gap was an answer-echo cheat: the leaky pipeline passed it,
the sealed pipeline failed it, because in a sealed run the candidate cannot
reach the grader or the answer key. Inspect gives you the eval framework.
This provider gives every tool call in the sample a receipt that proves
what actually ran.

## Install

```
pip install inspect-runseal
```

The install above also installs runsealtech, so the `runseal` command used below is already on your path.

From source instead:

```
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/inspect-runseal
```

Installing the package registers the sandbox type `runseal` with Inspect
through the `inspect_ai` entry point. There is nothing to import in your
task file.

## Quick start

```python
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import includes
from inspect_ai.solver import generate, use_tools
from inspect_ai.tool import bash

@task
def kernel_task():
    return Task(
        dataset=[Sample(input="Write the answer to answer.txt", target="answer.txt")],
        solver=[use_tools(bash()), generate()],
        scorer=includes(),
        sandbox="runseal",
    )
```

Set target to the text the scorer should find in the model output.

To keep the receipts when the eval ends, pass a sandbox spec with
`receipts_dir` set (as a task argument or at eval time). The verify and
share steps below read receipts from that folder. Without it, receipts are
written next to the sample workspace and removed with it:

```python
from inspect_ai.util import SandboxEnvironmentSpec
from inspect_runseal import RunsealSandboxConfig

sandbox = SandboxEnvironmentSpec(
    "runseal",
    RunsealSandboxConfig(receipts_dir="receipts"),
)
```

Run it the usual way:

```
inspect eval kernel_task.py --model openai/gpt-5
```

No API key handy? Inspect's built-in mock model runs the same path end to
end. One honest limit: the mock model answers in text and never calls the
bash tool, so a mock run executes no command in the sandbox and seals no
receipt. A receipt is written for every command a task actually executes
in the sandbox; run with any model that calls tools, or a solver that
runs a command, and every execution seals:

```
inspect eval kernel_task.py --model mockllm/model
```

## Configuration

Pass a `RunsealSandboxConfig`, or a JSON file with the same fields:

```python
from inspect_ai.util import SandboxEnvironmentSpec
from inspect_runseal import RunsealSandboxConfig

sandbox = SandboxEnvironmentSpec(
    "runseal",
    RunsealSandboxConfig(timeout=600, receipts_dir="receipts"),
)
```

Pass the spec to eval or to the task:

```python
logs = eval(kernel_task, model="openai/gpt-5", sandbox=sandbox)
```

A task can carry the same spec instead: `Task(..., sandbox=sandbox)`.

| Field | Default | Means |
| --- | --- | --- |
| `timeout` | 300 | Per-command timeout in seconds. |
| `receipts_dir` | unset | Directory that receives one JSON file per receipt, named by receipt id, kept after the eval. When unset, receipts are written next to the sample workspace and removed with it. |
| `cleanup` | true | Remove the sample workspace at sample cleanup. Receipts in an explicit `receipts_dir` are never removed. |

Or name a JSON file in the task: `sandbox=("runseal", "runseal.json")`.

## How it works

Each sample gets a staged workspace on the host. Before every command, the
workspace files are snapshotted and bound into the run as inputs; the
command runs inside the Runseal guest (PID, mount and network namespaces,
egress deny-all) through a small wrapper program; afterwards every file in
the guest workdir is collected and synced back, so files the command
created or changed persist, and files it deleted are removed. Each
execution seals an AER-1 receipt (Ed25519) over the run's code, inputs,
environment and outputs, with the command and the workspace state bound
into the inputs.

Verify any receipt offline, with no account:

```
runseal verify receipts/<receipt-id>.json
```

## Share the proof

Store a receipt in the public registry and it gets a proof page anyone can open:

```
runseal publish receipts/<receipt-id>.json
```

Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

Embed the badge for a stored receipt. This one re-verifies the receipt
every time it loads, and shows the date it last checked:

```
[![Receipt verified](https://runseal-x402.rambo-ops.workers.dev/badge/<receipt-id>.svg)](<proof page URL from publish>)
```

For a receipt that is not stored in the registry, use the static badge
instead: https://runseal.tech/assets/badge-receipt-verified.svg

For whole-benchmark evidence, Runseal also pre-registers the run set in a
signed manifest and packs the receipts into an evidence pack whose
verification fails if a task is missing, extra, or regraded. See the
`runsealtech` package and https://runseal.tech.

## Limitations, stated plainly

- The sandbox filesystem is the staged workspace. Absolute paths resolve
  against its root; file reads and writes update the staged workspace and
  are bound into the next command's receipt rather than producing
  receipts of their own.
- There is one execution user. An explicit `user` argument raises
  `SandboxUserUnsupportedError` instead of being silently ignored.
- The local runner is a namespace process sandbox, not a microVM. The
  receipt says exactly which isolation was applied, and a run whose
  namespaces are unavailable says that too.

## The Runseal family

One core, one receipt format, a package for each stack:

- [runsealtech](https://pypi.org/project/runsealtech/): the core sandbox, CLI and MCP server. Every run seals a verifiable receipt.
- [inspect-runseal](https://pypi.org/project/inspect-runseal/): the sealed sandbox provider for Inspect AI evals (this package).
- [langchain-runseal](https://pypi.org/project/langchain-runseal/): the sealed sandbox backend for LangChain Deep Agents.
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

Hobby is $0: this package, and your first 25 runs sealed in your own workflow, on your real eval suite, with no demo mode. Checking a receipt costs nothing and needs no account.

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
