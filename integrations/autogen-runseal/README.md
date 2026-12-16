# autogen-runseal

A Runseal code executor for [AutoGen](https://microsoft.github.io/autogen/): an AutoGen code executor with a verifiable receipt for every run. `RunsealCodeExecutor` implements AutoGen's `CodeExecutor` protocol, so it drops into a `CodeExecutorAgent` where the Docker or local executors go, with no daemon: every code block the agent executes is a sealed Runseal run, and the executor keeps the receipt for each one.

Guide: [sandbox for AutoGen agents with receipts](https://runseal.tech/sandbox-for-autogen).

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

An AutoGen agent that executes model-written code normally leaves the conversation as its only record: the block the model says it ran, and the output the framework pasted back. This executor changes what execution produces. Each block runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into a verifiable AER-1 receipt, and the executor collects the receipts in run order. The receipt proves which code produced the output the agent acted on, and anyone can check it later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install autogen-runseal
```

The install above also installs runsealtech, so the `runseal` command used below is already on your path.

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/autogen-runseal
```

That installs the executor, AutoGen core and runsealtech. The agent
classes used below live in separate AutoGen packages; pull them in
through this package's agent extra before using the agent example:

```bash
pip install "autogen-runseal[agent]"
```

The extra installs autogen-agentchat and autogen-ext; installing
those two packages directly works too. The executor alone, driven
with autogen_core CodeBlock objects, needs neither.

## Use

```python
import asyncio
from autogen_agentchat.agents import CodeExecutorAgent
from autogen_agentchat.messages import TextMessage
from autogen_core import CancellationToken
from autogen_runseal import RunsealCodeExecutor

executor = RunsealCodeExecutor(receipts_dir="receipts")
agent = CodeExecutorAgent(
    name="executor",
    code_executor=executor,
    model_client=my_model_client,  # the model client your app already uses
    supported_languages=["python"],
)

async def main():
    response = await agent.on_messages(
        [TextMessage(content="Run the test suite and report what fails.", source="user")],
        CancellationToken(),
    )
    print(response.chat_message.content)
    # Every code block the agent executed in that run sealed a receipt:
    for receipt_id, verified in executor.verify_all():
        print(receipt_id, verified)

asyncio.run(main())
```

Save it with your app's model client in place and run the file. The first
code block the agent executes is your first sealed run.

Each block is one run and one receipt. Outputs are concatenated in block order; the result's exit code is the first non-zero block's. With `receipts_dir` set, each receipt is also written there as JSON. Verify any receipt offline, with no account:

```bash
runseal verify receipts/<receipt-id>.json
```

Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

## How it works

The executor calls `runsealtech`'s `Sandbox.run_code` once per block: the code executes in the local runner's namespaces with egress denied, and the host-side recorder seals code, inputs, environment and outputs into the receipt as the run happens. A block whose program fails still produces an authentic receipt: the receipt attests the record, and the record states the failure and its exit code.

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

- The local runner executes Python and JavaScript blocks. A block in another language (including `sh`) is not run: the executor returns exit code 1 with a message saying so, and mints no receipt for it. Nothing is sealed for a run that did not happen. Set `supported_languages=["python"]` on the agent so the model is only asked for blocks the executor can run.
- The local runner is a namespace process sandbox, not a microVM, and needs no Docker daemon. The receipt says exactly which isolation was applied.
- Blocks run independently, one sealed run each; they do not share a filesystem or process state the way a long-lived container session would. Work that needs a shared staged workspace belongs in the runsealtech package itself.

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

Runseal is built by Brennan Zambo. Source: https://github.com/zambodotdev/runseal
