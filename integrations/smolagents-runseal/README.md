# smolagents-runseal

A Runseal Python executor for [smolagents](https://github.com/huggingface/smolagents): a smolagents code executor with a verifiable receipt for every run. `RunsealPythonExecutor` implements smolagents' `PythonExecutor` protocol, so it drops into a `CodeAgent` where the local or remote executors go: every code action the agent executes is a sealed Runseal run, and the executor keeps the receipt for each one.

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

A smolagents CodeAgent that executes model-written code normally leaves the conversation as its only record: the code block the model says it ran, and the output the framework pasted back. This executor changes what execution produces. Each code action runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into a verifiable AER-1 receipt, and the executor collects the receipts in run order. The receipt proves which code produced the output the agent acted on, and anyone can check it later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install smolagents-runseal
```

The install above also installs runsealtech, so the `runseal` command used below is already on your path.

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/smolagents-runseal
```

## Use

Fastest first receipt, no model and no API key needed. The executor
itself is the integration point, and calling it runs one code action
as one sealed run:

```python
from smolagents_runseal import RunsealPythonExecutor

executor = RunsealPythonExecutor(receipts_dir="receipts")
result = executor("print('hello logs')\n6 * 7")
print(result.output)   # 42
print(result.logs)     # hello logs

for receipt_id, verified in executor.verify_all():
    print(receipt_id, verified)
```

With a CodeAgent, pass the same executor in. A real model is a
smolagents prerequisite and needs that provider's key (for example a
Hugging Face token for InferenceClientModel); the executor and the
sealing need no key:

```python
from smolagents import CodeAgent
from smolagents_runseal import RunsealPythonExecutor

executor = RunsealPythonExecutor(receipts_dir="receipts")
agent = CodeAgent(
    tools=[],  # or the tools your agent already uses
    model=my_model,  # the model your app already uses
    executor=executor,
)

answer = agent.run("Add 20 and 22 for me.")

# Every code action in that run sealed a receipt:
for receipt_id, verified in executor.verify_all():
    print(receipt_id, verified)
```

Save it as `sealed_agent.py` with your model in place and run it:

```bash
python sealed_agent.py
```

The first code action the agent executes is your first sealed run. Swap
the task string for the task your workflow already gives the agent.

Each code action is one run and one receipt. The executor returns a standard smolagents `CodeOutput`: `output` is the value of the action's last expression (or the value passed to `final_answer(...)`, with `is_final_answer` set), and `logs` is everything the action printed. A failing action still seals a receipt and then raises smolagents' `InterpreterError`, so the agent reports it the usual way. With `receipts_dir` set, each receipt is also written there as JSON. Verify any receipt offline, with no account:

```bash
runseal verify receipts/<receipt-id>.json
```

Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

## How it works

The executor calls `runsealtech`'s `Sandbox.run_code` once per code action. The run's program is a fixed harness, and the action itself travels in the run's inputs, together with the tool definitions and the carried variables, so the receipt shows exactly which action produced the output. `send_tools` and `send_variables` execute nothing: tool definitions are rebuilt from source with smolagents' own `get_tools_definition_code` (the route smolagents' remote executors take) and folded into each sealed run, and variables are carried in as data. The `final_answer` tool is defined by the harness itself: calling it ends the action inside the guest, and the executor returns the answer with `is_final_answer` set.

Because a Runseal run is stateless, the harness writes the action's variables back after each step and the executor carries the JSON safe ones into the next run. An action whose program fails still produces an authentic receipt: the receipt attests the record, and the record states the failure.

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

- Python only. smolagents code actions are Python, and this executor runs Python actions only.
- The local runner is a subprocess sandbox with namespaces (PID, mount and network namespaces, egress deny-all), NOT Firecracker and not a microVM. The receipt says exactly which isolation was applied.
- The guest has the CPython standard library only. It never sees the host's packages or the host interpreter's environment: an import the guest cannot provide, including `smolagents` itself, fails inside the sealed run and surfaces as an error. Nothing ever falls back to executing on the host.
- Imports follow the local executor's rule: an action may import only the authorized imports (smolagents' base modules plus anything passed as `additional_authorized_imports`). An unauthorized import is refused before anything runs, and no receipt is minted for a run that did not happen.
- Only JSON safe values cross the run boundary. Variables of other types are refused at `send_variables` time, and of the variables an action sets, only the JSON safe ones persist to the next step: functions, classes and modules live for one action only.
- Tools run inside the guest, rebuilt from their source. A tool that needs host objects, network access or third party packages will fail inside the run, plainly. Managed agents are not supported by this executor and are refused at `send_tools` time.
- Actions run independently, one sealed run each; they do not share a filesystem or a live process the way a persistent kernel session would. Work that needs a shared staged workspace belongs in the runsealtech package itself.

## The Runseal family

- **runsealtech** (core): the receipt-native sandbox itself. Every run returns a verifiable AER-1 receipt, checkable offline by anyone, free, with no account. Every package below is a thin adapter over it.
- **inspect-runseal**: a Runseal sandbox provider for Inspect AI, so eval tool commands run sealed and return a verifiable receipt for every run.
- **langchain-runseal**: a Runseal sandbox backend for LangChain Deep Agents and a sandbox provider for Deep Agents Code, with a verifiable receipt for every command.
- **harbor-runseal**: a Runseal environment provider for Harbor, so every command a trial executes, agent, setup and verifier alike, runs sealed with a verifiable receipt.
- **openai-agents-runseal**: a Runseal sandbox provider for the OpenAI Agents SDK, so every session exec runs sealed and returns a verifiable receipt.
- **crewai-runseal**: a CrewAI tool that runs code through Runseal, returning the output together with a verifiable receipt and its verdict on every call.
- **autogen-runseal**: an AutoGen code executor backed by Runseal, so every code block an AutoGen agent executes is a sealed run with a verifiable receipt.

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
