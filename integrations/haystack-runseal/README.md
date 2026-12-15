# haystack-runseal

A Runseal code runner component for [Haystack](https://haystack.deepset.ai): drop `RunsealCodeRunner` into any pipeline, or wrap it as a tool for an agent; every run executes in the Runseal sandbox and the component's outputs carry a verifiable AER-1 receipt and its verification verdict.

Guide: [sandbox for Haystack pipelines with receipts](https://runseal.tech/sandbox-for-haystack).

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

A pipeline's record of what its code-execution step did is normally the step's own output, taken on faith. When a customer, an auditor or a benchmark maintainer asks what actually ran, the output is the only evidence. This component changes what the step returns: the code runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into an AER-1 receipt, and the component's outputs carry the output, the full receipt and the offline verification verdict together. The receipt proves which code produced the output, and anyone can check it later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install haystack-runseal
```

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/haystack-runseal
```

## Use

Fastest first receipt, no pipeline, no model and no API key needed. The component itself is the integration point, and calling it runs the code as one sealed run:

```python
from haystack_runseal import RunsealCodeRunner

runner = RunsealCodeRunner(receipts_dir="receipts")
outputs = runner.run(code="print(6 * 7)", language="python")
print(outputs["stdout"])      # 42
print(outputs["receipt_id"])
print(outputs["verdict"])     # PASS
```

Drop the same component into a pipeline the way you add any component:

```python
from haystack import Pipeline
from haystack_runseal import RunsealCodeRunner

pipe = Pipeline()
pipe.add_component("runner", RunsealCodeRunner(receipts_dir="receipts"))
outputs = pipe.run({"runner": {"code": "print(6 * 7)", "language": "python"}})["runner"]
```

For an agent, `create_runseal_tool()` wraps the component in a Haystack `ComponentTool` named `runseal_run_code`, ready to hand to an agent's tool list. The component and the sealing need no API key, as the direct call above shows; a running agent needs its chat generator configured the usual Haystack way.

The component takes `code` (and optionally `language`, `python` or `javascript`) and returns:

```json
{
  "stdout": "42\n",
  "stderr": "",
  "exit_code": 0,
  "outcome": {"kind": "completed", "exit_code": 0, "timed_out": false},
  "receipt_id": "2719c81c-c44d-440a-b3ce-b6827d8f07d6",
  "verdict": "PASS",
  "receipt": { "...": "the full AER-1 receipt" }
}
```

With `receipts_dir` set, each receipt is also written there as JSON, one file per receipt id. Verify any receipt offline, with no account:

```bash
pip install runsealtech
runseal verify receipts/<receipt-id>.json
```

Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

## How it works

Each component run is one Runseal run through `runsealtech`'s `Sandbox.run_code`: the code executes in the local runner's namespaces with egress denied, the host-side recorder seals code, inputs, environment and outputs into the receipt as the run happens, and the component verifies the receipt before returning, so the verdict in the outputs was computed at run time, not promised. A program that fails still produces an authentic receipt: the verdict attests the record, and the record states the failure. An unsupported language raises ValueError, because no run happened and there is nothing to seal.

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

- The local runner executes Python and JavaScript. Another language raises ValueError with no receipt; nothing is sealed for a run that did not happen.
- The local runner is a namespace process sandbox, not a microVM. The receipt says exactly which isolation was applied.
- The component runs one program per call. Multi-file work belongs in the staged-workspace packages (for example langchain-runseal) or in the runsealtech package itself.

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

The CI gate is live, and the GitHub Action is free to run on any plan or none, like all Runseal verification: zambodotdev/runseal-action v2 verifies receipts and evidence packs and fails the check on any FAIL, and its seal mode (the `run` input) seals a CI run into a receipt artifact in the same job. Set as a required status check, a run that does not seal does not merge. What Pro and Eval add is the sealing allowances (5,000 runs a month on Pro, unlimited on Eval) and the monitored evidence packs the gate guards.

Watched-record trial: your project's first 25 receipts can be watched free for 72 hours from enrollment, ending at 72 hours or the 25th enrolled receipt, whichever comes first; then monitoring pauses and a paid plan resumes it. Enroll by email to rambozambo@muse.ai with the subject Runseal trial enrollment; no card.

Plans: https://runseal.tech/pricing

Runseal is built by Brennan Zambo. Source: https://github.com/zambodotdev/runseal
