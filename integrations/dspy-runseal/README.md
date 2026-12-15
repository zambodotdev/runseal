# dspy-runseal

A Runseal code interpreter for [DSPy](https://dspy.ai): a drop-in `PythonInterpreter` whose every execution is one sealed Runseal run. Hand `RunsealPythonInterpreter` to any DSPy module that takes an interpreter; every program it executes runs in the Runseal sandbox and comes back with a verifiable AER-1 receipt and its verification verdict. A `dspy.Tool` factory is included for ReAct-style agents.

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

A DSPy program that reasons over code produces values the rest of the program trusts: a computed answer, a scored candidate, a filtered table. The record of which code produced those values is normally nothing at all, just the interpreter's return value in memory. When a customer, an auditor or a benchmark maintainer asks what actually ran, there is nothing to show. This interpreter changes what sits under the program: the code runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into an AER-1 receipt, and the receipt is kept on the interpreter, so the exact code behind any value can be checked later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install dspy-runseal
```

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/dspy-runseal
```

## Use

Fastest first receipt, no language model and no API key needed. The interpreter itself is the integration point, and calling `execute` runs the code as one sealed run:

```python
from dspy_runseal import RunsealPythonInterpreter

interpreter = RunsealPythonInterpreter(receipts_dir="receipts")
result = interpreter.execute(
    "import json\n"
    "v = json.load(open('inputs.json'))\n"
    "print('total:', v['a'] + v['b'])\n",
    variables={"a": 19, "b": 23},
)
print(result)                          # total: 42
print(interpreter.last_receipt["id"])  # the sealed run's receipt
```

Hand the same interpreter to a DSPy module the way you hand it any interpreter:

```python
import dspy
from dspy_runseal import RunsealPythonInterpreter

interpreter = RunsealPythonInterpreter(receipts_dir="receipts")
program = dspy.CodeAct("question -> answer", tools=[], interpreter=interpreter)
```

That snippet only wires the interpreter up. Running the program needs a language model configured the usual DSPy way, with its own API key. The interpreter and the sealing need no key, as the direct call above shows.

The mapping between the interpreter surface and a sealed run is exact, and it is stated here rather than hidden:

- `variables` are passed as the run's recorded inputs. The guest program reads them from `inputs.json` in its working directory, the stable inputs channel every Runseal run gets. Values must be JSON values, because they are recorded in the receipt.
- The program's printed output is its result: `execute` returns the run's stdout, trailing newline stripped, as a string.
- A program that fails still seals an authentic receipt, and `execute` then raises `CodeInterpreterError` with the run's stderr, the way the stock interpreter raises on a failed program. The receipt is on `interpreter.receipts` either way.

Every receipt is appended to `interpreter.receipts`; with `receipts_dir` set, each is also written there as JSON, one file per receipt id. Verify any receipt offline, with no account:

```bash
pip install runsealtech
runseal verify receipts/<receipt-id>.json
```

For agents that call tools instead of an interpreter, `create_tool()` returns a `dspy.Tool` named `runseal_run_code` whose result is one JSON string carrying the run's stdout, stderr, exit code, the receipt id, the full receipt and the verdict.

Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

## How it works

Each `execute` call is one Runseal run through `runsealtech`'s `Sandbox.run_code`: the code executes in the local runner's namespaces with egress denied, the host-side recorder seals code, inputs, environment and outputs into the receipt as the run happens, and the interpreter keeps the receipt on the instance, so the verdict anyone computes later covers exactly the run the program consumed. A program that fails still produces an authentic receipt: the verdict attests the record, and the record states the failure.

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

- The interpreter surface is Python, like DSPy's own interpreter. The `run_code` function and the tool also execute JavaScript.
- The local runner is a namespace process sandbox, not a microVM. The receipt says exactly which isolation was applied.
- A sealed run is a process, not an expression evaluator: the last expression's value is not returned. Print the result; that is what `execute` returns and what the receipt records.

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
