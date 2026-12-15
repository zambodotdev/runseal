# llamaindex-runseal

A Runseal tool for [LlamaIndex](https://www.llamaindex.ai): a LlamaIndex code tool with a verifiable receipt for every run. Hand `RunsealCodeTool` to any agent the way you hand it any other tool; every call runs the code in the Runseal sandbox and returns the output together with a verifiable AER-1 receipt and its verification verdict.

Guide: [sandbox for LlamaIndex agents with receipts](https://runseal.tech/sandbox-for-llamaindex).

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

An agent's record of what its code did is normally the agent's own summary. When a customer, an auditor or a benchmark maintainer asks what actually ran, the summary is the only evidence. This tool changes what the tool call returns: the code runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into an AER-1 receipt, and the tool result carries the output, the full receipt and the offline verification verdict in one JSON string. The receipt proves which code produced the output, and anyone can check it later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install llamaindex-runseal
```

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/llamaindex-runseal
```

## Use

Fastest first receipt, no agent, no model and no API key needed. The
tool itself is the integration point, and calling it runs the code
as one sealed run:

```python
import json

from llamaindex_runseal import RunsealCodeTool

tool = RunsealCodeTool(receipts_dir="receipts")
result = json.loads(tool.call(code="print(6 * 7)", language="python"))
print(result["stdout"])      # 42
print(result["receipt_id"])
print(result["verdict"])     # PASS
```

Hand the same tool to an agent the way you hand it any other tool:

```python
from llamaindex_runseal import RunsealCodeTool

tools = [RunsealCodeTool(receipts_dir="receipts")]
# pass `tools` to your LlamaIndex agent (a FunctionAgent, a
# ReActAgent or an AgentWorkflow) in the tools list it already
# accepts, next to the tools it has today
```

That snippet only wires the tool up. For the agent to call it you
also need the agent run itself, and a running agent needs an LLM,
which is a LlamaIndex prerequisite with its own API key (for
example OPENAI_API_KEY). The tool and the sealing need no key, as
the direct call above shows.

## How it works

Each tool call is one Runseal run through `runsealtech`'s `Sandbox.run_code`: the code executes in the local runner's namespaces with egress denied, the host-side recorder seals code, inputs, environment and outputs into the receipt as the run happens, and the tool verifies the receipt before returning it, so the verdict in the result was computed at call time, not promised. A program that fails still produces an authentic receipt: the verdict attests the record, and the record states the failure.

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

- The local runner executes Python and JavaScript. Another language returns an error result with no receipt; nothing is sealed for a run that did not happen.
- The local runner is a namespace process sandbox, not a microVM. The receipt says exactly which isolation was applied.
- The tool runs one program per call. Multi-file work belongs in the staged-workspace packages (for example langchain-runseal) or in the runsealtech package itself.

## CI gate

The Runseal CI gate is live: the v2 GitHub Action runs verify-pack with tally on an evidence pack and fails the check on any FAIL receipt. Set it as a required status check and a failing pack blocks the merge.

## Pricing

Free sealing is a taste, not the solved problem: your first 25 sealed runs per install (per RUNSEAL_HOME) are free, in your own workflow, and run 26 needs a license token. Verification is free and unlimited on every plan and on no plan, because a receipt is only worth anything if the person you hand it to can check it with no account. Storing, verifying and looking up receipts in the public registry are free too, and proof pages carry no charge.

Run 26 is the wall: sealing stops there until a license is installed, and getting one takes four steps:

1. Pay for the plan: Starter https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL, Pro https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W, Eval https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4 (Pro annual is $490 pay once: https://www.paypal.com/ncp/payment/P9N6VEX8KR43L).
2. Claim your license on the claim page: https://runseal.tech/claim. Enter your plan, the email you paid with, the amount, and the transaction ID on your PayPal receipt, and the license file downloads in the same visit. If the claim page cannot complete your claim, email rambozambo@muse.ai with your plan name and your PayPal receipt and support completes it.
3. Save the downloaded file as license.json.
4. Run `runseal activate license.json`. The very next run seals.

The paid layer is the record that stays proven over time: a named collection page with daily re-verification monitoring and the verified badge. Starter at $12/mo (500 sealed runs a month under a license, monitoring of up to 25 receipts, one collection page), Pro at $49/mo (5,000 sealed runs a month, monitoring of up to 500 receipts, up to 10 collection pages, and the monitoring history export), Eval at $299/mo (unlimited sealed runs under a license, monitoring of up to 10,000 receipts, a collection page per benchmark, daily evidence-pack completeness re-checks, and private namespaces). Bulk verification through the API is capped per call by plan: 10 on the free taste, 25 on Starter, 500 on Pro, 10,000 on Eval.

Watched-record trial: your project's first 25 receipts can be watched free for 72 hours from enrollment, ending at 72 hours or the 25th enrolled receipt, whichever comes first; then monitoring pauses and a paid plan resumes it. Enroll by email to rambozambo@muse.ai with the subject Runseal trial enrollment; no card.

Runseal is built by Brennan Zambo. Source: https://github.com/zambodotdev/runseal
