# crewai-runseal

A Runseal tool for [CrewAI](https://www.crewai.com): a CrewAI code tool with a verifiable receipt for every run. Hand `RunsealCodeTool` to any agent the way you hand it any other tool; every call runs the code in the Runseal sandbox and returns the output together with a verifiable AER-1 receipt and its verification verdict.

Guide: [sandbox for CrewAI agents with receipts](https://runseal.tech/sandbox-for-crewai).

## Why

A crew's record of what its code did is normally the agent's own summary. When a customer, an auditor or a benchmark maintainer asks what actually ran, the summary is the only evidence. This tool changes what the tool call returns: the code runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into an AER-1 receipt, and the tool result carries the output, the full receipt and the offline verification verdict in one JSON string. The receipt proves which code produced the output, and anyone can check it later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install crewai-runseal
```

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/crewai-runseal
```

## Use

```python
from crewai import Agent
from crewai_runseal import RunsealCodeTool

agent = Agent(
    role="Analyst",
    goal="Run the numbers and prove they ran",
    backstory="...",
    tools=[RunsealCodeTool(receipts_dir="receipts")],
)
```

The agent calls the tool with `code` (and optionally `language`, `python` or `javascript`). The tool result is one JSON string:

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

## How it works

Each tool call is one Runseal run through `runsealtech`'s `Sandbox.run_code`: the code executes in the local runner's namespaces with egress denied, the host-side recorder seals code, inputs, environment and outputs into the receipt as the run happens, and the tool verifies the receipt before returning it, so the verdict in the result was computed at call time, not promised. A program that fails still produces an authentic receipt: the verdict attests the record, and the record states the failure.

## Limitations, stated plainly

- The local runner executes Python and JavaScript. Another language returns an error result with no receipt; nothing is sealed for a run that did not happen.
- The local runner is a namespace process sandbox, not a microVM. The receipt says exactly which isolation was applied.
- The tool runs one program per call. Multi-file work belongs in the staged-workspace packages (for example langchain-runseal) or in the runsealtech package itself.

## Pricing

The package, the receipts and verification are free, and so are storing, verifying and looking up receipts in the registry. A named collection page with daily re-verification monitoring and the verified badge are the paid layer: Starter at $12/mo, Pro at $49/mo, Eval at $299/mo.

Runseal is built by Brennan Zambo. Source: https://github.com/zambodotdev/runseal
