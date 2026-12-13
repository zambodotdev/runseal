# autogen-runseal

A Runseal code executor for [AutoGen](https://microsoft.github.io/autogen/): an AutoGen code executor with a verifiable receipt for every run. `RunsealCodeExecutor` implements AutoGen's `CodeExecutor` protocol, so it drops into a `CodeExecutorAgent` where the Docker or local executors go, with no daemon: every code block the agent executes is a sealed Runseal run, and the executor keeps the receipt for each one.

Guide: [sandbox for AutoGen agents with receipts](https://runseal.tech/sandbox-for-autogen).

## Why

An AutoGen agent that executes model-written code normally leaves the conversation as its only record: the block the model says it ran, and the output the framework pasted back. This executor changes what execution produces. Each block runs in the Runseal guest (PID, mount and network namespaces, egress deny-all), a host-side signer the guest cannot reach seals the run into a verifiable AER-1 receipt, and the executor collects the receipts in run order. The receipt proves which code produced the output the agent acted on, and anyone can check it later, free, with no account.

Runseal's published [differential study](https://runseal.tech/differential-study) shows why the record matters: the same 8 candidates passed 4 of 8 in a leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one answer-echo cheat.

## Install

```bash
pip install autogen-runseal
```

From source instead:

```bash
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/autogen-runseal
```

## Use

```python
from autogen_agentchat.agents import CodeExecutorAgent
from autogen_runseal import RunsealCodeExecutor

executor = RunsealCodeExecutor(receipts_dir="receipts")
agent = CodeExecutorAgent(
    name="executor",
    code_executor=executor,
    model_client=my_model_client,
    supported_languages=["python"],
)

# After any run:
for receipt_id, verified in executor.verify_all():
    print(receipt_id, verified)
```

Each block is one run and one receipt. Outputs are concatenated in block order; the result's exit code is the first non-zero block's. With `receipts_dir` set, each receipt is also written there as JSON. Verify any receipt offline, with no account:

```bash
pip install runsealtech
runseal verify receipts/<receipt-id>.json
```

## How it works

The executor calls `runsealtech`'s `Sandbox.run_code` once per block: the code executes in the local runner's namespaces with egress denied, and the host-side recorder seals code, inputs, environment and outputs into the receipt as the run happens. A block whose program fails still produces an authentic receipt: the receipt attests the record, and the record states the failure and its exit code.

## Limitations, stated plainly

- The local runner executes Python and JavaScript blocks. A block in another language (including `sh`) is not run: the executor returns exit code 1 with a message saying so, and mints no receipt for it. Nothing is sealed for a run that did not happen. Set `supported_languages=["python"]` on the agent so the model is only asked for blocks the executor can run.
- The local runner is a namespace process sandbox, not a microVM, and needs no Docker daemon. The receipt says exactly which isolation was applied.
- Blocks run independently, one sealed run each; they do not share a filesystem or process state the way a long-lived container session would. Work that needs a shared staged workspace belongs in the runsealtech package itself.

## Pricing

The package, the receipts and verification are free, and so are storing, verifying and looking up receipts in the registry. A named collection page with daily re-verification monitoring and the verified badge are the paid layer: Starter at $12/mo, Pro at $49/mo, Eval at $299/mo.

Runseal is built by Brennan Zambo. Source: https://github.com/zambodotdev/runseal
