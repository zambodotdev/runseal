# harbor-runseal

A Runseal environment provider for [Harbor](https://github.com/laude-institute/harbor),
the harness behind Terminal-Bench, SWE-bench, tau3-bench and OSWorld:
Harbor trials with a verifiable receipt for every run. Every command a
trial executes (agent commands, setup, artifact collection, the
verifier's own commands) runs as a sealed Runseal run and produces a
verifiable AER-1 receipt. The verifier phase is graded under a
pre-registered manifest, and the trial ends with offline-verifiable
evidence packs.

Docs: [eval framework adapters with a receipt for every run](https://runseal.tech/docs/framework-adapters).

**The deal, plainly:** sealing is a taste. Your first 25 runs seal in your own workflow; run 26 stops until a license is installed. Plans: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000), Eval $299/mo (unlimited). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll. Checking a receipt costs nothing and needs no account.

## Why

A leaderboard number is only as good as the run record behind it, and
the run record is exactly what gets disputed. Runseal's published
[differential study](https://runseal.tech/differential-study) shows
why the record matters: 4 candidates over 2 tasks (8 runs per condition) passed 4 of 8 in a
leaky pipeline and 2 of 8 in a sealed one, and the whole gap was one
answer-echo cheat. Harbor gives you the harness. This environment
gives every trial a record nobody has to take on faith: each command
sealed as it ran, the tests committed before the verifier run
executed, the grade applied host-side by a pre-registered grader,
and the whole set checkable offline by anyone, free.

## Install

```
pip install harbor-runseal
```

The install above also installs runsealtech, so the `runseal` command used below is already on your path.

From source instead:

```
pip install git+https://github.com/zambodotdev/runseal#subdirectory=integrations/harbor-runseal
```

Requires Python 3.12+ and Harbor 0.28+ (the version this release is
tested against).

## Quick start

Harbor selects the environment by import path; there is no registry
to join and no account to create:

```
harbor run --path my-task --agent oracle \
    --environment-import-path harbor_runseal:RunsealEnvironment
```

Or in a trial or job config:

```python
environment = {
    "import_path": "harbor_runseal:RunsealEnvironment",
    "kwargs": {"receipts_dir": "runseal-evidence"},
}
```

A complete, runnable sample (a terminal-bench-style task, the oracle
agent, and offline pack verification) ships in the repository, under
`examples/`. The pip install above does not include it, so run it from a
repository checkout:

```bash
git clone https://github.com/zambodotdev/runseal
cd runseal/integrations/harbor-runseal
python examples/run_sample_trial.py
```

## What a trial produces

Everything lands in the receipts directory (default:
`<trial artifacts>/runseal/`):

| File | What it is |
| --- | --- |
| `<receipt-id>.json` | One AER-1 receipt per executed command. |
| `trial-evidence-pack.json` | An evidence pack over every receipt of the trial. |
| `verifier-manifest.json` | The pre-registered manifest for the verifier phase. |
| `verifier-evidence-pack.json` | An evidence pack over the verifier run alone; verification fails if that run is missing, extra, or regraded. |
| `trial-record.json` | Trial identity, receipt ids, and the verifier checkpoint (including whether the tests the verifier executed match the tests the task defined at trial start). |

Verify any of it offline, with no account:

```
runseal verify-pack verifier-evidence-pack.json
runseal verify <receipt-id>.json
```

`runseal publish trial-evidence-pack.json` stores every receipt in the pack in the public registry (free) and prints a proof page URL for each, so anyone can open the trial's record without the files. Sealing is a taste: your first 25 runs seal in your own workflow, run 26 stops until a license is installed, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. See Pricing for the claim steps and what each plan adds at working scale.

## How it works

The environment is a staged workspace on the host that mirrors the
container layout Harbor tasks assume (the staged root is the
container's "/"). Before every command, the workspace files are
snapshotted and bound into the run as inputs; the command runs
inside the Runseal guest (PID, mount and network namespaces, egress
deny-all) through a small wrapper program; afterwards every file in
the guest workdir is collected and synced back, so the workspace
persists across commands exactly as a container's filesystem would.
Harbor's absolute layout paths (/tests, /logs, /solution, the task
workdir) are rewritten to the staged tree by the wrapper, and the
wrapper is the code every receipt commits to, so the transformation
is itself inside the evidence.

The verifier phase is recognised when Harbor executes the task's
test script. Before that run executes, the environment builds the
run's exact spec (wrapper code plus the full workspace snapshot,
tests included), commits it as the single task of a run manifest,
anchors the manifest in the local transparency log, and registers
the reward reader below as the manifest's grader. The run then
executes as a sealed eval, and the grader runs host-side, after the
guest has exited, reading the reward file the task's tests wrote.
Swapping the tests, editing the submission, or regrading after the
fact breaks the verifier pack's verification.

## Configuration

Passed as environment kwargs (`--ek key=value` or the config's
`kwargs`):

| Field | Default | Means |
| --- | --- | --- |
| `timeout` | 300 | Default per-command timeout in seconds. |
| `receipts_dir` | `<trial artifacts>/runseal` | Where receipts, manifests and packs are written. |
| `cleanup` | true | Remove the staged workspace when the trial stops and deletes. Receipts in the receipts directory are never removed. |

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

- The runner is a namespace process sandbox, not a container and
  not a microVM. The task's Dockerfile is not built; files in the
  task's `environment/` directory are staged into the workdir
  instead. A task that needs its image's installed system state,
  running services, or GPUs is not a fit for this environment
  today.
- Egress is deny-all by construction. Tasks whose agent phase needs
  internet access cannot run here; that is the sealed-eval shape
  this provider exists for, and Harbor rejects such tasks for this
  environment rather than silently weakening the policy.
- There is one execution user. The user Harbor asks for is
  recorded in each receipt's inputs; it is not enforced as a
  separate account inside the guest.
- The workspace is snapshotted per command, so very large
  workspaces pay a snapshot cost per command, and output files
  above the runner's caps are recorded by hash, not copied back.
- Absolute layout paths are rewritten to the staged tree by the
  wrapper program the receipts commit: on the command line, and
  inside script files at staging time (the guest root is read-only
  and has no /tests or /logs of its own). The guest's /etc is
  scrubbed, so /etc/alternatives symlinks (awk is the common case)
  do not resolve inside a run; scripts should call real binaries
  or shell builtins.

## The Runseal family

One core, one receipt format, a package for each stack:

- [runsealtech](https://pypi.org/project/runsealtech/): the core sandbox, CLI and MCP server. Every run seals a verifiable receipt.
- [inspect-runseal](https://pypi.org/project/inspect-runseal/): the sealed sandbox provider for Inspect AI evals.
- [langchain-runseal](https://pypi.org/project/langchain-runseal/): the sealed sandbox backend for LangChain Deep Agents.
- [harbor-runseal](https://pypi.org/project/harbor-runseal/): the sealed environment for Harbor trials and verifier runs (this package).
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

Hobby is $0: this package, and your first 25 runs sealed in your own workflow, on your real trials, with no demo mode. Checking a receipt costs nothing and needs no account.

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

Watched-record trial: your project's first 25 receipts can be watched free for 72 hours from enrollment, ending at 72 hours or the 25th enrolled receipt, whichever comes first; then monitoring pauses and a paid plan resumes it. Enroll by email to rambozambo@muse.ai with the subject Runseal trial enrollment, or with the enrollment form on the home and pricing pages; no card.

Plans: https://runseal.tech/pricing

## License

Apache-2.0. Runseal is built by Brennan Zambo.
Source: https://github.com/zambodotdev/runseal
