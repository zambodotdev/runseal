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
agent, and offline pack verification) ships in `examples/`:

```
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
pip install runsealtech
runseal verify-pack verifier-evidence-pack.json
runseal verify <receipt-id>.json
```

`runseal publish trial-evidence-pack.json` stores every receipt in the pack in the public registry (free) and prints a proof page URL for each, so anyone can open the trial's record without the files. Sealing through the runseal CLI is a taste: your first 25 runs, sealed, in your own workflow, are free, and a license keeps the workflow sealing (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). Checking a receipt costs nothing and needs no account. The paid layer is a named collection page with daily re-verification monitoring and the verified badge for your own project (see Pricing).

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

Install only the package your stack uses. The receipts verify the same way everywhere.

## Pricing

The package, the receipts and verification are free, and so are storing, verifying and looking up receipts in the registry. The paid layer is the watched layer: Starter $12/mo (a named collection page for one project, daily re-verification monitoring of up to 25 receipts, and the verified badge), Pro $49/mo (up to 10 collection pages, monitoring of up to 500 receipts, and the monitoring history export), Eval $299/mo (a collection page per benchmark, monitoring of up to 10,000 receipts, daily evidence-pack completeness re-checks on enrolled packs, and private namespaces with deletion). Support on paid plans answers with a first response within one business day. Plans: https://runseal.tech/pricing

## License

Apache-2.0. Runseal is built by Brennan Zambo.
Source: https://github.com/zambodotdev/runseal
