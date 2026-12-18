# Runseal

**Every run. Sealed.**

Runseal is verifiable eval proof for AI agent runs: it runs agent code in a sandbox on your own machine and seals every run into a verifiable receipt (an AER-1 receipt) that anyone can re-check offline. It is built for eval teams, benchmark maintainers, agencies, and anyone who has to prove what an agent ran to a client, an auditor, or a leaderboard.

**The deal, plainly:**

- Free taste: your first 25 runs are sealed in your own workflow, on your real suite. Checking a receipt costs nothing and needs no account.
- The wall: run 26 stops until a license is installed.
- Paid: Starter $12/mo (500 sealed runs a month), Pro $49/mo (5,000 sealed runs a month), Eval $299/mo (unlimited sealed runs). Paid plans add the watched record: a named collection page where your receipts are re-verified every day, dated from the day you enroll, and the record cannot be backdated.
- Getting a license takes four steps: pay for the plan on the pricing page https://runseal.tech/sandbox-pricing-compared (Starter $12/mo, Pro $49/mo, Pro annual $490 pay once, Eval $299/mo), claim your license on the claim page https://runseal.tech/claim in the same visit (enter your plan, the email you paid with, the amount, and the transaction ID on your PayPal receipt; the license file downloads there), save the file as license.json, and run `runseal activate license.json`. If the claim page cannot complete your claim, email rambozambo@muse.ai with your plan name and your PayPal receipt and support completes it.
- Watched-record trial: your project's first 25 receipts can be watched free for 72 hours from enrollment, ending at 72 hours or the 25th enrolled receipt, whichever comes first; then monitoring pauses and a paid plan resumes it. Enroll by email to rambozambo@muse.ai with the subject Runseal trial enrollment, or with the enrollment form on the home and pricing pages; no card.
- Proof: the differential study (leaky pipeline 4 of 8 cheat runs passed, sealed pipeline 2 of 8, 16 verifiable receipts) at https://runseal.tech/differential-study and the public wall of sealed runs at https://runseal.tech/wall

**First run:**

```bash
pip install runsealtech
```

Create `job.py` (any Python program, for example `print("job ran")`), then:

```bash
python3 -m runseal run job.py --out receipt.json
python3 -m runseal verify receipt.json
```

Verify prints VERDICT: PASS. The same check runs in the browser at https://runseal.tech/verify.

Site: https://runseal.tech | Source:
https://github.com/zambodotdev/runseal | PyPI: runsealtech

No install needed to see it work: the demo on
https://runseal.tech seals a run in your browser the moment
the page loads, and the playground at
https://runseal.tech/playground mints and checks receipts the
same way.

## How it works

Runseal is an AI agent sandbox with a verifiable receipt on every
run. Run candidate code and an outside grader locally; every run
comes back sealed, and the receipts bundle into evidence packs
anyone can check offline.

Runseal is a local runner for AI agent code (Python and JavaScript).
It is a Python sandbox for running untrusted LLM code: the run
executes inside PID, mount and network namespaces with resource
limits, and the guest cannot reach the signer.
Every run is sealed into an AER-1 receipt: the code, the inputs, the
environment and the outputs, hashed and signed with Ed25519 by a
host-side signer the guest cannot reach, and anchored in a hash
chained transparency log. That seal is cryptographic proof of execution.
The grader runs host-side, after the candidate's process is gone.
Verification is offline and free.

The differential study is also deposited as a citable dataset
with its receipts and evidence packs:
https://doi.org/10.5281/zenodo.25104540

## Free and paid

The taste: your first 25 runs, sealed, in your own workflow, on your real suite. Paid plans keep the runs sealing past the taste (Starter 500 sealed runs a month, Pro 5,000, Eval unlimited). What stays free: the package, offline verification, evidence packs, and storing and looking up receipts in the public registry (a stored receipt gets a proof page anyone can open). Verification is free on every plan and none. Paid plans buy the watched layer on the runs you seal yourself: a named collection page with daily re-verification monitoring and the verified badge for your own project, plus support with a first response within one business day (Starter $12/mo, Pro $49/mo, Eval $299/mo): https://runseal.tech/sandbox-pricing-compared
The watched record has a trial: 72 hours from enrollment, your first project and its first 25 receipts re-verified daily, no card, ending at 72 hours or when the 25th receipt is enrolled, whichever comes first: https://runseal.tech/sandbox-pricing-compared#plan-trial
For eval work, the receipts, the evidence packs and the watched record together form a sandbox with an audit trail for agent evals: every claim in the trail can be re-checked offline by whoever holds the record. And when someone asks how do I prove what my agent ran, the answer is the receipt: it was sealed at run time, and runseal verify re-checks it on any machine.

## Install

```bash
pip install runsealtech
```

The PyPI distribution is named `runsealtech`; the import name is
`runseal` (plain `runseal` on PyPI is a different person's package).
Python 3.10 or later, Linux, zero dependencies.

## The 60-second sealed eval

```bash
runseal init --example cheat-check
```

This scaffolds and runs two sealed evals against one host-side
grader: an honest candidate, and a cheating candidate that forges a
perfect results file and hunts for the grader. The honest run's
grader passes it. The cheat's grader fails it, because the grader
ran after the cheat's process was gone and checked the answer
itself. Both receipts verify offline:

```bash
runseal verify cheat-check/honest-receipt.json   # VERDICT: PASS
runseal verify cheat-check/cheat-receipt.json    # VERDICT: PASS (authentic receipt; the grade sealed inside it is FAIL)
```

The direct form, for your own candidate and grader. Create both
files first. `candidate.py` is the program being graded:

```python
# candidate.py
print("47")
```

`grade.py` is its grader. The grader runs host-side, after the
candidate exits, in a directory that holds `guest_result.json`
(the candidate's exit code, stdout and stderr):

```python
# grade.py
import json, sys
with open("guest_result.json") as f:
    result = json.load(f)
sys.exit(0 if "47" in result["stdout"] else 1)
```

Then run the sealed eval:

```bash
runseal run candidate.py --grader grade.py --out receipt.json
runseal verify receipt.json        # VERDICT: PASS
runseal replay receipt.json        # REPLAY: MATCH
```

For `run` with no grader, the CLI exits with the guest program's own exit code,
passed through unchanged. With `--grader`, the CLI exits with the grader's exit code, because the grader's verdict is the result of a sealed eval; the guest's code stays in the receipt. `verify` exits 0 on PASS and 1 on FAIL.

A grade can also be recomputed later, without re-running anything: `runseal regrade receipt.json --grader grade.py` runs a grader host-side against the outputs sealed in the receipt (the same guest_result.json and outputs/ the original grader saw) and prints whether the recomputed grade matches the sealed one (`REGRADE: MATCH`). Point it at an evidence pack and it re-grades every receipt inside. That is how an independent grader re-scores a run long after it finished, or a second grader checks the first.

For SWE-bench style evals, the template at https://runseal.tech/template-swe-bench runs the candidate's patch in one sandbox and the grader in its own, so the score comes back under a verifiable receipt from a grader the candidate never shared a sandbox with.

## Evidence packs and completeness

One receipt proves one run. An evidence pack bundles receipts with
the transparency chain segment that proves them:

```bash
runseal evidence-pack receipt-a.json receipt-b.json --out pack.json
runseal verify-pack pack.json      # VERDICT: PASS
```

A hand-picked pack proves only its contents. For completeness,
pre-register the run before anything executes, then pack against
the signed head of the log. The tasks file is a JSON list of tasks; each task is an object with `code` (source text) or `code_file` (a path), plus optional `inputs`, `id`, `language` and `agent` fields:

```json
[{"code_file": "task.py"}]
```

One condition: `--all` requires the pack to cover the whole transparency log, so this flow assumes a fresh log. If you ran the cheat-check example above in the same home, its runs are already in the log and the pack step will refuse, naming the missing indices. Run this flow with a fresh `RUNSEAL_HOME`, or pass every receipt in the log to `evidence-pack` instead of one receipt with `--all`.

If a task reads `inputs.json`, register the inputs in the tasks file (an `inputs` object on the task) or pass matching inputs with `--inputs` on the run. A run whose inputs differ from the pre-registered ones still seals, but it does not count toward manifest coverage; a task that expects inputs and gets none fails inside the sandbox, and that failure is what its receipt seals. `verify-pack` proves coverage and integrity, not that the grade passed. The grades themselves are a read, not a script: `--tally` prints them per receipt.

Tasks are numbered from 0 in list order: the first task in the file runs as `--task 0`, the second as `--task 1`, and so on.

```bash
runseal manifest create --tasks tasks.json --grader grader.py --out manifest.json
runseal run task.py --manifest manifest.json --task 0 --grader grader.py --out r0.json
runseal evidence-pack r0.json --all --manifest manifest.json --out pack.json
runseal verify-pack pack.json      # fails if a manifest task is missing, extra, or regraded
runseal verify-pack pack.json --tally   # plus the per-receipt grade tally: task, grade, counts
runseal checkpoint                 # the signer's signed statement of the log head: count plus head hash
```

## Offline verification of agent runs

Every receipt verifies offline, on any machine, with no account
and no network. The verifier ships in the free open source
package:

```bash
pip install runsealtech
runseal verify receipt.json   # VERDICT: PASS
```

The check runs entirely against the local file. It recomputes
the hashes over the code, inputs, environment and outputs, and
checks the Ed25519 seal over them. Change one character anywhere
in the record and the verdict is FAIL, naming the field that no
longer matches. Evidence packs verify the same way:
`runseal verify-pack pack.json` checks every receipt in the
bundle and the completeness of the bundle itself, still offline.
Anyone holding the receipt gets the same verdict, whether they
ran the job or were handed the record months later; checking a
receipt never needs a plan or an account. The same check also
runs in the browser at https://runseal.tech/verify, for anyone
who does not want to install anything. The full walkthrough is
the guide at https://runseal.tech/offline-verification-of-agent-runs

## Share the proof

A receipt sitting on your disk convinces nobody. Store it in
the public registry and it gets a proof page anyone can open.
One step, from the package:

```bash
runseal publish receipt.json   # stores it and prints the proof page URL
runseal publish pack.json      # an evidence pack publishes every receipt inside it
```

The raw API form, for anything that is not the package:

```bash
curl -s -X POST https://runseal-registry.netlify.app/receipts \
  -H 'Content-Type: application/json' \
  --data-binary @receipt.json
```

The registry answers with the receipt's id, and its proof
page is that id's registry URL carried on the proof page:

https://runseal.tech/proof?r=https://runseal-registry.netlify.app/receipts/<id>

The page loads the stored receipt and checks it in the
reader's browser; on a pass it offers the badge markdown
for your own README, pre-filled with that proof page's URL.
Storing, fetching and checking receipts in the registry are free
for everyone. The paid layer (Starter and up) is the watched layer: a named collection page with daily re-verification monitoring and the verified badge, plus support with a first response within one business day.

## Redteam your grader

```bash
runseal redteam --grader grader.py --reference reference.py --out report.json
```

Redteam runs the reference solution (it must pass) and the
maintained corpus of 12 known cheats (each must fail), every one
as a sealed eval, and writes a report with a verdict for each run.
It exits 0 only if every cheat fails and the reference passes.

If your grader reads `inputs.json`, pass the inputs file: `runseal redteam --grader grader.py --reference reference.py --inputs inputs.json --out report.json`. Without inputs, an input-driven reference cannot pass, and redteam reports exactly that instead of calling the grader broken.

## Framework adapters

- **Inspect AI:** `from runseal.inspect import sealed_scorer` gives
  a scorer that runs the model's completion as a sealed eval and
  puts the receipt id in the score's explanation, so every score in
  an Inspect log traces to a receipt. Works with `inspect_ai`
  installed; without it, the same scorer function runs undecorated
  for duck-typed harnesses. For tool-using evals,
  `integrations/inspect-runseal` in this repo is a sandbox
  provider package: install it and `sandbox="runseal"` makes
  every tool command in a sample a sealed run with its own
  receipt.
- **promptfoo:** `runseal.promptfoo.get_assert(output, context)`
  grades the model output as a sealed eval and names the receipt id
  in the result's reason. `examples/promptfoo_assert.py` is a
  ready-to-copy assertion file for a promptfoo config.
- **lm-eval (HumanEval, MBPP):** `runseal.lm_eval.check_correctness`
  is the drop-in shape of the human-eval package's own function
  (same arguments, same result keys) with the execution moved into
  a sealed run, so a benchmark score traces to a receipt instead of
  running as `unsafe_code` on the host.
- **DeepEval:** `runseal.deepeval.execution_func` is a sandboxed
  `execution_func` for DeepEval's CodeCorrectnessMetric, and
  `code_correctness_metric()` builds the metric when deepeval is
  installed.
- **LangChain Deep Agents:** `integrations/langchain-runseal`
  in this repo is a sandbox backend (`RunsealSandbox`, a
  `deepagents` `BaseSandbox`) whose every `execute()` is a
  sealed run, plus a Deep Agents Code provider registered under
  the `deepagents_code.sandbox_providers` entry point, so
  `dcode --sandbox runseal` works after install.
- **E2B-shaped code:** `from runseal.e2b_compat import Sandbox`
  replaces `from e2b_code_interpreter import Sandbox`.
  `runseal migrate ./my-project` scans a project for e2b, daytona,
  modal and runloop calls and prints the exact line-by-line
  changes; it does not edit files.

## MCP

Runseal ships a zero-dependency MCP server on stdio. It is a sandbox execution proof API in the plain sense: `run_code` executes Python or JavaScript in the local sandbox and returns the output with the run's AER-1 receipt, and `verify_receipt` checks a receipt offline and reports PASS, or FAIL naming the field that changed:

```json
{
  "mcpServers": {
    "runseal": { "command": "runseal-mcp", "args": [] }
  }
}
```

Tools: `run_code` (run Python or JavaScript, get a receipt) and
`verify_receipt` (verify a receipt offline). Tool results carry the
result and a short verify hint, never pricing or promotional text.
The tool descriptions do list the plans and the agent buy route
(POST an item to https://runseal-registry.netlify.app/api/order),
so an agent can get the plans and the order endpoint without
visiting a page; the PayPal payment link comes back in the order
response, and paying still happens at PayPal.

## What a receipt proves, and what it does not

A receipt proves that the host-side recorder observed this code
and these inputs produce these outputs at a recorded time, under
the egress policy and the isolation stated in the receipt, and
that the record has not changed since it was sealed and logged.
Replay re-executes the run and compares output hashes.

A receipt does not prove the computation was correct, that the
grader was any good, or that the operator is honest about anything
outside the recorded run. A hand-picked evidence pack does not
prove nothing was omitted; completeness comes from the
pre-registered manifest and the `--all` pack above,
so a score cannot be cherry-picked after the fact.

If the sandbox itself fails, the run is NO VERDICT, never a score
of zero and never a pass: the receipt's outcome says so, the
verifier states it beside the authenticity result, and the CLI
exits 3. If the signer is down, no receipt is produced at all; the
library raises `runseal.InfraFailure` instead of inventing a
result.

## Isolation, honestly

Today's runner is a local process with Linux namespaces (PID,
mount and network). It is not a microVM, and it is never described
as one. In namespace mode the guest gets a fresh root filesystem
with the system directories mounted read only, a writable `/work`,
a private `/tmp`, an environment allowlist (host proxy variables
and secrets do not reach guest code), and no network. The signer
runs as a separate process; the guest cannot read its key or its
directory. On a host that cannot create namespaces, a plain run
proceeds as a local process with no namespace isolation and the
receipt says so in plain words; a sealed eval refuses instead and
returns NO VERDICT. The hosted service (Firecracker microVMs, a
KMS-held signing key, public transparency anchoring) is Coming,
not live. ARCHITECTURE.md is the spec.

## AER-1

Every Runseal receipt is an AER-1 receipt. AER-1 is the receipt
format created by Brennan Zambo, published as an independent
submission Internet-Draft (draft-zambo-aer1-26). Runseal adds its
run record (environment, egress policy, metering, grader, outcome)
inside the committed payload, under a `runseal` member.
Conformance is checked against the standalone AER-1 reference
verifier and the reference corpus, not only Runseal's own verifier
(tests/test_aer1.py). The field-by-field mapping is AER1-PROFILE.md
in this repo and https://runseal.tech/docs/receipts.
The receipt format itself is specified at https://runseal.tech/receipt-format.

Receipts from runsealtech 0.2.x and earlier used a different
envelope shape. That was a build error; 0.3.0 corrected the format
to AER-1, and the current verifier rejects the retired shape with
a plain explanation.

## The Runseal family

One core, one receipt format, a package for each stack:

- [runsealtech](https://pypi.org/project/runsealtech/): the core sandbox, CLI and MCP server. Every run seals a verifiable receipt (this package).
- [inspect-runseal](https://pypi.org/project/inspect-runseal/): the sealed sandbox provider for Inspect AI evals.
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

The local package is the taste: sealing is your first 25 runs in your own workflow, then a license (runseal activate). Checking a receipt costs nothing and needs no account.
Paid plans are sold on the site:
https://runseal.tech/sandbox-pricing-compared. Payments are PayPal
only.

- Hobby $0: the local package, your first 25 runs sealed in
  your own workflow, receipts and verification free.
- Starter $12/mo: 500 sealed runs a month, plus a named collection page for your project with
  daily re-verification monitoring of up to 25 receipts, the
  verified receipt badge for your README and docs, and support
  with a first response within one business day. The receipt
  registry itself is public and free at
  https://runseal-registry.netlify.app, and storing, verifying
  and looking up receipts never sits behind a plan.
- Pro $49/mo: 5,000 sealed runs a month, plus everything in Starter at working scale: up to 10
  collection pages, monitoring of up to 500 receipts, and the
  monitoring history export. Storing, verifying and looking up
  receipts in the registry is never behind a plan. Pro annual is $490, pay once for the year.
- Eval $299/mo: unlimited sealed runs, plus everything in Pro, for benchmark owners: a
  collection page per benchmark, monitoring of up to 10,000
  receipts, daily evidence-pack completeness re-checks on
  enrolled packs, and private namespaces with deletion: a
  token-gated store at https://runseal-vault.rambo-ops.workers.dev
  where each receipt is verified before it is stored, readable
  only with the namespace token, and deletable by the token
  holder.

E2B's first paid platform tier is Pro at $150/mo and Modal's is
Team at $250/mo. Starter is $12/mo, and the price includes the
watched record: your enrolled receipts re-verified every day.

CI: gate merges on sealed runs with the Runseal Verify action
(v2), `uses: zambodotdev/runseal-action@v2`
(https://github.com/zambodotdev/runseal-action). The action runs
verify-pack --tally on an evidence pack and fails the check on
any FAIL; set as a required status check, a run that does not seal
does not merge. The action is free to run on any plan or none,
like all Runseal verification, and verification is never capped.
What Pro and Eval add is what makes the gate load-bearing at team
scale: the sealing allowances (5,000 runs a month on Pro, unlimited
on Eval) and the monitored evidence packs the gate guards, the dated
record that starts at enrollment and cannot be backdated.

Minimal workflow step:

```yaml
- uses: zambodotdev/runseal-action@v2
  with:
    pack: pack.json
```

Inputs: receipt (a receipt file or a directory of receipt files), pack
(an evidence pack file), manifest (a pre-registered run manifest), fail-
on (any or never, default any). At least one of receipt or pack is
required. For the gate, use pack with fail-on: any: the action runs
verify-pack --tally on the pack, outputs a verdict of PASS or FAIL, and
writes the per-receipt grade tally and a verdict table to the job
summary; any FAIL then fails the check. With fail-on: never the action
reports the verdict without failing the job. Every receipt it checks
carries a verifiable receipt record, and verification runs locally in
the job.

## License

Apache-2.0. See LICENSE.
