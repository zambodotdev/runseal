# Runseal

**Every run. Sealed.**

Runseal is the receipt native sandbox for AI agents. Run code in a
sandbox, and get back more than output: a verifiable receipt that binds
the code, the inputs, the environment and the outputs, sealed with an
Ed25519 signature by a host side recorder, and anchored in a hash
chained transparency log. Anyone can verify it, offline, forever.

The receipt is an AER-1 receipt. AER-1 is the receipt format
created by Brennan Zambo, published as an independent submission
Internet-Draft (draft-zambo-aer1-26), and Runseal issues
receipts in that format natively: the bare AER-1 object, its output
commitment and metadata hash, the input commitment, and an Ed25519
signature under the AER-1 signature profile. Any AER-1 verifier
checks a Runseal receipt; Runseal adds its run record (environment,
egress policy, metering, grader, outcome) inside the committed
payload, under a `runseal` member. Format detail:
https://runseal.tech/receipt-format.

Built first for the teams whose product is a claim: eval vendors, RL
environment builders and data labelers who have to prove a benchmark
actually ran, unmodified.

## Quickstart (this repo, local MVP)

The site is live at https://runseal.tech. The PyPI distribution is
named runsealtech: `pip install runsealtech`. The import name stays
`runseal`.

```bash
python3 -m unittest discover -s tests -v     # 72 tests, all passing

# run code, get a receipt
python3 -m runseal run job.py --inputs '{"correct": 47, "total": 50}' --out receipt.json

# verify it independently
python3 -m runseal verify receipt.json
# PASS: AER-1 receipt verified (output commitment, metadata hash,
# provenance binding, Ed25519 signature, all Runseal field hashes
# recomputed and matching, transparency anchor consistent)
# VERDICT: PASS

# replay it and compare output hashes
python3 -m runseal replay receipt.json       # REPLAY: MATCH

# sealed eval: candidate runs sealed, the grader runs host-side
python3 -m runseal run candidate.py --grader grade.py --out eval-receipt.json

# bundle receipts plus their chain proof into one evidence pack
python3 -m runseal evidence-pack eval-receipt.json receipt.json --out pack.json
python3 -m runseal verify-pack pack.json     # VERDICT: PASS

# scan a project for e2b, daytona, modal or runloop calls
python3 -m runseal migrate ./my-project
```

## AER-1 receipts

Every Runseal receipt is an AER-1 receipt (draft-zambo-aer1-26,
receipt schema version "0.4"):

- The eight AER-1 core members, the Section 3.1 `metadata_hash`,
  the Section 3.3 `input_hash` (byte layout: the canonical JSON of
  the recorded `inputs` member, member names sorted), and
  `canonical_byte_length`.
- The canonical payload records the run: `inputs` (code, language,
  the call's inputs, each hashed), `outputs` (stdout, stderr, exit
  code, output files and their Merkle root), `issuer_claims` binding
  the provenance class `EXECUTED BY RUNSEAL`, and a `runseal` member
  carrying the environment, isolation, egress record, the policy
  and `policy_sha256`, metering, the grader record and the outcome.
- `signatures` follows the AER-1 Ed25519 signature profile: the
  signer daemon signs the raw canonical bytes.
- A `transparency` member anchors the receipt in the local hash
  chained log; `execution_context` names the runner environment.

Conformance is proven against the AER-1 reference material, not
just our own verifier: a Runseal-minted receipt passes the
standalone AER-1 verifier and the reference corpus runner's check
functions with zero failures (tests/test_aer1.py).

Breaking change, owned: runsealtech 0.2.x and earlier sealed a
different envelope shape (in-toto / DSSE style). That was a build
error; 0.3.0 corrects the format to AER-1. The 0.3.0 verifier
rejects the retired shape with a plain explanation instead of
pretending to check it.

## Sealed eval mode

The eval shape the research keeps asking for, as a first class
profile (`profile="sealed-eval"`, or `Sandbox.run_eval`, or
`runseal run --grader`):

- Namespaces are mandatory. There is no fallback: on a host that
  cannot create them, the run is NO VERDICT, never a weaker run
  wearing a sealed label.
- Egress is deny-all by construction (network namespace, loopback
  down), and the policy itself is stated in the receipt and hashed
  into it (`policy` / `policy_sha256`), so the terms a score was
  earned under are verifiable from the receipt alone.
- The grader runs host-side, after the guest has finished. It does
  not exist anywhere the guest can reach while the guest runs, and
  its code and output are sealed into the same receipt.

## No verdict on infrastructure failure

Every receipt carries an `outcome`. When the sandbox itself fails
(namespace setup, process spawn, the grader step), the outcome is
`no_verdict`: never a score of 0, never a pass. The verifier states
NO VERDICT beside its authenticity result, the CLI exits 3, and
replay will not compare against a no-verdict run. If the signer
itself is down, no receipt can be produced; the library raises
`runseal.InfraFailure` instead of inventing a result.

## Evidence packs

`runseal evidence-pack` bundles a set of receipts plus the
transparency chain segment that proves them into one artifact, with
a coverage section that answers the auditor's field list (policy
hash, agent identity, tool parameters, approvals where recorded,
egress policy and denial) recomputed from the receipts themselves.
`runseal verify-pack` checks the whole pack standalone. Field by
field mapping: https://runseal.tech/evidence-pack.

## Python SDK

```python
from runseal import Sandbox

sbx = Sandbox.create()
ex = sbx.run_code("print(2 + 3)", inputs={})
print(ex.stdout)          # 5
print(ex.receipt_json())  # the verifiable receipt

# sealed eval: the grader runs host-side, after the guest is done
ex = sbx.run_eval(
    "open('answer.txt', 'w').write('42')",
    "print('score:', 1.0 if open('outputs/answer.txt').read() == '42' else 0.0)",
)
print(ex.grader["stdout"])   # score: 1.0, sealed into the same receipt
print(ex.outcome)            # {'kind': 'completed', ...}
```

Coming from E2B? Change one import:

```python
from runseal.e2b_compat import Sandbox   # was: from e2b_code_interpreter import Sandbox
```

JavaScript stub client: `sdk/js/runseal.js`, same shape
(`Sandbox.create()`, `runCode`).

## What is in this repo

| Path | What |
|---|---|
| `runseal/` | Runner, host side recorder, receipt builder, transparency log, verifier, replay, migrate scanner, CLI, E2B compat shim, evidence packs |
| `tests/` | 72 tests: RFC 8032 vector, clean Python and JS runs, log chain, metering, secret isolation, timeout, tamper cases, replay MATCH and DIVERGED, E2B shim, migrate scan, signer separation, egress enforcement, eval loop outputs, sealed eval and grader separation, three forced infrastructure failure kinds, evidence pack round trip and tamper, hostile collector and receipt shapes, and AER-1 conformance against the reference verifier and corpus runner |
| `examples/` | Eval with receipt example, runs end to end |
| `sdk/js/` | JavaScript client stub over the local runner |
| `site/` | Static site, live at https://runseal.tech on GitHub Pages: homepage with in-browser playground and verifier, 113 pages in total, switch page, leaderboard, templates, integrations, sitemap, robots |
| `tools/` | Query universe builder (3,244 queries) and the programmatic SEO page generator |
| `assets/` | Logo SVG and the bespoke 1200x627 OG image |
| `DOMAIN.md` | Domain: runseal.tech, registered 2026-12-07 and live |
| `BRAND.md` | Tagline, voice, palette, typography, logo, honesty rule |
| `PRICING.md` | Every pricing decision and its reason |
| `EGRESS-AND-SESSIONS.md` | Egress, credential and session spec, exactly as the local package implements it today, with the not-yet items stated plainly |
| `ARCHITECTURE.md` | What is live in the MVP vs the Firecracker production build, unit economics, launch sequence |
| `CREATIVE.md` | Additions beyond the original spec, each with an honest status |
| `TESTS.md` | Real test output, CLI evidence, ledger evidence |

## Honest scope

The MVP runner is a subprocess with resource limits, a wiped temp
directory and no inherited secrets. It is **not** Firecracker and is
never described as such. Production isolation is Firecracker microVMs
on bare metal with a KMS held signing key and Sigstore Rekor
anchoring, specified in ARCHITECTURE.md.

What works today is local: the runner, the verifier, replay and the
migrate CLI. The hosted service, the Firecracker fleet and the
framework packages are production or spec, not live.

A receipt proves the operator attests, in a tamper evident and third
party checkable way, that hashed code and inputs produced hashed
outputs at a recorded time. It does not prove the computation was
correct. We say so everywhere, on purpose.

## Pricing (launch, from the market research)

Hobby $0 plus a one time $20 credit. Pro $49/mo. Eval $299/mo.
Audit / Enterprise from $999/mo, or $11,988/yr. Usage $0.040 per vCPU hour and
$0.012 per GiB hour at every tier. Receipts and verification are free
at every tier, forever; there is no per receipt fee and no verification
fee. Paid tiers pay for retention, evidence packs and compliance, never
the receipt itself. Full reasoning in PRICING.md.

The paid route, in the open: plans, comparison and payment at
https://runseal.tech/sandbox-pricing-compared.html and the pilot at
https://runseal.tech/pilot.html ($5,000 fixed, 14 days, 100% credited
to an Audit annual).

Payments are wired and live outside this repo: PayPal only (Criptic),
four one time payment links and six subscription plans (monthly and
annual for Pro, Eval and Audit), Smart Subscribe embeds on the
pricing page. Full record in PAYMENTS.md.

## Launch target (Brennan, voice call 2026-12-07)

- Wire PayPal end to end, the usual way, and drop everything only
  when the launch is 100 percent complete.
- Target: $10,000 plus in less than a week, with serious sales in the
  next couple of days.
- The experience must stay frictionless, powerful, differentiated and
  elite, with amazing branding, under Brennan's full creative control.
- Every competitor gets its own specific landing surface: a searcher
  looking for exactly what that competitor provides lands on Runseal
  in a way written for that tool, that pain and that switch, not on a
  generic alternatives page.

## License

Apache-2.0. See LICENSE. The site is
live at https://runseal.tech and the Python package is published on
PyPI as runsealtech (`pip install runsealtech`).
