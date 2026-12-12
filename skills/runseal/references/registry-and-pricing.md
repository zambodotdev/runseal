# Runseal registry API and pricing canon

## Public registry (live, free)

Base: https://runseal-registry.netlify.app

| Route | What it does |
|---|---|
| `POST /receipts` | Store a receipt. Body is the bare receipt JSON, no wrapper object. First write wins: storing different bytes under an existing id returns 409; re-storing identical bytes is idempotent. |
| `POST /verify` | Run the full verification procedure on a receipt JSON and return the checks. |
| `GET /receipts/<id>` | Return the stored receipt JSON. |
| `GET /stats` | Registry counters (stored, verified). |
| `POST /api/order` | Create an order for a paid item (below). Amounts are set server side; any amount in the request is ignored. |

Storing, verifying and looking up receipts in the registry is free for
everyone, forever, with no account. A stored receipt renders, free, as a
proof page anyone can open:
`https://runseal.tech/proof?r=https://runseal-registry.netlify.app/receipts/<receipt id>`
The `r` value must be the full registry URL; a bare receipt id does not
load.

Browser verification of any receipt (no install):
https://runseal.tech/verify

## Pricing (public, volume only)

- Hobby, $0: the package, unlimited local runs on your own machine,
  receipts verify free forever. Evidence packs, completeness proofs and
  the host-side grader are free package features at every tier,
  including free.
- Starter, $12/mo: hosted proof pages, the verified badge, priority
  support.
- Pro, $49/mo: everything in Starter. Pro annual is $490, pay once for
  the year (no subscription).
- Eval, $299/mo: everything in Pro, for eval and benchmark teams.

The paid layer at every tier is hosted proof pages, the verified badge
and priority support. Nothing above $299/mo is publicly offered.

Order items for `POST /api/order`: `starter_once` (12 USD), `pro_once`
(49), `pro_annual_once` (490), `eval_once` (299), `verdict` (49, the
fixed-price cheat-corpus verdict run). Creating an order needs no
account. The order returns a PayPal URL; paying it needs a browser and a
funded PayPal account, so paying is the human step. After paying, one
email claims the plan: email rambozambo@muse.ai quoting the plan and
amount on the PayPal receipt. Subscriptions at the same monthly prices
are on https://runseal.tech/pricing.

## Coming, not live and not sold today

Forever hosted retention, the bulk verify API, private namespaces, SSO
and the evidence vault arrive with the hosted service. Pages and plans
label them Coming. Never present them as included in a plan today, and
never present registry storage as a paid feature: it is free.

## The honest boundary

A verifiable receipt proves an operator's attestation about a run,
tamper-evidently. It does not prove the run was correct. Hosted compute
is not live today and no usage is billed today; the published hosted
rate card ($0.040 per vCPU hour, $0.012 per GiB hour) is a rate card,
not a charge.
