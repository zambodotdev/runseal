# Runseal pricing decisions

Anchor: the market research (2026-12-07). Subscriptions are Brennan
approved for Runseal (2026-12-07). Payments are wired and live:
PayPal only (Criptic), Smart Subscribe embeds on the pricing page
for all three paid tiers in monthly and annual variants, one time
payment links as fallback, the $5,000 Pilot as a one time link.
Full record in PAYMENTS.md. Stripe is never an option.

## Addendum (2026-12-08, the volume pivot, Brennan's order)

Sell volume to tons of people, not high ticket. What changed, and
what it supersedes below:

- **Volume-first presentation.** The free local package is the
  volume engine. The pricing page and the homepage plans beat lead
  Free, then Pro $49 as the volume floor, then Eval $299. Pilot and
  Audit moved off the front door to a quiet teams line; their pages
  and prices are unchanged (pilot pitches are in flight pointing at
  them). No plan was deleted or repriced.
- **The $20 Hobby credit is REMOVED everywhere.** It credited
  nothing (there is no hosted service to credit). This supersedes
  decision 2 below, the Hobby row's credit, and the 2026-12-07
  addendum's credit and allowance mechanics. Hobby is now stated as
  what the package does: unlimited runs on your own machine,
  per-run timeout you set (60 second default, up to 1 hour), not
  "10 concurrent, 1 hour sessions".
- **Builder $19 is NOT shipped.** The ready-to-wire spec below is
  dead: adjudicated 2026-12-08, it would sell hosted value that
  does not exist. The $5 Eval trial stays dead with it.
- **New paid entry: the Grader Red-Team Report, $1,500 one-off,**
  delivered in 5 days, credited toward the pilot, sold by email
  (rambozambo@muse.ai) until a payment link exists; no button is
  faked. Page: site/redteam-report.html. The pilot now starts with
  a free pre-qualifying scan; no invoice unless the scan finds at
  least 3 exploitable hacks.
- **Usage figures are the published hosted rate card,** labelled as
  such wherever they appear; no usage is billed today, and
  structured data (JSON-LD) no longer carries usage rates or
  hosted compute claims.
- Correction carried from 0.4.0: the Modal standard shape hour is
  $0.238, not the $0.380 in the anchor paragraph below (the CPU
  term had been doubled); the methodology page shows the math.

## The plans

Status labels are part of the price: anything marked production is a
hosted service feature that does not exist yet, and the pricing page
labels it the same way. What is live today is the local runner:
receipts on every run, replay, the migrate tool, the verifier.

| Plan | Price | Includes | Retention |
|---|---|---|---|
| Hobby | $0, plus a one time $20 credit | 10 concurrent, 1 hour sessions, receipts on every run, playground and verifier. Production: a monthly resetting allowance with a hard cap and a user set billing limit (allowance size published at hosted launch) | 30 days |
| Pro | $49/mo (hosted usage on the published rate card when hosted compute launches; no usage billed today) | Live in the local runner: receipts kept forever, replay, migrate and re-score tools. Production: 100 concurrent, no session cap, replay bundles, egress allowlists, brokered secrets | Forever |
| Eval | $299/mo (hosted usage on the published rate card when hosted compute launches; no usage billed today) | Everything in Pro. Production: evidence packs (whole benchmark under one Merkle root), grader isolation attestations, the null agent check, SSO, private templates, priority concurrency | 1 year |
| Audit / Enterprise | $999/mo, or $11,988/yr on the same toggle; the standard plan subscribes publicly on the pricing page, and the agreement covers production terms (BYOC, region pinning, DPA, custom retention) | Production, sold by agreement: BYOC, EU and US region pinning, EU AI Act Article 12 style export, DPA, custom retention | Up to 7 years |

Usage at every tier: **$0.040 per vCPU hour, $0.012 per GiB hour.**
Standard shape (2 vCPU, 4 GiB, 1 hour): **$0.128**, against $0.166 at
E2B and Daytona and $0.380 at Modal (Modal recomputed from its
published unit rates, December 2026; see the methodology page for the
arithmetic and the correction note).

## Decisions and the reason for each

1. **Research prices are the anchor, unchanged.** Pro $49/mo is a third
   of E2B Pro ($150/mo) while the unit economics in ARCHITECTURE.md
   still leave roughly 60 to 75 percent gross margin at 40 percent
   fleet utilization on bare metal. Undercutting further buys nothing:
   Northflank already sells the shape at $0.067 and the long tail at
   $0.007, so a deeper cut competes with the commodity floor instead of
   the leaders.
2. **Hobby carries a one time $20 credit, shaped like the leaders.**
   E2B gives $100 one time, Daytona $200, Modal $30 per month recurring.
   We cannot out-credit funded competitors and should not try. $20 is
   enough for roughly 150 standard shape hours of short runs, which is
   thousands of eval items, and it is one time on purpose: a recurring
   credit is a permanent margin leak that trains users to wait for the
   reset.
3. **Receipts are free at every tier, including Hobby.** Receipts are
   the distribution engine and the lock in. Charging per receipt would
   tax the exact behavior that spreads the product (receipts travel,
   verifiers get shared, the leaderboard fills). We monetize retention,
   evidence packs, BYOC and compliance, never the receipt itself.
4. **Evidence retention is the paid upgrade lever.** A receipt is only
   valuable while it can be rechecked, and regulated buyers must keep
   records for at least 6 months today and up to 7 years by contract.
   Retention ladder: 30 days Hobby, forever Pro, 1 year with evidence
   packs on Eval, up to 7 years on Audit. Forever on Pro sounds
   generous; storage per receipt is kilobytes, the cost is negligible,
   and deleting a paying customer's proof would be insane. The lever
   that actually converts is not storage, it is the evidence pack and
   the export: turning ten thousand receipts into one auditable root is
   the Eval tier's job.
5. **Founding pricing: launch prices locked for 24 months for the
   first customers.** Early eval teams take a real risk on a new
   sandbox. A 24 month price lock costs us little (our margin is a
   bare metal cost advantage, not a promo) and it removes the standard
   objection, that the cheap tier is bait. The lock is stated in plain
   words on the pricing page. No countdown timers, no fake scarcity.
6. **Annual billing is two months free (about 17 percent), and the
   math supports it.** ARCHITECTURE.md puts raw cost near $0.015 per
   sandbox hour at full utilization and $0.03 to $0.05 at realistic
   utilization, against $0.128 of revenue per standard shape hour. Two
   months free still leaves the annual plan comfortably above 50
   percent gross margin at realistic utilization, and annual cash up
   front is what funds bare metal without resold cloud margins. We do
   not offer a bigger annual discount: 17 percent is the honest number,
   and deeper discounts would be buying revenue with margin we would
   rather spend on hardware.
7. **Per run metering is printed inside the receipt.** Every receipt
   carries vCPU seconds, GiB seconds and its exact billable amount in
   micro-dollars, computed at the research unit prices. This turns the
   category's number one complaint (billing surprise) into our proof
   artifact: the invoice and the evidence are the same document. The
   local runner already writes this to a JSONL ledger per run.
8. **No per seat pricing.** Sandbox buyers are platforms and pipelines,
   not teams of humans in seats. Per seat pricing would punish the
   multi agent and CI shapes that are our growth segments.
9. **Enterprise starts at $999/mo, not the $3,000/mo E2B floor.**
   E2B's enterprise floor is a research fact and a market opening: the
   audit buyer we want (a data vendor or a regulated team formalizing
   Article 12 logging) is priced out at $3,000 before a conversation.
   $999/mo annual with BYOC, region pinning and the Article 12 export
   is a number a team lead can approve, and expansion inside the
   account is usage, which grows on its own.

## What is not priced, on purpose

- No per receipt fee (decision 3).
- No verification fee, ever. The verifier is free, open source and
  offline. Charging to check proof would kill the viral loop.
- No replay fee at Pro and above. Replay is the trust closer.
- No setup fees. Founding customers get the price lock instead of a
  discount maze.

---

# Addendum (2026-12-07, conversion research pass)

- Hobby mechanics, per the PostHog pattern in the conversion research: alongside the one time $20 credit, Hobby carries a small monthly resetting allowance of sandbox hours and sealed receipts with a hard cap, plus a user set billing limit control. At the cap, runs pause. Nothing surprise bills. Exact allowance numbers are set at production metering time and published on the pricing page when live; the mechanics (monthly reset, hard cap, billing limit) are the commitment.
- Pilot offer (new, priced): $5,000 fixed, 14 days, 100% credited to an Audit annual ($11,988), conversion balance $6,988. Success criteria written upfront: reproduce at least 3 reward hack exploits on the buyer's current setup, contain and receipt them on Runseal, re-run the buyer's benchmark with a full evidence pack (spec: site/evidence-pack.html). Pay if it works: fee refunded if the pack misses the agreed exploits. Full offer: site/pilot.html.
- Founding offer naming: the launch pricing lock is the "Founding 20": first 20 paid organizations lock launch pricing for 24 months. No strikethrough discounts, no invented list prices, no countdown timers. The lock is the offer.
- Annual presentation: the pricing page shows monthly and annual via a toggle at the documented discount (two months free): Pro $490/yr, Eval $2,990/yr, Audit $11,988/yr.

## Ready-to-wire specs, blocked on PayPal plan creation (2026-12-08)

From the no-lose research plan (report sections 5 and 7). These are
specs, not live offers. Nothing below may appear on the pricing page
or in checkout until the PayPal plans exist. Creating plans needs a
working PayPal account session; the stored vault login is stale and
that lane is blocked, so both items wait. Do not fake them live.

### Builder, $19 per month (pricing experiment)

- Position: the self-serve tier under Pro. The research case: solo
  builders face a $0 to $49 cliff while Vercel habituates them to a
  $20 tier; $19 tests whether the cliff, not the product, is the
  blocker.
- Includes (all deliverable today): the local runner with receipts
  on every run, replay, the migrate tool, receipt archive on the
  buyer's own machine, community support. No hosted compute, no
  concurrency promises, nothing the local package does not do.
- Annual: $190 per year (10x monthly, two months free), matching
  the report's annual rule.
- Wire-up checklist when the account lane opens: create the PayPal
  subscription plan (monthly and annual), record the plan IDs in
  PAYMENTS.md, add the card to the pricing page under the same
  Live and Coming tagging rules, add the plan to the toggle test.
- Kill rule, committed in advance: if Builder revenue per install
  does not beat Pro revenue per install within 14 days of wiring,
  the tier comes down.

### Eval trial pass, $5 one time, 7 days (replaces the $2 day pass idea)

- The $2 day pass is rejected on the research math: at standard
  PayPal fees it nets $1.44. A $5 pass on the micropayments rate
  nets about $4.66.
- Includes: 7 days of Eval-tier treatment for one benchmark: sealed
  eval runs with the host-side grader, one evidence pack, receipts
  kept 1 year. Delivered with the local runner and pilot-style
  support, because there is no hosted fleet; the page copy must say
  exactly that.
- Wire-up checklist: create the one-time payment link at $5, record
  it in PAYMENTS.md, add it to the Eval card as a clearly labelled
  trial, never as a subscription.
- Success read: 5 or more trial passes by day 14 after wiring is
  the report's distribution test; fewer means the problem is reach,
  not price.
