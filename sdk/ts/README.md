# runseal

Runseal for JavaScript and TypeScript: seal an agent run into a verifiable AER-1 receipt, and verify any Runseal receipt offline, in Node, with zero runtime dependencies.

Every Runseal run returns a verifiable receipt: an AER-1 receipt (draft-zambo-aer1-26) committed from the code, inputs, environment and outputs of the run, signed with Ed25519 under the AER-1 signature profile, and anchored in a hash chained transparency log. Anyone can check a receipt later, free, with no account: the recorded code, inputs and outputs either hash and verify exactly as sealed, or the verdict names the field that does not.

This package is byte-compatible with the Python package, [runsealtech](https://pypi.org/project/runsealtech/): same canonical JSON, same hash fields, same signature profile, same verdicts and the same reasons, word for word. A receipt sealed here verifies with `runseal verify` there, and a receipt sealed there verifies here. The cross-verification is tested in both directions, including tampered receipts failing by name in both implementations.

## Install

```sh
npm install runseal
```

## Seal a run

Sealing takes the record of a run that already happened (the code, the inputs, what it printed, its output files, the environment) and returns the receipt. Executing code inside the sandbox is the Python package's job today; a run record produced by any runner, in any language, can be sealed here.

```js
const { seal, verifyReceipt } = require("runseal");

const receipt = seal({
  code: "print('score:', 49)\n",
  language: "python",
  inputs: { task: "grade the eval" },
  stdout: "score: 49\n",
  stderr: "",
  outputs: [],
  duration_ms: 1234,
  exit_code: 0,
  timed_out: false,
  environment: { python: "3.12", platform: "linux-x86_64" },
  egress: { mode: "deny-all", attempts: [] },
  vcpu: 1,
  memory_gib: 0.5,
});

const result = verifyReceipt(receipt);
console.log(result.verdict); // "PASS"
console.log(result.reasons); // why, in words
```

The first seal creates a signer keypair and a transparency log under the Runseal home (`RUNSEAL_HOME`, or `~/.runseal`), the same home layout the Python package uses, so both packages can share one signer identity and one log on the same machine. Pass an explicit keypair and log to `seal(...)` when you manage them yourself; the receipt names the signer mode that sealed it in its committed signer record.

## Verify a receipt

Verification is fully offline and never capped, on every plan and on no plan.

```js
const { verifyReceipt } = require("runseal");

const { verdict, ok, reasons } = verifyReceipt(receipt, {
  // optional: check the transparency chain against a log, and pin
  // the signer by hex public key or by did:key
  logEntries,
  pinnedPubkey,
});
```

The verdict comes back as data, `{ verdict, ok, reasons }`, the same shape the Runseal MCP server returns, so a pipeline can gate on it without parsing prose. A tampered receipt fails with the field named: `stdout_sha256`, the Ed25519 signature, the transparency anchor, whichever does not recompute.

The command line does the same work:

```sh
npx runseal verify receipt.json
npx runseal keygen   # print the home signer identity (public key and did:key)
```

## What a receipt proves, and what it does not

A receipt proves the saved result was not changed after the run: the code, inputs, outputs and environment in the record are the ones the signer sealed, and anyone can recompute that. It does not prove the answer was right, and it does not grade the work; grading is a separate step whose record can itself be sealed into the receipt. Verification with no pinned key proves the record is internally consistent and signed by the key it carries; pin the signer's public key or did:key when the signer's identity itself is the question.

## Pricing

Free sealing is a taste, not the solved problem: your first 25 sealed runs per install (per RUNSEAL_HOME) are free, in your own workflow, and run 26 needs a license token. This package enforces the same gate as the Python package, over the same counter file, so an install meters once across both: seal 25 runs from Python and the next one here meets the same wall, and a license installed with `runseal activate` (either package's CLI) unblocks both. Verification is free and unlimited on every plan and on no plan, because a receipt is only worth anything if the person you hand it to can check it with no account. Storing, verifying and looking up receipts in the public registry are free too, and proof pages carry no charge.

Watched-record trial: your project's first 25 receipts can be watched free for 72 hours from enrollment, ending at 72 hours or the 25th enrolled receipt, whichever comes first; then monitoring pauses and a paid plan resumes it. Enroll by email to rambozambo@muse.ai with the subject Runseal trial enrollment; no card.

The paid layer is the record that stays proven over time: a named collection page with daily re-verification monitoring and the verified badge. Starter at $12/mo (500 sealed runs a month under a license, monitoring of up to 25 receipts, one collection page), Pro at $49/mo (5,000 sealed runs a month, monitoring of up to 500 receipts, up to 10 collection pages, and the monitoring history export), Eval at $299/mo (unlimited sealed runs under a license, monitoring of up to 10,000 receipts, a collection page per benchmark, daily evidence-pack completeness re-checks, and private namespaces). Bulk verification through the API is capped per call by plan: 10 on the free taste, 25 on Starter, 500 on Pro, 10,000 on Eval. Full pricing: https://runseal.tech/sandbox-pricing-compared

## Honest limits

- This package seals run records and verifies receipts. It does not execute code: the sandboxed runner ships in the Python package today.
- Sealing here uses an explicit key (the receipt's signer record says `explicit-key`); the Python package's default mode seals through a separate signer daemon the guest cannot reach. Both modes produce the same receipt format and verify the same way.
- Canonical JSON in JavaScript cannot distinguish the integer `1` from the float `1.0` in foreign material; Runseal's own builders never emit integral floats into signed material, so receipts produced by either package round-trip exactly.

Runseal is built by Brennan Zambo. Source: https://github.com/zambodotdev/runseal
