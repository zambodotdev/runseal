# The Runseal AER-1 profile

Status: published 2026-12-08. This document states, field by field,
what a Runseal sandbox receipt is in AER-1 terms, what it shares with
the AER-1 tool-call profile, and what it does not claim.

AER-1 itself is an Independent Submission Internet-Draft
(draft-zambo-aer1, current draft 26). It is not an adopted IETF
standard, and Runseal copy must never call it one. What ships in
runsealtech 0.3.0 and later is conformance to draft 26, proven
against the reference verifier and the 126-vector evaluated corpus.

## The shared AER-1 core

Every AER-1 receipt, from any profile, carries the same core members
and passes the same core procedure (draft Section 6):

- Core members: id, receipt_schema_version, created_at, tool,
  provenance_class, canonical_bytes, output_hash, verification_status.
- The output commitment over the canonical bytes.
- The Section 3.1 metadata hash and the Section 3.3 input commitment.
- Provenance binding: the outer provenance_class must match the
  committed issuer claim.
- The signature profile: Ed25519 over the raw canonical bytes.
  Signatures are optional at the core layer; a profile may require
  them. Runseal requires them (see below).

Any AER-1 receipt, from any tool, can be checked at this layer with
the standalone reference verifier, or with `runseal verify --core`,
offline, free, with no account.

## The Runseal sandbox profile

A Runseal receipt commits to one sandbox run. On top of the core it
carries one committed extension member, "runseal", holding everything
the run record needs:

- The recorded inputs, plus their hash.
- The outputs: per-file SHA-256 hashes and one Merkle root over them.
- The environment fingerprint and its hash: runner, isolation
  mechanism as actually applied, runtime versions.
- The egress policy the run executed under, and its hash
  (policy_sha256). In sealed-eval runs the policy is deny-all by
  construction.
- The isolation record. The receipt states the mechanism that ran
  (for the local runner: subprocess in PID, mount and network
  namespaces; never a microVM claim).
- Metering: vCPU seconds, GiB seconds, and the billable amount at the
  published unit prices.
- The grader record, when a grader ran: the grader's code hash, that
  it ran host-side after the guest exited, its exit code, and its
  output hash. The verdict in a sealed eval is the grader's, sealed
  into the receipt.
- The signer's did:key binding. A Runseal receipt is only valid with
  a signature from the signer daemon; the guest never holds the key.

Outside the committed bytes sits the transparency member: the
receipt's anchor in the local hash-chained transparency log, exactly
where the draft puts anchor data. Verification checks the anchor
against the chain.

## The tool-call profile, and how the two differ

The other AER-1 profile in production use (the one served by the
draft author's own tooling) commits to a tool call: the tool member
names the call, the output commitment binds a saved output that
resolves at a public URL, and the provenance classes are EXECUTED BY,
OBSERVED VIA GATEWAY, and LOGGED BY AGENT. It has no code, inputs,
environment, egress, grader, or metering members, because a tool call
has none of those to bind.

Same core, different subject:

| | Tool-call profile | Runseal sandbox profile |
|---|---|---|
| Subject of the commitment | One tool call and its saved output | One sandbox run: code, inputs, environment, outputs |
| Output commitment | Over the saved tool output | Over the run's outputs, per-file hashes plus a Merkle root |
| Input commitment | Where the call has inputs | The full recorded run inputs, hashed |
| Environment | Not applicable | Fingerprinted and hashed |
| Egress policy | Not applicable | Recorded and hashed into the receipt |
| Grader | Not applicable | Host-side grader record, verdict sealed in |
| Signature | Optional at core | Required, from a separate signer process |
| Transparency anchor | Profile-defined | Hash-chained local log, anchor checked on verify |
| Replay | Not defined | Re-execution from the receipt: MATCH or DIVERGED |

Neither profile's receipts pass the other profile's full checks. Both
pass the AER-1 core checks. That is the point of a core with
profiles: one verification floor, honest differences above it.

## Interop position

- draft-sahu (the CleiMesh / Verfy receipt draft) is a separate
  receipt format, not an AER-1 profile. Runseal does not claim its
  receipts verify here, or that Runseal receipts verify there. Where
  the two formats share primitives (Ed25519, hash commitments), a
  mapping is possible; until a mapping is published and tested,
  treat the formats as neighbours, not interoperable.
- in-toto / DSSE is a general attestation envelope. Runseal's
  earliest releases (0.1.x) shipped receipts as in-toto statements;
  0.3.0 replaced that with the AER-1 form above. The evidence-pack
  format still borrows the in-toto habit of one root over many
  statements: a pack folds many receipts under one Merkle root with
  the chain segment that anchors them.
- SealedRun and Traceseal publish their own receipt formats with
  overlapping goals. Runseal's position is neutrality: the grader and
  the verifier must not be the sandbox vendor. Any format whose
  receipts a benchmark owner can check with a verifier they control
  is aligned with that position, whichever name is on it.

## Known ambiguity

At receipt schema 0.4, the draft text and the reference
implementations differ on whether metadata_hash may be absent.
Runseal follows the reference implementations (the standalone
verifier and the corpus runner), because receipts that the reference
tools reject help no one. If the draft text wins later, the profile
will follow it and this document will say so.
