# Security Policy

## Reporting a vulnerability

Email: rambozambo@muse.ai

The canonical contact record is the security.txt at
https://runseal.tech/.well-known/security.txt and the policy page
is https://runseal.tech/trust-center.html. Preferred language:
English.

Please include what you ran, the receipt or evidence pack involved
if any, and the exact verifier output. A receipt that should verify
and does not, or one that verifies and should not, is a finding
worth sending on its own.

## Scope

- The local runner is a namespace-isolated process, not a microVM.
  An escape from the namespace boundary (the guest reaching the
  host filesystem, the signer, its key, or the network) is in
  scope and is the most serious class of report here.
- Verification is offline. Forgery of a receipt or an evidence pack
  that passes `runseal verify` or `runseal verify-pack` is in
  scope.
- The hosted service is not live yet. Reports about hosted behavior
  are about the published spec in ARCHITECTURE.md.

## Supported versions

The latest release on PyPI (the `runsealtech` distribution) is the
supported version. Fixes ship in the next release; there is no
backport branch. Runseal offers no bug bounty.
