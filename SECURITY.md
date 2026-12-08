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
- Hosted surfaces, stated exactly: the receipt registry at
  runseal-registry.netlify.app IS live (it stores and checks
  receipts; it never executes code and holds no accounts), and the
  order endpoints beside it create PayPal orders server-side. The
  hosted RUNNING service (the Firecracker fleet in ARCHITECTURE.md)
  is not live; reports about hosted execution are about that
  published spec.

## Supported versions

The latest release on PyPI (the `runsealtech` distribution) is the
supported version. Fixes ship in the next release; there is no
backport branch. Runseal offers no bug bounty.
