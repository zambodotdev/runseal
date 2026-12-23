# Egress, credentials and sessions: the spec as implemented

This is the honest spec of the local package today (runsealtech
0.6.11), written from the code, not from the roadmap. Where a
capability belongs to the hosted service, it says so in one plain
line. The same text, in page form, lives at
https://runseal.tech/security-and-isolation.

## Egress

- The local package has exactly one egress posture: **deny-all**.
- On hosts that can create namespaces (the normal Linux case), the
  guest runs in its own network namespace: no external interfaces,
  loopback down. Denial is structural, not a proxy rule. As a second
  layer for libraries that honor them, the proxy environment
  variables point at a dead address.
- **There is no allowlist in the local package yet.** A guest cannot
  be granted one host, one registry, or any destination. Egress
  allowlists are a hosted-service feature (Pro tier, see
  PRICING.md), not shipped locally.
- Fallback mode (hosts where namespaces cannot be created): only
  the dead proxy variables apply, and direct socket connections are
  NOT blocked. The receipt says exactly that in its egress record
  and environment fingerprint. The standard profile permits this
  fallback and labels it; the sealed-eval profile refuses it and
  produces a NO VERDICT run instead.
- Egress attempts are not observed by the local package: there is
  no host-side tap on a namespace with no interfaces. The receipt's
  egress record states this instead of inventing a log. What the
  receipt does bind, cryptographically, is the policy itself: the
  `policy` object and its `policy_sha256`, and the egress record's
  `egress_sha256`.

## Credentials

- The guest's environment is minimal and fixed: PATH, LANG, TZ,
  RUNSEAL_SANDBOX, RUNSEAL_RUN_ID, and the dead proxy variables.
  Nothing is inherited from the host environment; a secret in the
  host shell does not exist inside a run.
- The signing seed and the signer token live in RUNSEAL_HOME
  (directory mode 0700, files 0600) and are held only by the signer
  daemon, a separate process. Inside a run, the guest cannot see
  that directory (a tmpfs cover in its mount namespace), cannot see
  the daemon (its own PID namespace), and runs under a dropped uid
  where the OS allows.
- **There is no credential brokering in the local package yet.**
  The sandbox cannot fetch a secret on the guest's behalf or inject
  one the guest cannot read. Brokered secrets are a hosted-service
  feature (Pro tier), not shipped locally. If guest code needs a
  value today, the caller passes it in `inputs`, where it is sealed
  into the receipt like everything else; do not pass secrets you do
  not want recorded.
- Host-side trust, stated plainly: any process running as your own
  user, outside a Runseal run, can ask your signer to seal, the same
  trust you extend to an ssh-agent. The guest inside a run cannot
  reach any of it.

## Sessions and persistence

- The local package has no sessions. Every run is a single
  execution in a fresh temporary working directory, which is wiped
  when the run ends. Output file contents are returned in the
  receipt (bounded per file and in total) before the wipe.
- **There is no artificial session cap in the local package.** A
  run lasts as long as its caller-set timeout: the Sandbox timeout
  (10 seconds by default in the MVP API), settable per sandbox and
  per run. No platform clock kills a local run early; the limit is
  yours, stated in your code, and the receipt records the run's
  actual duration and whether it timed out.
- What persists between runs is the evidence: receipts you keep,
  plus the transparency log and the metering ledger in
  RUNSEAL_HOME.
- Hosted tiers, as sold on the pricing page and labeled production
  there (the hosted service is not live yet): Hobby sessions up to
  1 hour, Pro with no session cap. Those are the terms the hosted
  service launches with, not a description of this package.

## Verdicts and infrastructure failure

- Every receipt carries an `outcome`. `completed` means the guest
  actually ran; its exit code and timeout state are recorded as
  they happened. `no_verdict` means the sandbox itself failed:
  namespace setup failure, process spawn failure, namespaces
  unavailable in sealed-eval mode, or the grader step failing.
- A no-verdict run is never a score of 0 and never a pass. The
  verifier states NO VERDICT next to its authenticity result, the
  CLI exits 3, and replay refuses to compare against it.
- If the signer itself is unavailable, no receipt can be produced
  at all (an unsealed claim would be worthless). The library raises
  `runseal.InfraFailure` and the CLI prints NO VERDICT and writes
  nothing.
