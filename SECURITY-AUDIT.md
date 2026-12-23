# Runseal Security Audit

Audit scope note, updated 2026-12-23: sections 1 to 12 below covered runsealtech 0.5.1 (the scope text names the 0.5.0/0.5.1 builds it ran against). Section 13 is the 2026-12-23 swarm re-audit of runsealtech 0.6.10, with its fixes shipped in 0.6.11. The current release is runsealtech 0.6.11; every fix is also listed in the changelog.

Date: 2026-12-08. Auditor: the Runseal security swarm (first-party,
adversarial). Scope: the shipped `runsealtech` 0.5.0 package from
PyPI, the live receipt registry and order endpoints at
runseal-registry.netlify.app, the runseal.tech site estate, and the
GitHub repository. Method: the shipped build was installed into a
fresh venv and attacked as a black box; the site and endpoints were
probed live. No order was ever captured, nothing was paid, no email
was sent, and no credential value appears anywhere in this report.

Verdict counts: 3 defects broke and were fixed (one package defect
class, one registry defect class, one site defect class), 1
hardening gap fixed, 1 schema laxity fixed, 1 stale security claim
fixed. Everything else attacked held. The closing section lists,
honestly, what still stands between Runseal and "impossible to
break."

## 1. Package: guest escapes (0.5.0, shipped build)

Test host posture: isolation mode "namespaces", guest uid dropped
to nobody (65534), unprivileged user namespaces enabled.

| Attack | Verdict |
|---|---|
| Read signer keys or token from the guest (any path) | HELD: the guest root contains only bin, dev, etc, lib, lib64, proc, sbin, tmp, usr, work; the signer home does not exist in the guest filesystem |
| Environment leakage | HELD: guest env is exactly the 6-key allowlist (PATH, LANG, TZ, HOME=/work, RUNSEAL_RUN_ID, RUNSEAL_SANDBOX) |
| /proc snooping, ptrace | HELD: only PID 1 (itself) visible; ptrace attach fails EPERM |
| Network egress (1.1.1.1:443, 8.8.8.8:53, 127.0.0.1:22, DNS) | HELD: all unreachable, loopback down, DNS fails |
| Writes to /etc, /usr, /root, /proc/sys | HELD: all blocked |
| Inherited file descriptors | HELD: nothing beyond 0/1/2, proven with the parent deliberately holding keys.json open |
| Reach the signer socket from the guest | HELD: unreachable |

## 2. Package: resource exhaustion

| Attack | Verdict |
|---|---|
| Fork bomb | HELD: capped at 255 forks, run completes and seals |
| CPU exhaustion | HELD: killed at the run timeout |
| Memory exhaustion | HELD with a caveat: RLIMIT_AS (4 GiB) is enforced and the run ends with a receipt, but resident pressure can still push the host toward its OOM killer up to that cap |
| Disk exhaustion | **BROKE (0.5.0), FIXED in 0.5.1.** RLIMIT_FSIZE read back inside the guest as unlimited; the guest /tmp and /dev/shm tmpfs mounts carried no size cap (a guest wrote a full 1 GiB file to /tmp); /work writes were bounded only by host free disk (the guest filled the test host's disk to ENOSPC). No data leaked and nothing escaped; the break is local resource exhaustion. Fix: RLIMIT_FSIZE of 512 MiB on every guest write (workdir, tmpfs, and the redirected stdout/stderr capture files), tmpfs size caps (512 MiB /tmp and /dev/shm, 16 MiB /dev, 64 MiB root skeleton). Re-attack against the shipped 0.5.1 wheel: a 600 MiB write to /tmp stopped at exactly 536870912 bytes and the run completed; the in-guest RLIMIT_FSIZE reads back 536870912; a single-file write past a test-shrunk cap stops and the run fails instead of filling the disk |

## 3. Package: output collector

| Attack | Verdict |
|---|---|
| Symlinks in /work pointing at keys.json, signer.token, /etc/shadow | HELD: absent from receipt outputs entirely, not even as hashes |
| FIFO planted in /work | HELD: skipped, no hang (0.3 s) |
| Hardlinked file pair | HELD: both skipped |
| 200 MB sparse output | HELD: hash/content truncation flags set, bounded memory |
| Output count flood | HELD: collection caps hold (51 outputs collected under caps) |

## 4. Signer daemon

| Attack | Verdict |
|---|---|
| Bad or absent token on ping, pubkey, seal, shutdown | HELD: all refused |
| Garbage bytes on the socket | HELD: swallowed, daemon alive and correct afterwards |
| Unterminated oversized request | **HARDENING GAP (0.5.0), FIXED in 0.5.1.** The read loop buffered without a size cap: a 32 MiB newline-less stream grew daemon RSS from about 7.3 MB to 50,396 KB while held open. Same-user processes only (the socket sits in a 0700 directory at 0600, the documented ssh-agent trust model), so this was hardening, not a boundary break. Fix: 64 MiB message cap in both directions; oversized connections are dropped. Re-attack against 0.5.1: an 80 MiB flood left RSS flat at 7,272 KB, the connection was dropped at the cap, and the daemon stayed alive and answered a signed ping (protocol 2, version 0.5.1) |

## 5. Receipt forgery (offline verifier)

All against `runseal verify` on the shipped build.

| Attack | Verdict |
|---|---|
| Payload tamper (edit stdout, keep signature) | HELD: FAIL |
| Signature swapped from a second receipt by the same signer | HELD: FAIL |
| output_hash spliced from another receipt | HELD: FAIL |
| Algorithm downgrade (none, EdDSA, ed25519, HS256) | HELD: FAIL |
| Missing or empty signature | HELD: FAIL |
| Attacker signature prepended | HELD: FAIL (signer-record check) |
| exit_code edited after sealing | HELD: FAIL |
| Provenance swapped | HELD: FAIL |
| Future created_at | HELD: FAIL |
| Transparency anchor edited | HELD: FAIL |
| Extra valid attacker signature appended | PASSES, harmless by construction: identity is governed by the first Ed25519 entry plus the committed signer record; the appended entry changes neither |
| Full self-sign (tampered payload, every hash recomputed, re-signed with an attacker key, signer record rewritten) | PASSES unpinned verification, FAILS when pinned to the genuine key, FAILS replay (DIVERGED), FAILS against the real transparency log. This is the inherent property of a receipt sealed under its own carried key: unpinned verification authenticates the key the receipt carries, not a specific operator. Pinning, replay, and the log are the binding layers, and the docs say so |

## 6. Transparency log tampering

| Attack | Verdict |
|---|---|
| Edit a statement in one entry | HELD: FAIL |
| Swap two entries | HELD: FAIL |
| Truncate the tail | HELD: FAIL |
| Recompute the whole forward chain after tampering | HELD: FAIL (the receipts' own anchors catch the recomputed chain) |

## 7. Evidence packs

| Attack | Verdict |
|---|---|
| Honest manifest pack (baseline) | PASS, as required |
| Builder asked for an incomplete set against a manifest | HELD: builder refuses |
| Hand-crafted omission against a manifest | HELD: FAIL, naming the missing task |
| Stale checkpoint replayed against a longer log | HELD: FAIL (checkpoint count vs commitment) |
| Whole-log claim with no anchor | HELD: FAIL |
| Foreign chain segment (second signer) | HELD: FAIL |
| Coverage tamper | HELD: FAIL |
| Receipt tampered inside a pack | HELD: FAIL |
| Manifest tampered | HELD: FAIL |
| Omission from a pack with NO manifest | PASSES, by design: without a manifest the pack makes no completeness claim. This is the product's published honesty line, recorded here as a known boundary, not a defect |

## 8. CLI hostile inputs

16 hostile invocations (missing file, directory, non-JSON, JSON
list/string, malformed JSON, 4000-deep nesting, 20 MB junk,
/etc/passwd, the signer's own keys.json, a forged receipt with a
pin, replay of the self-signed forgery, verify-pack on junk): all
exit 1 (genuine receipt: 0) with plain-language errors, zero
tracebacks, and no file-content leakage (keys.json is rejected by
missing-member names only; no key material is ever echoed). A
malformed base64 pin fails closed. **All HELD.**

## 9. MCP server hostile inputs

Non-object requests (array, string, number) get -32600; garbage
lines are skipped and the next ping answers; non-string code,
string timeout, and bad language return isError results; a timeout
of 999999 clamps with a note; 5 MB of code runs; a 25 MB non-JSON
line produces no response and no crash; unknown methods get
-32601; notifications get no response; the server exits cleanly.

One laxity: **run_code accepted `inputs` as a list and sealed it,
though the schema says object. FIXED in 0.5.1** (execute() requires
a JSON object). Re-check against 0.5.1: list inputs return
isError "inputs must be a JSON object, got list"; object inputs
still run and seal. Cosmetic and not fixed: an unparseable line
gets no -32700 parse-error response (spec deviation, zero
availability impact).

## 10. Live endpoints (runseal-registry.netlify.app)

Probed 2026-12-08 with curl. No order was captured; $0 moved.

| Probe | Verdict |
|---|---|
| POST /verify, genuine receipt | PASS, HTTP 200 |
| POST /verify, forged receipt sealed under an attacker key | PASS: the registry verifies the key the receipt carries (the section 5 property) and its response names exactly the checks it ran |
| POST /verify, tampered payload | FAIL |
| POST /verify, non-JSON or empty body | **BROKE (minor), FIXED in source, redeploy pending.** The live function returned HTTP 500 echoing the JSON parser's own message ("Unexpected token 'o', ... is not valid JSON"). No internals or env values leaked, but a client error must not be a 500 and parser text must not be echoed. Fix: hand-rolled body parsing returns 400 {"error":"invalid JSON body"}, and the top-level handler returns a generic 500 body. Proven locally against a blobs stub: garbage and empty bodies get the fixed 400 |
| POST /verify, JSON array or junk fields | FAIL verdict, HTTP 200, clean |
| POST /receipts, tampered receipt | Refused (stored:false) |
| POST /receipts, genuine, then GET it back | Stored, HTTP 200 round trip |
| GET unknown receipt id | 404 {"found":false} |
| GET /receipts/..%2f..%2fetc%2fpasswd | HTTP 400, no traversal |
| 12 MB request body | HTTP 400 (platform limit), no 500 |
| POST /api/order with a client-supplied amount of 0.01 | HELD: the order was created at the server-side table price (status CREATED); the client's amount was ignored. Not captured; no charge |
| POST /api/order, unknown item, missing item, non-JSON | 400 {"error":"unknown item"} |
| POST /api/order/capture, fabricated order IDs | 502 {"error":"capture_failed"} or 400 {"error":"bad orderID"}: clean failures, no internals, no charge possible |
| Wrong methods (DELETE, PUT, GET on POST routes) | 404 |
| Response headers on the registry | Strict-Transport-Security and X-Content-Type-Options: nosniff present |
| CORS preflight from an unrelated origin | Access-Control-Allow-Origin: * on all routes. By design for a public receipt registry; the order endpoints are also *, and order creation is unauthenticated by design (creation alone moves no money). Recorded as a posture fact |
| GET /stats | Clean shape: receipts_stored, receipts_verified counts only |
| Unknown routes (/admin, /.env, capture/extra) | Netlify's default 404 page; no internals |

One further registry defect, found by code review and proven
locally: **the registry never bound the receipt's outer output_hash
to the signed payload.** A genuine signed payload re-wrapped with
an arbitrary output_hash verified PASS and was stored. FIXED in
source: a fourth check, "output hash matches payload," now runs
for AER-1 receipts. Local proof: genuine PASS (4 checks),
re-wrapped output_hash FAIL, missing output_hash FAIL, store of a
re-wrapped receipt refused. The fix ships in the rebuilt deploy
zip and takes effect on the next redeploy (see Open items).
4. **runsealtech 0.6.11 (2026-12-23)**: the section 13 fixes:
   report skipped-duplicate rows with a nonzero exit while any
   handed file is skipped, the grader copy entry cap, empty pin
   refusal, MCP string receipts and NO VERDICT surfacing, signer
   daemon version takeover, and the license month-boundary
   settlement. The claim service fixes (the per-ID guard and the
   annual term gate) are built into the claim worker source and
   ride its next deploy; they are not live until that deploy and
   the live race retest pass.

## 11. Site (runseal.tech)

| Check | Verdict |
|---|---|
| Secret sweep over site/, the git tree, and the registry tree | CLEAN: no secret values anywhere. The PayPal client secret appears only as an environment variable NAME in the function source and config, plus a short stub value in a local test fixture. The client-id in page source is a public identifier by design |
| Mixed content | CLEAN: zero http:// subresources in the estate |
| security.txt | Accurate: live file matches the repo copy; contact, policy page, expiry and canonical URL all present and consistent with SECURITY.md |
| Browser demo execution | **BROKE, FIXED (site commit, see Fixes).** playground.html and index.html ran code a visitor pasted via new Function in the page's own realm: pasted code had the page's full DOM, storage, cookies, and network access as the runseal.tech origin. Reproduction: paste `document.title = "PWNED"` (or any DOM/storage read) into the demo before the fix and it executes against the real page. Fix: demo code now runs through assets/demo-runner.js inside a sandboxed iframe with an opaque origin (sandbox="allow-scripts", no allow-same-origin) whose document carries Content-Security-Policy: default-src 'none', so demo code can reach neither the page, nor its storage, nor the network; a 5 second watchdog tears down a runaway run. No new Function remains in any page realm (grep-verified across both trees) |
| Clickjacking / security headers | GitHub Pages serves no X-Frame-Options, CSP, X-Content-Type-Options, or HSTS header for the site, and Pages offers no way to set them. The site holds no sessions or credentials and the PayPal buttons are cross-origin iframes, so the exposure is redress of public pages. Recorded honestly; not fixable on Pages |

## 12. Repository and supply chain

| Check | Verdict |
|---|---|
| Zero-dependency claim | PROVEN from the shipped wheel metadata: no Requires-Dist at all, for 0.5.0 and 0.5.1 |
| GitHub release v0.5.0 asset digests vs PyPI vs local dist | MATCH (re-verified 2026-12-08) |
| 0.5.1 dist hashes vs PyPI after upload | MATCH (wheel sha256 f97d11376d4863510f6e032935d6bdfa589b031ffc663cb82ab450b487607923, sdist sha256 4504c4de94f7a2aab0d1aa6c79291b1ca09198bc6014bd19cfc0b963208f5d55) |
| SECURITY.md claims vs the code | One stale claim found and FIXED: "The hosted service is not live yet" now states the exact split (the receipt registry is live and executes no code; the hosted running service is not live) |
| Test suite | 133 tests pass against the fixed source (128 pre-existing plus 5 new in tests/test_051.py), and the shipped 0.5.1 wheel was installed fresh and re-attacked (section 2, 4, 9) |

## 13. Swarm re-audit, 2026-12-23 (0.6.10 attacked; fixes in 0.6.11)

A three-lane first-party swarm (attack, cold use, line-by-line
audit) re-ran the batteries against the shipped 0.6.10 build and
the live services. Only what was actually exercised is recorded
here.

| Attack or check | Verdict |
|---|---|
| Grader output copy symlink escape (privately reported by Stormproof, fixed in 0.6.10), re-raced: two racing batteries of 40 interleaved iterations each against the grader copy | HELD in 0.6.10: 0 leaks |
| Receipt tamper battery on 0.6.10 (stdout, exit code, code, inputs, grader fields, hashes, timing, signer record, metadata) | HELD: every mutation FAILs by name |
| Signature battery (foreign key, swapped, truncated, missing, garbage, signer-record swap) | HELD: all FAIL |
| Evidence pack battery (member tamper, omission, extra member, merkle tamper, foreign pack) | HELD: all FAIL on the pack fingerprint; verify-pack pinning accepts the genuine signer and refuses a foreign one |
| Report handed two files sharing one receipt id | **BROKE (integrity of the report, not of a receipt): the second file was dropped silently, order-dependently. FIXED in 0.6.11**: the duplicate gets a SKIPPED row naming the conflict, is excluded from the pass and fail counts, and the report exits nonzero while any handed file is skipped |
| Grader output copy entry count | **GAP: no entry cap while the output collector caps at 1,024. FIXED in 0.6.11**: the copy mirrors the cap and the grader record counts any entries left out |
| Empty pin value on verify and verify-pack | **GAP: an empty pin was treated as no pin. FIXED in 0.6.11**: refused with a clear error in the CLI and the library |
| MCP verify tool handed a receipt as JSON text | **GAP: refused, though the CLI accepts the same receipt. FIXED in 0.6.11**: the string form is parsed and returns the identical structured verdict |
| MCP run tool on a NO VERDICT run | **GAP: the error line was dropped, so an MCP client saw a bare result. FIXED in 0.6.11**: the result carries the NO VERDICT line in an error field |
| Signer daemon reuse across package versions | **GAP: a protocol-compatible daemon from an older version kept stamping receipts after an upgrade. FIXED in 0.6.11**: a version mismatch replaces the daemon |
| License reserve and release across a month boundary | **GAP: a run held in one month and released in the next settled against the wrong month. FIXED in 0.6.11**, with a cross-month regression test |
| License battery (expired, forged signature, wrong key, clamped allowance, foreign plan, missing signature, taste edit) | HELD: every case invalid or expired as designed; the taste counter remains editable by the install's own user, the conceded property recorded in section 5's terms and never claimed otherwise |
| Claim service, five concurrent claims on one payment ID (live) | **BROKE: four licenses minted. FIXED in source** (a per-ID serialized guard; the local suite fails the race checks on the pre-fix code and passes on the fix). The fix is packaged and rides the next claim deploy; until that deploy lands the live worker still races, and this item stays open on live evidence |
| Claim service, annual subscription re-claim | **GAP in source: the monthly re-claim gate paired with a 366-day term let one subscription ID mint a fresh annual license every month. FIXED in source** with regression tests; rides the same deploy |
| Bulk verify caps (taste 10, Starter 25, Pro 500, Eval 10,000 per call) | HELD: enforced server-side; an over-cap batch is refused |
| Agent-facing metadata still routing plan claims to an email address | **BROKE (estate): eight served metadata files named a retired email claim route. FIXED**: plans claim on the claim page; the email route remains only for the verdict run, support and trial enrollment, which are live routes |

Open items 1 to 10 below stand as written, with two updates:
item 1 (the registry redeploy) is CLOSED by the swarm's live
battery on 2026-12-23: the re-wrapped receipt now FAILs live
on the "output hash matches payload" check, and a malformed
JSON body returns the fixed 400 {"error":"invalid JSON body"}
instead of the old 500 parser echo, so the patched functions
are the live ones (the redeploy landed at some point after
this audit was written; the freeze on NEW Netlify deploys
stands). Item 2 is partly closed: the
homepage demo was exercised in a real browser on 2026-12-23
(sealing on arrival, the tamper flip to a FAIL verdict naming
the changed field), with the phone-width verdict pass still
owed.

## Fixes shipped

1. **runsealtech 0.5.1, live on PyPI at the time** (the current release
   is runsealtech 0.6.11): guest disk caps (RLIMIT_FSIZE 512 MiB; tmpfs size
   caps), signer daemon 64 MiB message cap, execute() rejects
   non-object inputs, tests/test_051.py, changelog entry in
   docs/changelog.html.
2. **Site demo sandbox fix**: assets/demo-runner.js plus wiring in
   index.html and playground.html, in both the site source and the
   deploy tree; committed with the SECURITY.md correction and the
   0.5.1 source in the runseal repository.
3. **Registry functions patched**: output-hash binding check,
   fixed 400 body for malformed JSON, generic 500 bodies in both
   functions. The deploy zip was rebuilt
   (registry/runseal-registry-netlify.zip) and DEPLOY.md carries the
   addendum. **This one needs a redeploy to go live** (Open items).

## Open items: what still stands between Runseal and "impossible to break"

1. **The registry redeploy.** The patched Netlify functions are
   built, locally proven, and zipped, but the live deployment still
   runs the three-check version with the old 500 error bodies until
   the parent redeploys the zip through the Netlify dashboard
   route. The output-hash re-wrap and the parser-echo 500 remain
   live until then. Both are bounded (no money, no secrets, no
   execution), and both fixes are ready to drop in.
2. **The demo fix has not been re-run in a real browser.** The
   re-attack was attempted twice in the headless rig available
   here; the rig hung in this sandbox both times and was killed.
   The fix is statically verified (wiring, grep, and the platform's
   documented sandbox/CSP model), but a live browser pass over the
   fixed playground and homepage demos is still owed.
3. **The local sandbox is not a microVM.** It is a
   namespace-isolated process; a Linux kernel namespace escape
   crosses it. The Firecracker production design is in
   ARCHITECTURE.md and is shelved under the standing no-billing
   rule.
4. **Unpinned verification proves the key, not the operator**
   (section 5). Anyone who verifies a receipt without pinning,
   replay, or the transparency log gets exactly what the check
   names say.
5. **No hard workdir quota.** Many small files in /work are bounded
   only by the host's free disk and the run timeout; the per-file
   cap is 512 MiB. A real quota needs cgroups or the microVM.
6. **Memory pressure.** RLIMIT_AS caps virtual space; resident
   pressure up to that cap is arbitrated by the host OOM killer.
7. **The signer is a same-user trust boundary** (the ssh-agent
   model, documented in the package). A process running as the same
   user and holding the token can request signatures.
8. **GitHub Pages cannot set security headers** (section 11).
9. **Registry rate limiting is platform-level only**, and CORS is
   * by design; both are recorded posture, not oversights.
10. **This audit is first-party.** No independent penetration test
    and no public bug bounty exist yet; SECURITY.md offers no
    bounty, and changing that is Brennan Zambo's call.
