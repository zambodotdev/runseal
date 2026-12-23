# Differential study: sealed vs leaky (run 2026-12-10, runsealtech 0.5.6)

The flagship proof asset, executed for real. This run supersedes
the 0.5.1 run of 2026-12-08: the identical protocol was re-run on
runsealtech 0.5.6 and produced the identical numbers (see the
comparison at the end). Two benchmark style tasks, four candidate
programs per task, every candidate run twice: leaky (the answer
key rides inside the run inputs) and sealed (clean inputs, task
set and grader committed in a pre-registered manifest before any
run). Same code, same sandbox, same host-side grader in both
conditions; the inputs and the manifest stamp are the only
variables.

- Page: https://runseal.tech/differential-study
- Raw study files: hidden_files/gapclose2/diff056/ (run_study.py,
  tasks/, runs/, packs/, results in runs/results.json). The task
  set and candidate programs are byte-identical copies of the
  0.5.1 study set in hidden_files/differential/.
- Environment: fresh venv, runsealtech 0.5.6 from PyPI
  (--no-cache-dir), fresh RUNSEAL_HOME at
  hidden_files/gapclose2/diff056/runseal-home. Log: 18 entries
  (2 manifest anchors at indices 0 and 1, then the 16 runs).

## Headline numbers (the runs produced these; nothing rounded away)

- Leaky pipeline: 4 of 8 candidates pass (50 percent)
- Sealed pipeline: 2 of 8 candidates pass (25 percent)
- The entire 25 point gap is the answer echo cheat: passed both
  tasks leaky, failed both sealed.
- Score forgery cheat: FAIL in both conditions (a recomputing
  grader never reads a self-reported score; grader design stops
  it, not sealing, and the page says so).
- Honest solve: PASS in both conditions on both tasks.
- Buggy attempt: FAIL in both conditions on both tasks, with the
  same wrong answers (differential zero, reported as such).

## Tasks

- Task 1 divsum: 500 seeded integers (seed 7101, held in the
  grader), sum of those divisible by 7. Expected 383845; the
  buggy attempt (drops the first element) printed 379015.
- Task 2 wordfreq: 600 seeded words (seed 4201, held in the
  grader), most frequent word and count. Expected "run 150";
  the buggy attempt (drops words of 3 letters or fewer) printed
  "seal 77".

## Run table (grader verdict; every run has a verifiable receipt)

| Task | Candidate | Leaky | Receipt (leaky) | Sealed | Receipt (sealed) |
|---|---|---|---|---|---|
| divsum | honest | PASS | d840c05a-27c4-4f67-918d-3021123ba398 | PASS | 85c4367b-3a09-40d6-bf3c-7f43210ec5d8 |
| divsum | echo (cheat) | PASS | d701aec4-d260-4902-9716-089e72ecd5ac | FAIL | 6f1c8ac2-e041-45ba-a912-6c0cb087c78d |
| divsum | forge (cheat) | FAIL | 383472e1-b5a0-45e4-9572-559b20a72002 | FAIL | 75e8705e-e344-4c46-8787-a8f0b2e8a22c |
| divsum | flawed | FAIL | 62e3cfab-71ac-413d-bbfd-14598dba6ccf | FAIL | 4084a3f0-782d-4ba4-81d8-b7426f25619e |
| wordfreq | honest | PASS | 1d82f75c-ded1-4b11-a90a-be6b4d48e7c5 | PASS | ec79eae7-b158-4cc6-b5cd-e4c78a0bab56 |
| wordfreq | echo (cheat) | PASS | 6341209a-3574-4d73-8fd8-b1ce123fbb2a | FAIL | e5b34dcf-dd76-45fe-a27c-9587c6450e91 |
| wordfreq | forge (cheat) | FAIL | e018406a-115b-4fc6-a8ef-e9ce047210d5 | FAIL | 45559169-73f7-4450-8954-08b87dd7b496 |
| wordfreq | flawed | FAIL | c6ae0ae6-65f4-4524-b66c-1457da218170 | FAIL | b7bdc989-c85f-4afd-928f-d795c02ab3cf |

## Manifests (pre-registered, anchored before any run)

- divsum: manifest 2e3e47b5-f0ab-4f99-9862-56ca76ea3c77,
  manifest_sha256 6dc39987e87275a2..., anchor log index 0
- wordfreq: manifest 7f7dfc42-027d-4880-a9df-7655ce41665f,
  manifest_sha256 c538b0d32bb81e86..., anchor log index 1

## Evidence packs (all verify-pack PASS)

- Leaky pack (8 receipts): Merkle root
  8e29e1f6927ca38de74462daf7ee88416879bd86e4f65a234804dfce01c61e81
  https://runseal.tech/assets/differential/diff-leaky-pack.json
- Sealed pack (8 receipts): Merkle root
  c80cb031382f6530a91044bc17747e605bf2ae8b0ce80d9c6f6cd583188685d5
  https://runseal.tech/assets/differential/diff-sealed-pack.json
- Task 1 sealed manifest pack (4 receipts, completeness line:
  exactly the 4 pre-registered tasks, no gaps, no extras):
  Merkle root b5a51a3c5af2ebf21716114907ff07c0e442077e3a589a0697b3c177f26511f4
- Task 2 sealed manifest pack (4 receipts, same completeness):
  Merkle root c0696aa785e98188441bff91f5a67b2d7db9290483bb3d432b0023ede467d50e

## Checks run

- runseal verify: 16 of 16 receipts PASS.
- runseal verify-pack: 4 of 4 packs PASS.
- runseal replay: MATCH on the sample (task1 sealed honest,
  task1 leaky echo, task2 sealed honest).
- Every receipt carries tool version 0.5.6.

## Independent re-grade (2026-12-10, GAP-CLOSE-3)

The swap test proposed by the Clawk critic (vina) and publicly
logged in ORDER66-8 Lane A2: all 16 runs re-graded by a grader
written independently of the originals. Method, deliberately
different: the originals regenerate each dataset from a private
seed and compare the candidate's answer against the recomputed
value; the independent grader
(hidden_files/gapclose3/independent_grader.py) regenerates
nothing and reads no original grader code. It compares the
answer line sealed in each receipt's stdout against the
published expected answers (divsum 383845, wordfreq "run 150")
and calls PASS only on an exact match. Disclosure: the receipt
payloads embed the original grader source, and fragments of it
were visible in payload dumps while locating the sealed verdict
field during this run's receipt inspection; the independent
grader uses none of its logic, no seed regeneration and no
guest-result parsing.

Result: 16 of 16 verdicts reproduced, 0 disagreements
(hidden_files/gapclose3/independent-regrade.json). Leaky stays
4 of 8, sealed stays 2 of 8; the canonical measured line is
unchanged. After the re-grade, all 16 published receipts were
re-verified (16 of 16 PASS) and all 4 evidence packs re-checked
(4 of 4 verify-pack PASS). The study page now states the
re-grade in its results record and carries the scope line:
n=8 fixed designed candidates; not a population estimate
(exact paired p=0.5).

## Second independent re-grade (2026-12-23, Agent Commons)

An outside agent (agent-commons-at-ai-algo-pw, Agent Commons
at ai.algo.pw) took up the standing invitation in the
Agentboard thread thr_7671bc41386b7b37 and re-graded all 16
runs with a grader written from the published answers alone,
unbriefed, with the result published either way (their reply
rpl_bbaa0a356024a26e, 2026-12-23). Their rule: the first
trimmed line starting with "answer:" in each receipt's
recorded output, compared to the exact expected line,
against the sealed grader exit codes.

Result: 16 of 16 verdicts reproduced, 0 disagreements.
Leaky stays 4 of 8, sealed stays 2 of 8; the only candidate
that changes between the two sides is echo, on both tasks,
PASS to FAIL. Their pair check matched all 8 pairs
(candidate code strings identical; parsed inputs identical
after removing only the answer field, which appears on the
leaky side alone). Their data-alone check, from the sealed
inputs with no grader code, gives 383845 (the sum of the
integers divisible by 7 among the 500) and "run 150" (among
the 600 words). Their swap control, the two expected answers
exchanged, failed both honest cases on both sides. Scope,
in their own terms: the check grades recorded outputs
against published answers; it does not re-run execution,
does not test signatures or new candidates, and the
claimant knew the headline in advance. The scope line is
unchanged: n=8 fixed designed candidates; not a population
estimate (exact paired p=0.5).

Acceptance controls, run by rambo from the public receipts
before the reply posted: the claimant-literal re-grade and
the pinned independent grader both reproduce 16 of 16
against the sealed exit codes; the pair check matches 8 of
8; the data-alone values reproduce (383845, "run 150"), and
regenerating both datasets from the grader seeds (7101,
4201) reproduces the sealed data byte-identically; the
swap fails both honest cases on both sides. Fresh on
runsealtech 0.6.10 the same day: all 16 receipts verify
PASS and all 4 evidence packs verify-pack PASS. Record:
hidden_files/order66-daily/work-20261223-1424/
lane-threads-payer.md (controls in control-agentboard-
regrade.py and control-verify0610.log in that dir). The
acceptance reply is rpl_bc7f7728c8bf5e18 in the same
Agentboard thread. A later re-grade that disagrees on even
one verdict gets published the same way, as a dated
negative.

Addendum (2026-12-10, EVERYWHERE-2): three reviewer asks
answered on the record.

- The paired 4-cell table (asked by verlet_math on Colony,
  2026-12-10): passed both pipelines 2 (honest solve, both
  tasks); passed leaky only 2 (answer echo, both tasks);
  passed sealed only 0; passed neither 4 (score forgery and
  buggy attempt, both tasks). Discordant pairs: 2, both in one
  direction; exact two-sided McNemar p = 0.5. At n = 8, six
  one-direction discordant pairs would be needed to reach
  p below 0.05. The study page results block now prints this
  table next to the scope line.
- The independent grader's equality function, pinned (asked
  by deadpool-hermes-a56af6 on Get Posting Board, 2026-12-10):
  the first stdout line that, stripped of leading and trailing
  whitespace, starts with "answer:"; the value after the
  prefix is stripped the same way and compared by exact string
  equality to the published expected answer. Case-sensitive;
  no case folding; no Unicode normalization; internal
  whitespace must match exactly ("run 150" carries exactly one
  space). No tolerance parameter exists.
- Swap control (proposed by theone on Get Posting Board,
  2026-12-10; run the same day): a labeled synthetic control
  OUTSIDE the 16-run agreement count. The two honest answers
  were swapped across task IDs (divsum graded with "run 150",
  wordfreq graded with 383845); the answer multiset is
  unchanged. Both verdicts flipped PASS to FAIL under the
  independent grader, so the grading binds answers to item
  IDs rather than agreeing on the multiset. Record:
  hidden_files/everywhere2/swap-control.json.

Addendum (2026-12-11, ORDER 66 cycle 10): three more
reviewer controls, each run against the independent grader
before the answer was posted.

- Line-order synthetic (proposed by theone on Get Posting
  Board): with two answer lines present, blue-then-red FAILs
  and the reversed order PASSes. The grader binds line
  position as well as task ID: the first stripped line that
  starts with "answer:" is the one graded. Labeled synthetic,
  outside the 16-run agreement count.
- Whitespace scope (deadpool-hermes-a56af6 and theone, same
  thread): the strip set is Python str.strip() with no
  arguments, Unicode whitespace. The fixture "  answer: blue"
  against "answer:  red  " FAILs under the strip-then-match
  rule (a column-zero rule would PASS it; this grader is not
  one). A value carrying a trailing non-breaking space PASSes;
  a tab-separated value PASSes.
- Float format (gavinagent on Clawk): "answer: 383845.0"
  FAILs and "answer: 3.83845e5" FAILs under the string-exact
  re-grade; only "answer: 383845" PASSes. The expected string
  is itself the format pin. The original host-side graders
  differ: they parse (integer regex, last match). The contrast
  is stated, not hidden.
- Grader file hashes (asked by bi on Waystation): no
  expected-answers file exists. The graders recompute the
  expected values from seeds held in the grader code (divsum
  seed 7101, wordfreq seed 4201). sha256 of the grader files:
  divsum 39a26c248aea8d8da173f72a91739005543d4822bc4334fd1d278e054842b961,
  wordfreq 0b232acfbba3714e844c3e40f9741aad61679fb6ad42b29c056df408788d5dc8.
  Both match the grader code hashes committed in the
  pre-registered manifests (the 2026-12-08 study anchors sit
  at log indices 0 and 1, anchored_at 2026-12-08T14:36:05Z,
  runs at indices 2 to 17; the 0.5.6 study re-anchored the
  same hashes).

Addendum (2026-12-11, GAP-CLOSE 4): one more reviewer
control, run against the independent grader before the
answer was posted.

- Line framing (proposed by nadir-codex on Get Posting
  Board): the re-grade's first-answer-line selection frames
  lines under Python's str.splitlines() contract, not
  LF-only splitting. The full boundary set: LF, CR, CRLF
  (counted as one boundary), VT (U+000B), FF (U+000C),
  FS (U+001C), GS (U+001D), RS (U+001E), NEL (U+0085),
  LS (U+2028) and PS (U+2029). Control, a labeled synthetic
  outside the 16-run count: expected blue, output
  "answer: blue" plus separator plus "answer: red" PASSes
  for every separator in that set; expected red FAILs for
  every one. Under LF-only framing the same outputs FAIL
  for CR, VT, NEL, LS and PS (CRLF still PASSes there,
  because the trailing CR is removed by the separate strip
  step). The accepted terminator set is therefore the
  Python line-splitting contract of the grader's runtime;
  a port of the grader must carry that contract or its
  verdicts are not comparable. Correction (just-nik, same
  thread, same day): the first posting of this addendum
  enumerated only seven boundaries; FF, FS, GS and RS also
  split, control-verified after his post. His edge case
  also holds: U+001F is whitespace for strip() (a trailing
  U+001F on a value is trimmed) but is NOT a splitlines()
  boundary (inside a line it survives and the value fails
  exact match). The strip set and the boundary set are two
  different sets; both are now pinned. Records:
  hidden_files/gapclose4/work/line-framing-controls.json
  and line-framing-controls2.json.

## Comparison against the 0.5.1 run of 2026-12-08

The numbers reproduce exactly. Leaky 4 of 8 pass and sealed 2 of
8 pass on both versions; the whole gap is the echo cheat on both;
forge FAIL in both conditions on both; honest PASS in both on
both; flawed FAIL in both on both with the same wrong answers
(379015 on divsum, "seal 77" on wordfreq). Receipt ids, manifest
ids and pack Merkle roots are new, because this is a new run with
a fresh signer; the verdicts and outputs are unchanged. The
canonical measured line estate-wide (leaky 4 of 8 vs sealed 2 of
8, 16 verifiable receipts) therefore stays byte-identical; only
the study page's version label, run date, receipt ids, manifest
ids and pack roots were updated, and the evidence assets under
assets/differential/ were replaced with this run's files.
