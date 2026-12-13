# Runseal architecture

Two worlds, kept separate on purpose. What is live in this repo today
is an MVP that proves the receipt system end to end. What production is,
is a Firecracker fleet. Nothing in this document or anywhere in this
project describes the MVP as Firecracker, a microVM, or production
isolation.

## LIVE in this MVP (in this repo, tested)

- **Runner** (`runseal/runner.py`): Python and JavaScript executed in a
  subprocess inside fresh PID, mount and network namespaces (unshare),
  a fresh temporary directory, a minimal environment with no inherited
  secrets, egress deny-all enforced by the network namespace (no
  external interfaces, loopback down; dead proxy variables as a second
  layer), a uid drop to nobody where the OS allows, CPU and address
  space limits via `resource.setrlimit`, hard wall clock timeout,
  output file contents returned on the result (bounded) before the
  working directory is wiped. Where namespaces are unavailable the
  runner falls back to a plain subprocess and the receipt's isolation
  record says so, including that egress is then not enforced.
- **Host side recorder** (`runseal/receipt.py`): statement building
  runs inside the signer process. Hashes code, inputs, environment
  fingerprint (runtime versions, platform, isolation mode), stdout,
  stderr (text and raw byte hashes, with truncation flags), output
  files with contents (Merkle root over file hashes), the egress
  enforcement record and browser events, and builds an in-toto
  Statement in a DSSE style envelope.
- **Signer** (`runseal/signer.py`): a separate long lived daemon
  process, the only holder of the Ed25519 seed (pure Python, zero
  dependencies, RFC 8032 test vector covered). Keypair stored locally
  at `~/.runseal/keys.json` with 0600 permissions in a 0700 directory
  (or `$RUNSEAL_HOME`), loaded only by the daemon. Host code talks to
  it over a Unix socket with a per-install token; the runner hides the
  whole directory from guest code behind a mount namespace, and the
  daemon rebuilds every hash from content before signing. History:
  the first MVP kept the seed in the library process's reach and an
  independent audit (AUDIT-666.md, B1) proved guest code could steal
  it; the daemon split is the fix, and the attack is a regression
  test. Production moves the key to a KMS or HSM.
- **Transparency log**: append only JSONL, hash chained
  (each entry binds the previous entry hash and the statement hash).
- **Metering and ledger**: every run meters vCPU seconds and GiB
  seconds at $0.040 per vCPU hour and $0.012 per GiB hour and appends
  its exact billable amount to a local JSONL ledger.
- **Verifier** (`runseal/verify.py`, `runseal verify`): recomputes
  every hash, checks the signature over the DSSE pre-auth encoding,
  checks transparency self-consistency, and with `--log` checks the
  full chain. Fails loudly on tampered code, inputs, outputs or
  signature (all covered by tests).
- **Replay** (`runseal replay`): authenticates the receipt first (a
  receipt that does not verify is never executed and never matches),
  then re-executes code and inputs in a fresh sandbox and compares
  stdout, stderr, exit code, output files and the environment
  fingerprint. MATCH, DIVERGED or FAIL.
- **MCP server** (`runseal/mcp_server.py`, `runseal-mcp`): a zero
  dependency stdio MCP server with run_code and verify_receipt tools.
  This is the package server.json declares (PyPI: runsealtech).
- **Browser events section**: the receipt schema carries
  `browser_events` plus its hash, empty by default, so one receipt can
  cover code and browser actions in a single record later. Schema and
  hashing are live; a browser runner is not part of the MVP.
- **SDKs and shim**: Python `Sandbox.create()` / `run_code`, an E2B
  compatible shim, a JavaScript stub client over the local runner, and
  a read only `runseal migrate` scanner.

## Production architecture (the researched build, NOT live)

- **Hosts**: Hetzner bare metal. AX102 class (16 cores, 128 GB) at
  about EUR 259 per month is the scale unit. EU hosting gives the data
  residency story for free; US capacity via Hetzner US or Latitude.sh.
  Budget at current prices: Hetzner repriced twice in 2026, so plan at
  the high end of quoted ranges, never the stale figures.
- **Isolation**: Firecracker microVMs, own kernel per run. Reuse the
  E2B Apache-2.0 infra and envd patterns rather than writing a VMM
  layer. Warm pool plus snapshot restore from a golden template for
  fast starts, copy on write filesystems so fork is a metadata
  operation.
- **Receipt pipeline**:
  1. In-guest agent streams commands and hashes the workspace diff.
  2. Host side recorder, outside the guest (the trust boundary),
     records image digest, kernel and Firecracker versions, vCPU and
     RAM config, timing, and every egress connection from the host
     proxy. Default deny allowlist. Secrets are brokered at the proxy
     and recorded by name and hash only, never by value.
  3. Canonical receipt: RFC 8785 (JCS) canonical JSON in an in-toto
     Statement and DSSE envelope, the SLSA and Sigstore vocabulary
     enterprise security teams already verify.
  4. Signer: Ed25519 key in a cloud KMS or HSM, never reachable from
     the guest. Anchor each receipt, or an hourly Merkle root of
     receipts, in Sigstore Rekor, so receipts stay verifiable even if
     Runseal disappears.
  5. Verifier: the same open source, zero dependency CLI, plus the
     in-browser WebCrypto verifier on the site.
  6. Replay bundles on Eval and above: receipt plus pinned image
     digest plus inputs plus egress policy, re-executed and compared.
- **APIs and integrations, in order**: Python and TypeScript SDKs in
  the familiar `Sandbox.create().run_code()` shape, REST API, the
  OpenAI Agents SDK hosted sandbox client, LangChain and LangGraph
  tools, a CrewAI tool, and an MCP server (run, verify, replay as
  tools).

## Unit economics (from the research)

One AX102 at about EUR 259 per month comfortably hosts about 24
concurrent standard shape sandboxes (2 vCPU, 4 GiB) at 2:1 vCPU
overcommit with warm pool headroom. Raw cost is about EUR 0.015 per
sandbox hour at full utilization, about $0.03 to $0.05 at a realistic
30 to 50 percent fleet utilization, plus about $0.001 per run for
signing, storage and transparency anchoring.

Selling the standard shape at $0.128 per hour is 23 percent under the
E2B and Daytona rate of $0.166, and still leaves roughly 60 to 75
percent gross margin at 40 percent utilization. The bare metal versus
resold cloud gap is the entire margin story. These margins are also
what fund the pricing decisions in PRICING.md, including two months
free on annual billing and the retention ladder then proposed for
Pro (that ladder was superseded on 2026-12-08; the current pricing
canon is PRICING.md, and storing receipts in the public registry is
free for everyone).

## Distribution gates and launch sequence

1. **Gate 1: the OpenAI Agents SDK hosted client list.** That docs
   table is the category's shortlist (Blaxel, Cloudflare, Daytona,
   E2B, Modal, Vercel, Runloop at research time). A Runseal client in
   that table is worth more than any campaign.
2. Verifier and spec first in public (when launch is approved): the
   open source verifier is the marketing.
3. Check dated comparison and alternatives pages, in the format that
   ranks in this category, plus the underserved query universe in
   tools/queries.csv (1,067 queries mapped to pages).
4. The receipt gated public benchmark leaderboard: entries only with a
   valid receipt, replay status shown.
5. LangChain, CrewAI and MCP clients, one integration page per
   framework.
6. Enterprise motion: lead security reviews with the evidence pack,
   the artifact incumbents can only answer with an NDA'd SOC 2 report
   and best effort logs.

## Explicit non-goals for v1

No GPU, no Windows or macOS, no browser runner (schema ready only), no
zero knowledge proofs, and no claim of proof of correctness, ever.

---

# Addendum (2026-12-07): integration package specs, corrected routes

Source: conversion research (~/workspace/research_notes/runseal-conversion-first-week-20261207-2133/report.md, section 2). These replace any earlier assumption that an OpenAI in tree listing is the distribution gate. Gate order now: MCP Registry (same day) and LangChain Deep Agents entry point (self serve) first, then the OpenAI and CrewAI external packages.

## runseal-openai (OpenAI Agents SDK, external package)
- No application exists for the in docs hosted client list; maintainers are not adding third party providers in tree (NVIDIA OpenShell PR turned away, Jul 2026). The documented route is our own package per OpenAI's "Build a sandbox provider" guide.
- Package: `runseal-openai-agents` on PyPI (JS equivalent later). Implements from `agents.sandbox.session`: `BaseSandboxClient` (create, resume, delete, `deserialize_session_state`), `BaseSandboxClientOptions` (typed JSON parsing, stable non-empty `type`), `BaseSandboxSession` (`_exec_internal`, `read`, `write`, `running`, `persist_workspace`, `hydrate_workspace`), `SandboxSessionState`.
- Rules from the guide: own namespace (never publish into `agents`), distinct stable `backend_id`, reject unsupported PTY/users/ports/mounts/manifest entries explicitly (never fall back to host execution), credentials on the live client only, never in model visible options or serialized state, pin and test supported SDK versions (underscored hooks are coupling).
- Pre distribution checklist: clean env install + run via `SandboxRunConfig(client=...)`; options/state round trip in a fresh interpreter incl. malformed inputs; Runner path with `ScriptedModel` across client owned, app owned and resumed sessions with cleanup after success/error/timeout/cancel/partial startup; snapshot restore + file ops; real isolation/filesystem/network/process tests per platform.
- Demo: the guide's no model key `ScriptedModel` pattern, ending in a verified receipt.
- The Agents API partner list is a separate, partnership gated surface with no public route; month 3+ BD target, not a launch dependency.

## LangChain Deep Agents (self serve, day 1/2 ship)
- Package registers a `SandboxProvider` subclass under the `deepagents_code.sandbox_providers` entry point group in pyproject.toml, implementing `get_or_create` and `delete`, overriding `metadata` (working dir + capability flags incl. snapshot support). Installed = available as `dcode --sandbox runseal`, no listing gate.
- Also ship `langchain-runseal` (classic Deep Agents `BaseSandbox` backend) for LangSmith eval users. General LangChain listing: publish to PyPI first, then file the "Integration listing" issue in the LangChain docs repo (never a manual docs PR; automation closes them). External listing is the default outcome; a hosted guide needs 50,000+ monthly downloads or featured status.

## CrewAI (custom tool package)
- In tree tool additions are closed (2026 maintainer statement). Ship `crewai-runseal` as our own package subclassing `BaseTool`: `RunsealExecTool`, `RunsealPythonTool`, `RunsealReceiptTool`, modeled on the E2B tool pattern (ephemeral/persistent/attach modes), with our own docs page and a cookbook example. An in tree PR is a low cost lottery ticket only.

## MCP Registry (same day self serve)
- Publish flow: underlying package first with the ownership marker (`mcpName` in npm package.json / `mcp-name:` in the PyPI README), then `server.json` (description at most 100 characters, a real publish time failure), `mcp-publisher login` + `mcp-publisher publish`. Entry goes live as `active` immediately; aggregators ingest on a crawl cadence.
- Namespace proof step: GitHub login route gives `io.github.zambodotdev/runseal` same day. The owned domain route (reverse DNS via Ed25519 DNS TXT, or serving the key at /.well-known/mcp-registry-auth on runseal.tech, no redirects) is the upgrade once DNS is live.
- Server tools: `create_sandbox`, `run`, `verify_receipt`, `export_evidence_pack`. The verify tool is the differentiator and the demo.
- Draft server.json lives at the repo root (server.json) and ships inside the deploy package.
