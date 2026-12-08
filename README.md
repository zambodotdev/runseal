# Runseal

**Every run. Sealed.**

```bash
pip install runsealtech
```

Runseal is a sandbox for AI agents where every run returns a verifiable receipt: the code, the inputs, the environment fingerprint and the outputs, hashed and sealed by a recorder that runs outside the code being run. Anyone can check a receipt, offline, forever, with an open source zero dependency verifier, and nobody has to take the operator's word for what ran.

Built first for the teams whose product is a claim: eval and benchmark vendors, RL environment builders, data labelers, and anyone who has to prove a benchmark actually ran, unmodified.

Site: https://runseal.tech · Package: https://pypi.org/project/runsealtech/ · For AI agents: https://runseal.tech/llms.txt and https://runseal.tech/llms-full.txt

Built by Brennan Zambo.

If Runseal proves a run for you, a star helps other builders find it.

## Verify a receipt in under a minute

Every command below was run against the published package before this README shipped.

```bash
pip install runsealtech

cat > job.py <<'EOF'
print("accuracy:", 47 / 50)
EOF

# run code, get a receipt
python3 -m runseal run job.py --inputs '{"correct": 47, "total": 50}' --out receipt.json
# accuracy: 0.94
# receipt written to receipt.json (exit code 0)

# verify it independently: signature, every hash, the transparency chain
python3 -m runseal verify receipt.json
# PASS: signature valid, all hashes recomputed and matching,
# transparency entry consistent
# VERDICT: PASS

# replay it: re-execute from the receipt and compare output hashes
python3 -m runseal replay receipt.json
# REPLAY: MATCH
```

Change one byte of the code, inputs, environment or outputs inside the receipt and verify returns `VERDICT: FAIL`, with the exact field that no longer hashes. Try it: edit the code string inside the payload and run verify again.

Prefer Python over the CLI:

```python
from runseal import Sandbox, verify_receipt

sbx = Sandbox.create()
ex = sbx.run_code("print(2 + 3)", inputs={})
print(ex.stdout)                    # 5
print(ex.outputs)                   # output files, contents included
ok, reasons = verify_receipt(ex.receipt)
print(ok)                           # True
```

Coming from E2B, change one import:

```python
from runseal.e2b_compat import Sandbox   # was: from e2b_code_interpreter import Sandbox
```

## MCP server

The package ships an MCP server over stdio with two tools, `run_code` and `verify_receipt`:

```bash
runseal-mcp
```

The registry description for it lives in this repo at `server.json` (name `io.github.zambodotdev/runseal`, PyPI package `runsealtech`).

## What a receipt proves, and what it does not

A receipt is an operator attestation, tamper evident and third party checkable, that hashed code and hashed inputs, in a fingerprinted environment, produced hashed outputs at a recorded time under a recorded egress policy. It does not prove the computation was correct. For deterministic workloads, replay re-executes the run from its receipt and reports MATCH or DIVERGED.

## Honest status: MVP vs production

What is live today is the open source local runner in the `runsealtech` package: Python and JavaScript in a subprocess inside fresh PID, mount and network namespaces, with sealing in a separate signer process that guest code cannot reach. It is not a microVM and not Firecracker, and it is never described as such. Production is Firecracker microVMs on bare metal with a KMS held signing key, specified at https://runseal.tech/security-and-isolation.html. The hosted service has not launched. Runseal does not claim SOC 2 yet.

## Pricing

Hobby $0 plus a one time $20 credit. Pro $49/mo. Eval $299/mo. Audit / Enterprise $999/mo, or $11,988/yr. Usage at every tier: $0.040 per vCPU hour and $0.012 per GiB hour, so a standard 2 vCPU, 4 GiB sandbox hour costs $0.128, against $0.166 at E2B and Daytona and $0.380 at Modal. Receipts and verification are free at every tier, forever. Pilot: $5,000 fixed, 14 days, 100 percent credited to Audit annual: https://runseal.tech/pilot.html

Full comparison, methodology and the machine readable dataset: https://runseal.tech/sandbox-pricing-compared.html · https://runseal.tech/data/sandbox-pricing-comparison.json · https://runseal.tech/data/sandbox-pricing-comparison.csv

## Switching and templates

- Switch from E2B in one import: https://runseal.tech/switch.html
- Migrate a project (scans for e2b, daytona, modal and runloop calls): `python3 -m runseal migrate ./my-project`
- Templates for SWE-bench, Terminal-Bench, OpenAI Agents, LangChain Deep Agents, CrewAI and MCP: https://runseal.tech/llms.txt has the full list

## This repo

This repository is the Runseal website (GitHub Pages, custom domain runseal.tech) plus `server.json`. The Python package source is published to PyPI as `runsealtech`; the import name is `runseal`.

## License

Apache-2.0. See LICENSE.
