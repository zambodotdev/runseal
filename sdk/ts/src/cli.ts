#!/usr/bin/env node
/**
 * The runseal command line: verify a receipt (fully offline), seal
 * a run record, or print the home keypair's public identity.
 *
 *   runseal verify receipt.json [--log transparency.jsonl]
 *                               [--pubkey <hex|did:key:...>] [--core]
 *   runseal seal run.json [--seed-hex <hex>] [--log <path>] [--out receipt.json]
 *   runseal keygen
 *
 * Exit codes mirror the Python CLI: 0 on PASS, 1 on FAIL, 2 on a
 * usage error.
 */
import * as fs from "node:fs";

import { keypairFromSeed } from "./ed25519";
import { Refusal, activateLicense } from "./license";
import {
  TransparencyLog,
  didKeyFor,
  loadOrCreateKeypair,
  seal,
  RunRecord,
} from "./receipt";
import { verifyAer1Core, verifyReceipt } from "./verify";

function usage(): never {
  console.error(
    "usage:\n" +
      "  runseal verify <receipt.json> [--log <transparency.jsonl>] [--pubkey <hex|did:key:...>] [--core]\n" +
      "  runseal seal <run.json> [--seed-hex <hex>] [--log <path>] [--out <receipt.json>]\n" +
      "  runseal activate <license.json>\n" +
      "  runseal keygen",
  );
  process.exit(2);
}

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : undefined;
}

function main(): void {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "verify") {
    const file = rest.find((a) => !a.startsWith("--"));
    if (!file) usage();
    let receipt: unknown;
    try {
      receipt = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (e) {
      console.error(`cannot read receipt: ${(e as Error).message}`);
      process.exit(2);
    }
    if (rest.includes("--core")) {
      const core = verifyAer1Core(receipt);
      for (const r of core.reasons) console.log(r);
      console.log("VERDICT: " + (core.ok ? "PASS" : "FAIL"));
      process.exit(core.ok ? 0 : 1);
    }
    const logPath = flagValue(rest, "--log");
    const logEntries = logPath
      ? new TransparencyLog(logPath).entries()
      : null;
    const result = verifyReceipt(receipt, {
      logEntries,
      pinnedPubkey: flagValue(rest, "--pubkey") ?? null,
    });
    for (const r of result.reasons) console.log(r);
    console.log("VERDICT: " + result.verdict);
    process.exit(result.ok ? 0 : 1);
  }
  if (cmd === "seal") {
    const file = rest.find((a) => !a.startsWith("--"));
    if (!file) usage();
    let run: RunRecord;
    try {
      run = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (e) {
      console.error(`cannot read run record: ${(e as Error).message}`);
      process.exit(2);
    }
    const seedHex = flagValue(rest, "--seed-hex");
    const keypair = seedHex
      ? keypairFromSeed(Buffer.from(seedHex, "hex"))
      : loadOrCreateKeypair();
    const logPath = flagValue(rest, "--log");
    let receipt;
    try {
      receipt = seal(run, {
        keypair,
        log: logPath ? new TransparencyLog(logPath) : undefined,
        onWarning: (w) => console.error(w),
      });
    } catch (e) {
      if (e instanceof Refusal) {
        if (e.warning) console.error(e.warning);
        console.error(e.message);
        process.exit(1);
      }
      throw e;
    }
    const text = JSON.stringify(receipt, null, 2) + "\n";
    const out = flagValue(rest, "--out");
    if (out) fs.writeFileSync(out, text);
    else process.stdout.write(text);
    console.error(`sealed receipt ${receipt["id"]} (signer ${didKeyFor(keypair.publicKey)})`);
    process.exit(0);
  }
  if (cmd === "activate") {
    const file = rest.find((a) => !a.startsWith("--"));
    if (!file) usage();
    const [status, detail] = activateLicense(file);
    if (status === "ok") {
      console.log("license installed and verified; the next sealed run runs under it");
      process.exit(0);
    }
    console.error(`license is ${status}${detail ? ": " + detail : ""}`);
    process.exit(1);
  }
  if (cmd === "keygen") {
    const kp = loadOrCreateKeypair();
    console.log("public_key_hex: " + kp.publicKey.toString("hex"));
    console.log("did: " + didKeyFor(kp.publicKey));
    process.exit(0);
  }
  usage();
}

main();
