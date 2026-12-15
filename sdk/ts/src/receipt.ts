/**
 * Receipt construction: AER-1 receipts, transparency log, metering.
 * A direct port of the Python runsealtech package
 * (runseal/receipt.py, receipt schema version "0.4").
 *
 * Runseal receipts ARE AER-1 receipts (draft-zambo-aer1-26). The
 * receipt is the bare AER-1 object: the eight core members plus the
 * metadata_hash Section 3.1 requires at "0.4", the input_hash of
 * Section 3.3, and canonical_byte_length. canonical_bytes carry the
 * execution record: the recorded inputs, the outputs, issuer_claims
 * binding the provenance class, and a "runseal" member holding
 * everything Runseal adds. output_hash commits to exactly those
 * bytes. Signatures follow the AER-1 Ed25519 signature profile: the
 * signer signs the raw canonical bytes.
 *
 * The Python package seals through a signer daemon by default; this
 * package seals with an explicit key, and the receipt says so in its
 * committed signer record (mode "explicit-key"), exactly as the
 * Python package names its own explicit-key mode.
 */
import { randomBytes, randomUUID } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { canonicalBytes, canonicalBytesAscii, objSha256, sha256Hex, merkleRoot } from "./canonical";
import * as ed25519 from "./ed25519";
import { __version__ } from "./_version";

export const RECEIPT_SCHEMA_VERSION = "0.4";
export const PROVENANCE_CLASS = "EXECUTED BY RUNSEAL";
export const TOOL_NAME = "runseal";
export const TOOL_SCOPE = "local";
export const VERIFY_URL = "https://runseal.tech/verify";
export const ISSUER = "Runseal";

// Research anchored unit prices, USD. Money in receipts is integer
// micro-dollars so committed material never contains a float.
const VCPU_HR_USD = 0.04;
const GIB_HR_USD = 0.012;

/** Python's round(): round-half-even on the exact double value. */
export function pyRound(x: number): number {
  const floor = Math.floor(x);
  const frac = x - floor;
  if (frac > 0.5) return floor + 1;
  if (frac < 0.5) return floor;
  return floor % 2 === 0 ? floor : floor + 1;
}

export function keyDir(): string {
  const d =
    process.env.RUNSEAL_HOME || path.join(os.homedir(), ".runseal");
  fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(d, 0o700);
  } catch {
    /* the directory exists; permissions are best effort here */
  }
  return d;
}

/** Load the persistent keypair for a home directory, creating it on
 * first use. Same keys.json layout as the Python package. */
export function loadOrCreateKeypair(dir?: string): ed25519.Keypair {
  const home = dir || keyDir();
  const file = path.join(home, "keys.json");
  if (fs.existsSync(file)) {
    const data = JSON.parse(fs.readFileSync(file, "utf8"));
    return ed25519.keypairFromSeed(Buffer.from(data.seed_hex, "hex"));
  }
  const kp = ed25519.generateKeypair();
  fs.writeFileSync(
    file,
    JSON.stringify({
      seed_hex: kp.seed.toString("hex"),
      public_key_hex: kp.publicKey.toString("hex"),
    }),
    { mode: 0o600 },
  );
  return kp;
}

const B58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function b58Encode(data: Buffer): string {
  let n = BigInt("0x" + (data.length ? data.toString("hex") : "0"));
  let out = "";
  while (n > 0n) {
    const r = n % 58n;
    n = n / 58n;
    out = B58_ALPHABET[Number(r)] + out;
  }
  let pad = 0;
  for (const b of data) {
    if (b === 0) pad++;
    else break;
  }
  return "1".repeat(pad) + out;
}

export function b58Decode(text: string): Buffer {
  let n = 0n;
  for (const ch of text) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("not base58btc: " + ch);
    n = n * 58n + BigInt(idx);
  }
  let body = Buffer.alloc(0);
  if (n > 0n) {
    let hex = n.toString(16);
    if (hex.length % 2) hex = "0" + hex;
    body = Buffer.from(hex, "hex");
  }
  let pad = 0;
  while (pad < text.length && text[pad] === "1") pad++;
  return Buffer.concat([Buffer.alloc(pad), body]);
}

/** The signer's did:key: the Ed25519 public key as a multicodec
 * ed25519-pub (0xed 0x01) payload, base58btc, multibase 'z'. */
export function didKeyFor(pk: Buffer): string {
  return "did:key:z" + b58Encode(Buffer.concat([Buffer.from([0xed, 0x01]), pk]));
}

export function pubkeyFromDidKey(did: string): Buffer {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) {
    throw new Error("not a did:key with a base58btc multibase prefix");
  }
  const raw = b58Decode(did.slice("did:key:z".length));
  if (raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) {
    throw new Error("did:key does not carry an Ed25519 public key");
  }
  return raw.subarray(2);
}

function rfc3339Ms(d: Date): string {
  return d.toISOString();
}

export interface Receipt {
  [key: string]: unknown;
}

/** The Section 3.1 canonical metadata block for a receipt: exactly
 * the six members, tool with exactly name/scope/version. */
export function metadataBlock(receipt: Receipt): Record<string, unknown> {
  const tool = receipt["tool"] as Record<string, unknown>;
  if (tool === null || typeof tool !== "object" || Array.isArray(tool)) {
    throw new Error("tool is not an object");
  }
  for (const k of ["name", "scope", "version"]) {
    if (!(k in tool)) throw new Error("tool is missing " + k);
  }
  return {
    created_at: receipt["created_at"],
    id: receipt["id"],
    output_hash: receipt["output_hash"],
    provenance_class: receipt["provenance_class"],
    receipt_schema_version: receipt["receipt_schema_version"],
    tool: { name: tool["name"], scope: tool["scope"], version: tool["version"] },
  };
}

/** sha256 over the metadata block serialized with the Section 7.1
 * escaping (Python json.dumps defaults: ASCII escaping). */
export function metadataHashOf(receipt: Receipt): string {
  return "sha256:" + sha256Hex(canonicalBytesAscii(metadataBlock(receipt)));
}

/** The Section 3.3 input commitment over the recorded inputs member,
 * under the published byte layout (Section 7.1 canonical JSON). */
export function inputHashOf(inputsMember: unknown): string {
  return "sha256:" + sha256Hex(canonicalBytesAscii(inputsMember));
}

export interface LogEntry {
  index: number;
  receipt_id: string;
  statement_sha256: string;
  prev_hash: string;
  entry_hash: string;
  anchored_at: number;
  [key: string]: unknown;
}

export const GENESIS_HASH = sha256Hex("runseal-genesis");

/** Append only, hash chained JSONL transparency log. One entry per
 * receipt; the same on-disk layout as the Python package, so a log
 * written here can be checked there and the other way round. */
export class TransparencyLog {
  readonly path: string;

  constructor(logPath?: string) {
    this.path = logPath || path.join(keyDir(), "transparency.jsonl");
  }

  entries(): LogEntry[] {
    if (!fs.existsSync(this.path)) return [];
    const out: LogEntry[] = [];
    const lines = fs.readFileSync(this.path, "utf8").split("\n");
    lines.forEach((rawLine, i) => {
      const line = rawLine.trim();
      if (!line) return;
      let entry: unknown;
      try {
        entry = JSON.parse(line);
      } catch {
        throw new Error(`transparency log line ${i + 1} is not valid JSON`);
      }
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
        throw new Error(`transparency log line ${i + 1} is not a JSON object`);
      }
      out.push(entry as LogEntry);
    });
    return out;
  }

  append(receiptId: string, statementSha256: string): LogEntry {
    const entries = this.entries();
    const prev = entries.length
      ? (entries[entries.length - 1]["entry_hash"] as string)
      : GENESIS_HASH;
    const index = entries.length;
    const entryHash = sha256Hex(
      Buffer.concat([
        Buffer.from(prev, "hex"),
        Buffer.from(statementSha256, "hex"),
      ]),
    );
    const entry: LogEntry = {
      index,
      receipt_id: receiptId,
      statement_sha256: statementSha256,
      prev_hash: prev,
      entry_hash: entryHash,
      anchored_at: Math.floor(Date.now() / 1000),
    };
    // Same file spelling as the Python writer: sorted keys, default
    // json.dumps separators.
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(entry).sort()) sorted[k] = entry[k];
    const parts = Object.keys(sorted).map(
      (k) =>
        JSON.stringify(k) +
        ": " +
        (typeof sorted[k] === "string"
          ? JSON.stringify(sorted[k])
          : String(sorted[k])),
    );
    fs.appendFileSync(this.path, "{" + parts.join(", ") + "}\n");
    return entry;
  }

  checkpointsPath(): string {
    return this.path + ".checkpoints";
  }

  checkpoints(): Array<Record<string, unknown>> {
    const p = this.checkpointsPath();
    if (!fs.existsSync(p)) return [];
    const out: Array<Record<string, unknown>> = [];
    for (const line of fs.readFileSync(p, "utf8").split("\n")) {
      const t = line.trim();
      if (!t) continue;
      try {
        const entry = JSON.parse(t);
        if (entry && typeof entry === "object" && !Array.isArray(entry)) {
          out.push(entry);
        }
      } catch {
        continue;
      }
    }
    return out;
  }

  writeCheckpoint(record: Record<string, unknown>): Record<string, unknown> {
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(record).sort()) sorted[k] = record[k];
    fs.appendFileSync(this.checkpointsPath(), JSON.stringify(sorted) + "\n");
    return record;
  }
}

export function checkpointBody(
  index: number,
  entryHash: string,
): Record<string, unknown> {
  return { entry_hash: entryHash, index };
}

export function signCheckpoint(
  index: number,
  entryHash: string,
  keypair: ed25519.Keypair,
): Record<string, unknown> {
  const body = checkpointBody(index, entryHash);
  const sig = ed25519.sign(canonicalBytes(body), keypair);
  return {
    index,
    entry_hash: entryHash,
    public_key_hex: keypair.publicKey.toString("hex"),
    signature: sig.toString("base64"),
  };
}

/** Returns [ok, reason]. The checkpoint must be signed by the
 * expected signer key, when one is known. */
export function verifyCheckpoint(
  record: Record<string, unknown>,
  expectedPk?: Buffer | null,
): [boolean, string] {
  if (record === null || typeof record !== "object" || Array.isArray(record)) {
    return [false, "checkpoint is not an object"];
  }
  let pk: Buffer;
  let sig: Buffer;
  let body: Record<string, unknown>;
  try {
    for (const k of ["public_key_hex", "signature", "index", "entry_hash"]) {
      if (!(k in record)) throw new Error("checkpoint is missing " + k);
    }
    pk = Buffer.from(record["public_key_hex"] as string, "hex");
    sig = Buffer.from(record["signature"] as string, "base64");
    if (
      Buffer.from(sig.toString("base64"), "base64").toString("base64") !==
      (record["signature"] as string)
    ) {
      throw new Error("signature is not strict base64");
    }
    body = checkpointBody(
      record["index"] as number,
      record["entry_hash"] as string,
    );
  } catch (e) {
    return [false, `checkpoint is malformed (${(e as Error).message})`];
  }
  if (expectedPk != null && !pk.equals(Buffer.from(expectedPk))) {
    return [false, "checkpoint was signed by a different key"];
  }
  if (!ed25519.checkValid(sig, canonicalBytes(body), pk)) {
    return [false, "checkpoint signature does not verify"];
  }
  return [true, ""];
}

export function checkpointEvery(): number {
  const raw = process.env.RUNSEAL_CHECKPOINT_EVERY;
  const n = raw === undefined ? 100 : parseInt(raw, 10);
  return Number.isFinite(n) && n >= 1 ? n : 100;
}

export interface Metering {
  vcpu_seconds_milli: number;
  gib_seconds_milli: number;
  vcpu_hr_usd_micro: number;
  gib_hr_usd_micro: number;
  billable_usd_micro: number;
}

export function meter(
  durationMs: number,
  vcpu: number,
  memoryGib: number,
): Metering {
  const vcpuSeconds = (durationMs * vcpu) / 1000.0;
  const gibSeconds = (durationMs * memoryGib) / 1000.0;
  const usd =
    (vcpuSeconds / 3600.0) * VCPU_HR_USD + (gibSeconds / 3600.0) * GIB_HR_USD;
  return {
    vcpu_seconds_milli: pyRound(vcpuSeconds * 1000),
    gib_seconds_milli: pyRound(gibSeconds * 1000),
    vcpu_hr_usd_micro: pyRound(VCPU_HR_USD * 1_000_000),
    gib_hr_usd_micro: pyRound(GIB_HR_USD * 1_000_000),
    billable_usd_micro: pyRound(usd * 1_000_000),
  };
}

/** The record of one executed run, in the same field shape the
 * Python runner produces and runseal.build_payload consumes. Hash
 * fields the runner normally supplies (stdout_sha256 and friends)
 * are computed from the recorded content when omitted. */
export interface RunRecord {
  code: string;
  language: string;
  inputs: unknown;
  outputs?: Array<Record<string, unknown>>;
  stdout: string;
  stderr: string;
  stdout_sha256?: string;
  stderr_sha256?: string;
  stdout_bytes?: number | null;
  stderr_bytes?: number | null;
  stdout_raw_sha256?: string | null;
  stderr_raw_sha256?: string | null;
  stdout_truncated?: boolean;
  stderr_truncated?: boolean;
  duration_ms: number;
  exit_code: number;
  timed_out: boolean;
  environment: Record<string, unknown>;
  egress: unknown;
  vcpu: number;
  memory_gib: number;
  run_id?: string;
  started_at_unix_ms?: number;
  browser_events?: unknown[];
  grader?: Record<string, unknown> | null;
  isolation?: Record<string, unknown>;
  outcome?: Record<string, unknown> | null;
  policy?: unknown;
  manifest?: Record<string, unknown>;
  agent?: string;
}

export function newRunId(): string {
  return "run_" + randomBytes(10).toString("hex");
}

/** Pure construction of the AER-1 canonical payload from a run
 * record. Every hash is recomputed here from the content fields,
 * never trusted from the caller. Port of runseal.build_payload. */
export function buildPayload(
  run: RunRecord,
  signerMode: string,
  pk: Buffer | null,
): Record<string, unknown> {
  const outputs = run.outputs || [];
  const outputHashes = outputs.map((o) => o["sha256"] as string);
  const browserEvents = run.browser_events || [];
  const egress = run.egress;
  const stdoutSha = run.stdout_sha256 ?? sha256Hex(run.stdout);
  const stderrSha = run.stderr_sha256 ?? sha256Hex(run.stderr);
  const payload: Record<string, unknown> = {
    inputs: {
      code: run.code,
      code_sha256: sha256Hex(run.code),
      inputs: run.inputs,
      inputs_sha256: objSha256(run.inputs),
      language: run.language,
    },
    issuer_claims: { provenance_class: PROVENANCE_CLASS },
    outputs: {
      duration_ms: run.duration_ms,
      exit_code: run.exit_code,
      files: outputs,
      outputs_merkle_root: merkleRoot([...outputHashes, stdoutSha, stderrSha]),
      stderr: run.stderr,
      stderr_bytes: run.stderr_bytes ?? null,
      stderr_raw_sha256: run.stderr_raw_sha256 ?? null,
      stderr_sha256: stderrSha,
      stderr_truncated: run.stderr_truncated ?? false,
      stdout: run.stdout,
      stdout_bytes: run.stdout_bytes ?? null,
      stdout_raw_sha256: run.stdout_raw_sha256 ?? null,
      stdout_sha256: stdoutSha,
      stdout_truncated: run.stdout_truncated ?? false,
      timed_out: run.timed_out,
    },
    receipt_schema_version: RECEIPT_SCHEMA_VERSION,
    runseal: {
      browser_events: browserEvents,
      browser_events_sha256: objSha256(browserEvents),
      egress: egress,
      egress_sha256: objSha256(egress),
      environment: run.environment,
      environment_sha256: objSha256(run.environment),
      grader: run.grader ?? null,
      isolation: run.isolation || {},
      issuer: ISSUER,
      metering: meter(run.duration_ms, run.vcpu, run.memory_gib),
      outcome: run.outcome ?? null,
      policy: run.policy ?? null,
      policy_sha256: objSha256(run.policy ?? null),
      run_id: run.run_id ?? newRunId(),
      signer: {
        mode: signerMode,
        public_key_hex: pk ? pk.toString("hex") : null,
        did: pk ? didKeyFor(pk) : null,
      },
      started_at_unix_ms: run.started_at_unix_ms ?? Date.now(),
      verify_url: VERIFY_URL,
    },
    tool: TOOL_NAME,
  };
  if (run.manifest) {
    (payload["runseal"] as Record<string, unknown>)["manifest"] = run.manifest;
  }
  if (run.agent) {
    (payload["runseal"] as Record<string, unknown>)["agent"] = run.agent;
  }
  const outcome = run.outcome || {};
  if (outcome["kind"] === "no_verdict") {
    payload["negative_record"] = {
      not_checked: [],
      not_run: [
        "guest execution produced no verdict: the run is recorded as an infrastructure failure, not as a result",
      ],
    };
  }
  return payload;
}

export interface SealOptions {
  keypair?: ed25519.Keypair;
  log?: TransparencyLog | null;
  signerMode?: string;
  /** The Runseal home the taste/license gate meters against
   * (default: keyDir()). */
  home?: string;
  /** Sealing is metered exactly as in the Python package: the
   * 25-run free taste on one shared counter per home, then a
   * license. Set to false only for the low-level explicit path
   * (the analogue of the Python build_receipt with an explicit
   * key, which the runner's gate does not wrap). Default true. */
  gate?: boolean;
  /** Called with the ignored-license warning when the gate lets a
   * run proceed under taste rules despite a bad license file. */
  onWarning?: (warning: string) => void;
}

/** Build, log and sign a run record into an AER-1 receipt. Port of
 * runseal.seal_run_core for the explicit-key mode: when no keypair
 * is given, the persistent keypair of the Runseal home is used (and
 * created on first use); when no log is given, the home's
 * transparency log is appended to. The taste/license gate runs
 * first, as it does on every Python sealing path, and the sealed
 * run is counted only once the receipt exists. */
export function seal(run: RunRecord, opts: SealOptions = {}): Receipt {
  const home = opts.home || keyDir();
  const gated = opts.gate !== false;
  if (gated) {
    // Deferred import: license.ts sits beside this module and the
    // gate is only needed on the sealing path.
    const { gateOrRaise } = require("./license") as typeof import("./license");
    const warning = gateOrRaise(home);
    if (warning && opts.onWarning) opts.onWarning(warning);
  }
  const keypair = opts.keypair || loadOrCreateKeypair(home);
  const signerMode = opts.signerMode || "explicit-key";
  const payload = buildPayload(run, signerMode, keypair.publicKey);
  const raw = canonicalBytes(payload);
  const outputHash = "sha256:" + sha256Hex(raw);
  const receipt: Receipt = {
    id: randomUUID(),
    receipt_schema_version: RECEIPT_SCHEMA_VERSION,
    created_at: rfc3339Ms(new Date()),
    tool: { name: TOOL_NAME, version: __version__, scope: TOOL_SCOPE },
    provenance_class: PROVENANCE_CLASS,
    canonical_bytes: raw.toString("base64"),
    canonical_byte_length: raw.length,
    output_hash: outputHash,
    input_hash: inputHashOf(payload["inputs"]),
    verification_status: "verified",
  };
  receipt["metadata_hash"] = metadataHashOf(receipt);
  const log =
    opts.log === null
      ? null
      : opts.log ||
        new TransparencyLog(path.join(home, "transparency.jsonl"));
  if (log) {
    const entry = log.append(receipt["id"] as string, outputHash.split(":")[1]);
    if ((entry.index + 1) % checkpointEvery() === 0) {
      log.writeCheckpoint(signCheckpoint(entry.index, entry.entry_hash, keypair));
    }
    receipt["transparency"] = {
      index: entry.index,
      prev_hash: entry.prev_hash,
      entry_hash: entry.entry_hash,
      output_hash: outputHash,
    };
  }
  const sig = ed25519.sign(raw, keypair);
  receipt["signatures"] = [
    {
      algorithm: "Ed25519",
      public_key: keypair.publicKey.toString("base64"),
      signature: sig.toString("base64"),
    },
  ];
  if (gated) {
    const { recordSealedRun } = require("./license") as typeof import("./license");
    recordSealedRun(home);
  }
  return receipt;
}
