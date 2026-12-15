/**
 * Independent verifier for Runseal's AER-1 receipts. A direct port
 * of the Python runsealtech verifier (runseal/aer1.py and
 * runseal/verify.py), producing the same verdict and the same
 * reasons, in the same order, for the same receipt:
 *
 * 1. The AER-1 core: the draft-zambo-aer1-26 Section 6 procedure
 *    that verifies ANY AER-1 receipt, fully offline.
 * 2. The Runseal layer: receipt_schema_version "0.4", provenance
 *    EXECUTED BY RUNSEAL, the committed run record with every field
 *    hash recomputed, a required Ed25519 signature (with optional
 *    key pinning, by hex or by the signer's did:key), the
 *    transparency anchor, and, when a log is supplied, the hash
 *    chain, which may start from a signed checkpoint.
 *
 * verifyReceipt returns { verdict, ok, reasons }, the same shape
 * the Runseal MCP server returns as structuredContent.
 */
import { TextDecoder } from "node:util";

import {
  canonicalBytes,
  merkleRoot,
  objSha256,
  pyFloatRepr,
  sha256Hex,
} from "./canonical";
import * as ed25519 from "./ed25519";
import {
  LogEntry,
  PROVENANCE_CLASS,
  RECEIPT_SCHEMA_VERSION,
  didKeyFor,
  inputHashOf,
  metadataHashOf,
  pubkeyFromDidKey,
  verifyCheckpoint,
} from "./receipt";

export interface VerifyResult {
  verdict: "PASS" | "FAIL";
  ok: boolean;
  reasons: string[];
}

export interface VerifyOptions {
  logEntries?: LogEntry[] | null;
  pinnedPubkey?: string | null;
  checkpoints?: Array<Record<string, unknown>> | null;
}

const OLD_FORMAT_MESSAGE =
  "this is a pre-AER-1 Runseal receipt (the retired in-toto/DSSE " +
  "envelope sealed by runsealtech 0.2.x and earlier); it is not an " +
  "AER-1 receipt and this version cannot verify it. Re-run the " +
  "work with runsealtech 0.3.0 or later to get an AER-1 receipt.";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const RFC3339_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const PROV_RE =
  /^(EXECUTED BY [A-Z0-9][A-Z0-9 ._-]*|OBSERVED VIA GATEWAY|LOGGED BY AGENT)$/;
const NIL_UUID = "00000000-0000-0000-0000-000000000000";
const CORE_MEMBERS = [
  "id",
  "receipt_schema_version",
  "created_at",
  "tool",
  "provenance_class",
  "canonical_bytes",
  "output_hash",
  "verification_status",
];
const LEGACY_VERSIONS = ["0.2", "0.3"];

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function fullMatch(re: RegExp, s: string): boolean {
  const m = re.exec(s);
  return m !== null && m[0].length === s.length;
}

/** Python truthiness for JSON values. */
function pyTruthy(v: unknown): boolean {
  if (v === null || v === undefined || v === false) return false;
  if (v === 0 || v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (isObj(v)) return Object.keys(v).length > 0;
  return true;
}

/** Python str() for the scalar values that reach a %s slot. */
function pyStr(v: unknown): string {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "number") {
    return Number.isInteger(v) && Math.abs(v) < 1e21
      ? BigInt(v).toString()
      : pyFloatRepr(v);
  }
  return String(v);
}

/** Python repr() for the values that reach a %r slot. */
export function pyRepr(v: unknown): string {
  if (v === null || v === undefined) return "None";
  if (v === true) return "True";
  if (v === false) return "False";
  if (typeof v === "number") return pyStr(v);
  if (typeof v === "string") {
    const quote = v.includes("'") && !v.includes('"') ? '"' : "'";
    let out = quote;
    for (const ch of v) {
      const c = ch.codePointAt(0)!;
      if (ch === "\\") out += "\\\\";
      else if (ch === quote) out += "\\" + quote;
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (ch === "\t") out += "\\t";
      else if (c < 0x20 || c === 0x7f) {
        out += "\\x" + c.toString(16).padStart(2, "0");
      } else out += ch;
    }
    return out + quote;
  }
  if (Array.isArray(v)) return "[" + v.map(pyRepr).join(", ") + "]";
  if (isObj(v)) {
    return (
      "{" +
      Object.keys(v)
        .map((k) => pyRepr(k) + ": " + pyRepr(v[k]))
        .join(", ") +
      "}"
    );
  }
  return String(v);
}

function b64DecodeStrict(s: unknown): Buffer {
  if (typeof s !== "string") throw new Error("base64 value is not a string");
  if (!fullMatch(B64_RE, s) || s.length % 4 !== 0) {
    throw new Error("Only base64 data is allowed");
  }
  const buf = Buffer.from(s, "base64");
  if (buf.toString("base64") !== s) {
    throw new Error("base64 spelling is not canonical");
  }
  return buf;
}

function hexToBytesStrict(h: unknown): Buffer {
  if (typeof h !== "string" || !/^(?:[0-9a-fA-F]{2})*$/.test(h)) {
    throw new Error("hash is not valid hex");
  }
  return Buffer.from(h, "hex");
}

function calendarOk(ts: unknown): boolean {
  if (typeof ts !== "string" || !fullMatch(RFC3339_RE, ts)) return false;
  if (!ts.endsWith("Z")) {
    const off = ts.slice(-6);
    const oh = parseInt(off.slice(1, 3), 10);
    const om = parseInt(off.slice(4, 6), 10);
    if (Number.isNaN(oh) || Number.isNaN(om)) return false;
    if (!(0 <= oh && oh <= 23 && 0 <= om && om <= 59)) return false;
  }
  const year = parseInt(ts.slice(0, 4), 10);
  const month = parseInt(ts.slice(5, 7), 10);
  const day = parseInt(ts.slice(8, 10), 10);
  const hour = parseInt(ts.slice(11, 13), 10);
  const minute = parseInt(ts.slice(14, 16), 10);
  const second = parseInt(ts.slice(17, 19), 10);
  if ([year, month, day, hour, minute, second].some(Number.isNaN)) return false;
  if (!(1 <= month && month <= 12)) return false;
  if (!(0 <= hour && hour <= 23 && 0 <= minute && minute <= 59)) return false;
  if (!(0 <= second && second <= 59)) return false;
  let maxDay: number;
  if ([1, 3, 5, 7, 8, 10, 12].includes(month)) maxDay = 31;
  else if ([4, 6, 9, 11].includes(month)) maxDay = 30;
  else {
    const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
    maxDay = leap ? 29 : 28;
  }
  return 1 <= day && day <= maxDay;
}

function isLegacyProductionShape(receipt: Obj): boolean {
  if ("created_at" in receipt) return false;
  if (!LEGACY_VERSIONS.includes(receipt["receipt_schema_version"] as string)) {
    return false;
  }
  const ts = receipt["timestamp"];
  if (typeof ts !== "string" || !ts) return false;
  const tool = receipt["tool"];
  const ctx = receipt["tool_context"];
  if (typeof tool !== "string" || !tool) return false;
  if (!isObj(ctx)) return false;
  for (const k of ["name", "version", "scope"]) {
    if (typeof ctx[k] !== "string" || !ctx[k]) return false;
  }
  return ctx["name"] === tool;
}

/** Decode a receipt's canonical payload object, or null. */
export function decodePayload(receipt: Obj): Obj | null {
  try {
    const raw = b64DecodeStrict(receipt["canonical_bytes"]);
    const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    const obj: unknown = JSON.parse(text);
    return isObj(obj) ? obj : null;
  } catch {
    return null;
  }
}

interface CoreResult {
  ok: boolean;
  reasons: string[];
  raw: Buffer | null;
  payload: Obj | null;
}

/** The AER-1 core check (draft-26 Section 6 + signature profile). */
export function verifyAer1Core(receipt: unknown): CoreResult {
  const reasons: string[] = [];
  const fail = (msg: string) => reasons.push("FAIL: " + msg);
  let raw: Buffer | null = null;
  let payload: Obj | null = null;
  try {
    if (!isObj(receipt)) {
      return {
        ok: false,
        reasons: ["FAIL: receipt is not a JSON object"],
        raw: null,
        payload: null,
      };
    }
    const legacyProd = isLegacyProductionShape(receipt);
    let required = [...CORE_MEMBERS];
    if (legacyProd) {
      required = [
        ...CORE_MEMBERS.filter((k) => k !== "created_at"),
        "timestamp",
        "tool_context",
      ];
    }
    const missing = required.filter((k) => !(k in receipt));
    if (missing.length) {
      return {
        ok: false,
        reasons: [
          "FAIL: not an AER-1 receipt: missing core member(s): " +
            missing.join(", "),
        ],
        raw: null,
        payload: null,
      };
    }

    const rid = receipt["id"];
    if (typeof rid !== "string" || !fullMatch(UUID_RE, rid)) {
      fail("id is not a lowercase UUID");
    } else if (rid === NIL_UUID) {
      fail("id is the nil UUID, which no receipt may use");
    }
    const version = receipt["receipt_schema_version"];
    if (typeof version !== "string" || !version) {
      fail("receipt_schema_version is not a non-empty string");
    }
    const created = (legacyProd ? receipt["timestamp"] : receipt["created_at"]) as string;
    if (!calendarOk(created)) {
      fail("created_at is not a calendar-valid RFC 3339 timestamp");
    } else {
      const dt = Date.parse(created.replace("Z", "+00:00"));
      if (!Number.isNaN(dt) && dt > Date.now()) {
        fail("created_at is in the future");
      }
    }
    const tool = (legacyProd ? receipt["tool_context"] : receipt["tool"]) as Obj;
    if (
      !isObj(tool) ||
      !["name", "version", "scope"].every(
        (k) => typeof tool[k] === "string" && (tool[k] as string).length > 0,
      )
    ) {
      fail("tool is not an object with non-empty name, version and scope strings");
    }
    if ("hash_algorithm" in receipt && receipt["hash_algorithm"] !== "sha256") {
      fail("hash_algorithm does not agree with sha256");
    }
    const pc = receipt["provenance_class"];
    if (typeof pc !== "string" || !fullMatch(PROV_RE, pc)) {
      fail("provenance_class is not one of the AER-1 provenance classes");
    }

    const cb = receipt["canonical_bytes"];
    if (typeof cb !== "string" || !fullMatch(B64_RE, cb)) {
      fail("canonical_bytes is not valid base64");
    } else {
      try {
        raw = b64DecodeStrict(cb);
      } catch {
        fail("canonical_bytes is not valid base64");
        raw = null;
      }
      if (raw !== null) {
        if (raw.toString("base64") !== cb) {
          fail("canonical_bytes is not the canonical base64 spelling");
        }
        let text: string | null = null;
        try {
          text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
        } catch {
          fail("canonical_bytes do not decode as strict UTF-8");
          raw = null;
        }
        if (text !== null) {
          try {
            const parsed: unknown = JSON.parse(text);
            payload = parsed as Obj;
          } catch {
            fail("canonical bytes do not parse as JSON");
            payload = null;
          }
          if (payload !== null && !isObj(payload)) {
            fail("canonical payload is not a JSON object");
            payload = null;
          }
        }
      }
    }
    const oh = receipt["output_hash"];
    if (typeof oh !== "string" || !fullMatch(HASH_RE, oh)) {
      fail("output_hash is not 'sha256:' plus a lowercase hex digest");
    } else if (raw !== null && oh !== "sha256:" + sha256Hex(raw)) {
      fail("output_hash does not match sha256(canonical_bytes)");
    }
    if (raw !== null && "canonical_byte_length" in receipt) {
      if (receipt["canonical_byte_length"] !== raw.length) {
        fail("canonical_byte_length does not match the decoded canonical bytes");
      }
    }

    const innerVersion = payload !== null ? payload["receipt_schema_version"] : undefined;
    const legacyVersion = innerVersion !== undefined && innerVersion !== null ? innerVersion : version;
    const isLegacy =
      legacyProd || LEGACY_VERSIONS.includes(pyStr(legacyVersion));

    const mh = receipt["metadata_hash"];
    if (mh !== undefined && mh !== null) {
      if (typeof mh !== "string" || !fullMatch(HASH_RE, mh)) {
        fail("metadata_hash is not 'sha256:' plus a lowercase hex digest");
      } else if (isObj(tool)) {
        try {
          if (metadataHashOf(receipt) !== mh) {
            fail(
              "metadata_hash does not match the recomputed Section 3.1 metadata block",
            );
          }
        } catch {
          fail("metadata_hash could not be recomputed from the receipt members");
        }
      }
    }

    if (legacyProd) {
      if (
        typeof receipt["verification_status"] !== "string" ||
        !receipt["verification_status"]
      ) {
        fail("verification_status is not a non-empty string");
      }
    } else if (receipt["verification_status"] !== "verified") {
      fail("verification_status is not 'verified'");
    }
    if (!isLegacy) {
      if (payload !== null) {
        if (
          innerVersion === undefined ||
          innerVersion === null ||
          pyStr(innerVersion) !== pyStr(version)
        ) {
          fail(
            "receipt_schema_version inside the canonical bytes (" +
              pyRepr(innerVersion === undefined ? null : innerVersion) +
              ") does not match the receipt (" +
              pyRepr(version === undefined ? null : version) +
              ")",
          );
        }
        const claims = payload["issuer_claims"];
        const committedPc = isObj(claims) ? claims["provenance_class"] : undefined;
        if (
          committedPc === undefined ||
          committedPc === null ||
          committedPc !== pc
        ) {
          fail(
            "provenance binding: the committed issuer_claims.provenance_class (" +
              pyRepr(committedPc === undefined ? null : committedPc) +
              ") does not match the receipt provenance_class (" +
              pyRepr(pc === undefined ? null : pc) +
              ")",
          );
        }
        const ih = receipt["input_hash"];
        if (ih !== undefined && ih !== null) {
          if (typeof ih !== "string" || !fullMatch(HASH_RE, ih)) {
            fail("input_hash is not 'sha256:' plus a lowercase hex digest");
          } else if (
            "inputs" in payload &&
            inputHashOf(payload["inputs"]) !== ih
          ) {
            fail(
              "input_hash does not match the recorded inputs under the published layout",
            );
          }
        }
      } else {
        fail(
          "canonical payload did not decode to an object, so binding cannot be checked",
        );
      }
    }

    const sigs = receipt["signatures"];
    if (sigs !== undefined && sigs !== null) {
      if (!Array.isArray(sigs)) {
        fail("signatures is not a list");
      } else if (sigs.length && raw !== null) {
        for (const entry of sigs) {
          if (!isObj(entry)) {
            fail("signature entry is not an object");
            continue;
          }
          if (entry["algorithm"] !== "Ed25519") continue;
          let pk: Buffer;
          let sig: Buffer;
          try {
            pk = b64DecodeStrict(entry["public_key"]);
            sig = b64DecodeStrict(entry["signature"]);
          } catch (e) {
            fail(`signature entry cannot be decoded (${(e as Error).message})`);
            continue;
          }
          if (pk.length !== 32 || sig.length !== 64) {
            fail("signature entry has a wrong key or signature length");
            continue;
          }
          if (!ed25519.checkValid(sig, raw, pk)) {
            fail("Ed25519 signature does not verify over the canonical bytes");
          }
        }
      }
    }
  } catch (e) {
    return {
      ok: false,
      reasons: [
        `FAIL: this receipt could not be verified (${(e as Error).name}: ${(e as Error).message}); treat it as not verified`,
      ],
      raw: null,
      payload: null,
    };
  }
  return { ok: reasons.length === 0, reasons, raw, payload };
}

function isOldEnvelope(receipt: unknown): boolean {
  return isObj(receipt) && ("payload" in receipt || "payloadType" in receipt);
}

function verifyRunsealLayer(
  receipt: Obj,
  opts: VerifyOptions,
): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const fail = (msg: string) => reasons.push("FAIL: " + msg);
  const logEntries = opts.logEntries ?? null;
  const pinnedPubkey = opts.pinnedPubkey ?? null;
  const checkpoints = opts.checkpoints ?? null;

  const core = verifyAer1Core(receipt);
  reasons.push(...core.reasons);
  const raw = core.raw;
  const payload = core.payload;
  if (payload === null) return { ok: false, reasons };

  if (!canonicalBytes(payload).equals(raw as Buffer)) {
    fail(
      "canonical payload does not re-encode byte-exactly; this is not a Runseal receipt as issued",
    );
  }

  if (!pyTruthy(receipt["metadata_hash"])) {
    fail(
      "metadata_hash is missing (Runseal receipts carry the Section 3.1 metadata hash)",
    );
  }
  if (receipt["receipt_schema_version"] !== RECEIPT_SCHEMA_VERSION) {
    fail(
      "receipt_schema_version is " +
        pyRepr(receipt["receipt_schema_version"] ?? null) +
        '; Runseal receipts carry the AER-1 "0.4" form',
    );
  }
  if (receipt["provenance_class"] !== PROVENANCE_CLASS) {
    fail(
      "provenance_class is " +
        pyRepr(receipt["provenance_class"] ?? null) +
        "; Runseal receipts are " +
        PROVENANCE_CLASS,
    );
  }

  let rs = payload["runseal"];
  let inp = payload["inputs"];
  let outp = payload["outputs"];
  if (!isObj(rs)) {
    fail("canonical payload carries no Runseal run record");
    rs = {};
  }
  if (!isObj(inp)) {
    fail("canonical payload carries no recorded inputs");
    inp = {};
  }
  if (!isObj(outp)) {
    fail("canonical payload carries no recorded outputs");
    outp = {};
  }
  const rsO = rs as Obj;
  const inpO = inp as Obj;
  const outpO = outp as Obj;

  const text = (v: unknown): string => (typeof v === "string" ? v : "");
  const objHash = (v: unknown): string => objSha256(v === undefined ? null : v);

  if (sha256Hex(text(inpO["code"])) !== inpO["code_sha256"]) {
    fail("code_sha256 mismatch: the recorded code does not hash to its claimed hash");
  }
  if (objHash(inpO["inputs"]) !== inpO["inputs_sha256"]) {
    fail(
      "inputs_sha256 mismatch: the recorded inputs do not hash to their claimed hash",
    );
  }
  for (const [name, value] of [
    ["environment_sha256", rsO["environment"]],
    ["egress_sha256", rsO["egress"]],
    ["browser_events_sha256", rsO["browser_events"]],
  ] as Array<[string, unknown]>) {
    if (objHash(value) !== rsO[name]) {
      fail(`${name} mismatch: recomputed value does not match the receipt`);
    }
  }
  if (
    rsO["policy"] !== null &&
    rsO["policy"] !== undefined &&
    objHash(rsO["policy"]) !== rsO["policy_sha256"]
  ) {
    fail("policy_sha256 mismatch: the stated policy does not hash to its claimed hash");
  }
  const grader = rsO["grader"];
  if (pyTruthy(grader)) {
    if (!isObj(grader)) {
      fail("grader record is not an object");
    } else {
      if (sha256Hex(text(grader["code"])) !== grader["code_sha256"]) {
        fail(
          "grader code_sha256 mismatch: the sealed grader code does not hash to its claimed hash",
        );
      }
      if (sha256Hex(text(grader["stdout"])) !== grader["stdout_sha256"]) {
        fail(
          "grader stdout_sha256 mismatch: the sealed grader output does not hash to its claimed hash",
        );
      }
    }
  }
  if (sha256Hex(text(outpO["stdout"])) !== outpO["stdout_sha256"]) {
    fail("stdout_sha256 mismatch: the recorded stdout does not hash to its claimed hash");
  }
  if (sha256Hex(text(outpO["stderr"])) !== outpO["stderr_sha256"]) {
    fail("stderr_sha256 mismatch: the recorded stderr does not hash to its claimed hash");
  }
  let files = outpO["files"];
  if (!Array.isArray(files)) {
    fail("outputs files is not a list");
    files = [];
  }
  const outputHashes: string[] = [];
  for (const o of files as unknown[]) {
    if (!isObj(o)) {
      fail("output entry is not an object: " + pyRepr(o));
      outputHashes.push("");
      continue;
    }
    const sha = o["sha256"];
    if (typeof sha !== "string" || sha.length !== 64) {
      fail("output " + pyRepr(o["name"] ?? null) + " has a malformed sha256");
    }
    outputHashes.push(typeof sha === "string" ? sha : "");
    const content = o["content"];
    if (content !== null && content !== undefined) {
      let rawContent: Buffer | null = null;
      if (typeof content === "string") {
        rawContent =
          o["content_encoding"] === "base64"
            ? Buffer.from(content, "base64")
            : Buffer.from(content, "utf8");
      }
      if (rawContent === null) {
        fail("output " + pyRepr(o["name"] ?? null) + " content cannot be decoded");
        continue;
      }
      if (sha256Hex(rawContent) !== sha) {
        fail(
          "output " +
            pyRepr(o["name"] ?? null) +
            " content does not hash to its sealed sha256",
        );
      }
      if (rawContent.length !== o["size_bytes"]) {
        fail(
          "output " +
            pyRepr(o["name"] ?? null) +
            " content size does not match its sealed size_bytes",
        );
      }
    }
  }
  const safeHashes = [...outputHashes, outpO["stdout_sha256"], outpO["stderr_sha256"]].map(
    (h) => (typeof h === "string" ? h : ""),
  );
  let root: string | null;
  try {
    root = merkleRoot(safeHashes);
  } catch {
    root = null;
  }
  const claimedRoot = outpO["outputs_merkle_root"] ?? null;
  if (root !== claimedRoot) {
    fail("outputs merkle root mismatch: recomputed " + pyStr(root));
  }

  const sigs = receipt["signatures"];
  let signerPk: Buffer | null = null;
  if (!Array.isArray(sigs) || sigs.length === 0) {
    fail(
      "no signatures in receipt (Runseal receipts are signed under the AER-1 Ed25519 profile)",
    );
  } else {
    for (const entry of sigs) {
      if (isObj(entry) && entry["algorithm"] === "Ed25519") {
        try {
          signerPk = b64DecodeStrict(entry["public_key"]);
        } catch {
          signerPk = null;
        }
        break;
      }
    }
    if (signerPk === null || signerPk.length !== 32) {
      fail("no usable Ed25519 signature entry in receipt");
      signerPk = null;
    }
  }
  if (signerPk !== null) {
    if (pinnedPubkey) {
      let pin: string | null = pinnedPubkey;
      if (pin.startsWith("did:key:")) {
        try {
          pin = pubkeyFromDidKey(pin).toString("hex");
        } catch {
          pin = null;
        }
      }
      if (pin !== signerPk.toString("hex")) {
        fail(
          `signer key ${signerPk.toString("hex")} does not match pinned public key ${pinnedPubkey}`,
        );
      }
    }
    const signerRec = isObj(rsO["signer"]) ? (rsO["signer"] as Obj) : {};
    const recPk = signerRec["public_key_hex"];
    if (
      recPk !== null &&
      recPk !== undefined &&
      recPk !== signerPk.toString("hex")
    ) {
      fail("the committed signer record names a different key than the one that signed");
    }
    const recDid = signerRec["did"];
    if (
      recDid !== null &&
      recDid !== undefined &&
      recDid !== didKeyFor(signerPk)
    ) {
      fail("the committed signer DID does not match the key that signed");
    }
  }

  const ohRaw = receipt["output_hash"];
  const oh = pyTruthy(ohRaw) ? ohRaw : "";
  if (typeof oh !== "string") {
    // Mirrors the Python verifier, where a non-string output_hash
    // raises inside the layer and the whole verification fails
    // closed with a single reason.
    throw new TypeError("output_hash is not a string");
  }
  const colon = oh.indexOf(":");
  const ohHex = colon >= 0 ? oh.slice(colon + 1) : "";
  let t = receipt["transparency"];
  if (!isObj(t) || !pyTruthy(t)) {
    fail("no transparency anchor in receipt");
    t = {};
  } else {
    const tO = t as Obj;
    let expect: string | null = null;
    let malformed = false;
    try {
      expect = sha256Hex(
        Buffer.concat([hexToBytesStrict(tO["prev_hash"]), hexToBytesStrict(ohHex)]),
      );
    } catch {
      malformed = true;
    }
    if (malformed) {
      fail("transparency anchor is malformed (missing or invalid hashes)");
    } else {
      if (expect !== tO["entry_hash"]) {
        fail("transparency entry_hash does not bind prev_hash and output_hash");
      }
      if (tO["output_hash"] !== oh) {
        fail("transparency anchor names a different output_hash");
      }
    }
  }
  const tO = t as Obj;

  let checkpointUsed: number | null = null;
  if (logEntries !== null) {
    const idx = tO["index"];
    if (
      typeof idx !== "number" ||
      !Number.isInteger(idx) ||
      idx < 0 ||
      idx >= logEntries.length
    ) {
      fail(
        "receipt transparency index " +
          pyRepr(idx === undefined ? null : idx) +
          " not present in supplied log",
      );
    } else {
      const entry = logEntries[idx] as unknown;
      if (!isObj(entry)) {
        fail("log entry at the receipt index is not an object");
      } else {
        if (entry["receipt_id"] !== receipt["id"]) {
          fail("log entry receipt_id does not match receipt");
        }
        if (entry["statement_sha256"] !== ohHex) {
          fail("log entry statement_sha256 does not match the receipt output_hash");
        }
        if (entry["prev_hash"] !== tO["prev_hash"]) {
          fail("log entry prev_hash does not match receipt");
        }
        if (entry["entry_hash"] !== tO["entry_hash"]) {
          fail("log entry entry_hash does not match receipt");
        }
      }
      let start = 0;
      let prev = sha256Hex("runseal-genesis");
      if (pyTruthy(checkpoints)) {
        const usable = (checkpoints as Array<Record<string, unknown>>).filter(
          (c) =>
            isObj(c) &&
            typeof c["index"] === "number" &&
            Number.isInteger(c["index"]) &&
            0 <= (c["index"] as number) &&
            (c["index"] as number) < logEntries.length,
        );
        if (usable.length) {
          const cp = usable.reduce((a, b) =>
            (a["index"] as number) >= (b["index"] as number) ? a : b,
          );
          const [cpOk, cpWhy] = verifyCheckpoint(cp, signerPk);
          const head = logEntries[cp["index"] as number] as unknown;
          if (!cpOk) {
            fail(
              `signed checkpoint at index ${cp["index"]} does not verify (${cpWhy})`,
            );
          } else if (!isObj(head) || head["entry_hash"] !== cp["entry_hash"]) {
            fail(
              `signed checkpoint at index ${cp["index"]} names a different chain head`,
            );
          } else {
            start = (cp["index"] as number) + 1;
            prev = cp["entry_hash"] as string;
            checkpointUsed = cp["index"] as number;
          }
        }
      }
      for (let i = start; i < logEntries.length; i++) {
        const e = logEntries[i] as unknown;
        const stmtHash = isObj(e) ? e["statement_sha256"] : undefined;
        if (typeof stmtHash !== "string") {
          fail(`transparency chain broken at index ${i} (malformed log entry)`);
          break;
        }
        let expect: string;
        try {
          expect = sha256Hex(
            Buffer.concat([hexToBytesStrict(prev), hexToBytesStrict(stmtHash)]),
          );
        } catch {
          fail(`transparency chain broken at index ${i} (bad hash encoding)`);
          break;
        }
        const eO = e as Obj;
        if (
          eO["prev_hash"] !== prev ||
          eO["entry_hash"] !== expect ||
          eO["index"] !== i
        ) {
          fail(`transparency chain broken at index ${i}`);
          break;
        }
        prev = eO["entry_hash"] as string;
      }
    }
  }

  const ok = reasons.length === 0;
  if (ok) {
    const passReasons = [
      "PASS: AER-1 receipt verified (output commitment, metadata hash, " +
        "provenance binding, Ed25519 signature, all Runseal field hashes " +
        "recomputed and matching, transparency anchor consistent)",
    ];
    if (checkpointUsed !== null) {
      passReasons.push(
        `chain verified from the signed checkpoint at index ${checkpointUsed} ` +
          "(checkpoint signature valid; the walk did not need genesis)",
      );
    }
    const outcome = pyTruthy(rsO["outcome"]) ? rsO["outcome"] : {};
    if (isObj(outcome) && outcome["kind"] === "no_verdict") {
      const detail =
        outcome["detail"] || outcome["failure_kind"] || "unknown";
      passReasons.push(
        `OUTCOME: NO VERDICT (infrastructure failure: ${pyStr(detail)}) — the sandbox ` +
          "itself failed, so this receipt records no result for the task; " +
          "it is not a pass and not a task failure",
      );
    }
    return { ok, reasons: passReasons };
  }
  return { ok, reasons };
}

/** Verify a Runseal receipt. Returns the verdict as data:
 * { verdict: "PASS" | "FAIL", ok, reasons }, the same shape the
 * Runseal MCP server returns. Never throws: a malformed receipt is
 * a FAIL, not a crash. */
export function verifyReceipt(
  receipt: unknown,
  opts: VerifyOptions = {},
): VerifyResult {
  try {
    if (!isObj(receipt)) {
      return {
        verdict: "FAIL",
        ok: false,
        reasons: ["FAIL: receipt is not a JSON object"],
      };
    }
    if (isOldEnvelope(receipt)) {
      return {
        verdict: "FAIL",
        ok: false,
        reasons: ["FAIL: " + OLD_FORMAT_MESSAGE],
      };
    }
    const { ok, reasons } = verifyRunsealLayer(receipt, opts);
    return { verdict: ok ? "PASS" : "FAIL", ok, reasons };
  } catch (e) {
    return {
      verdict: "FAIL",
      ok: false,
      reasons: [
        `FAIL: this receipt could not be verified (${(e as Error).name}: ${(e as Error).message}); treat it as not verified`,
      ],
    };
  }
}
