/**
 * Canonical JSON and hashing helpers, byte-compatible with the
 * Python runsealtech package (runseal/canonical.py).
 *
 * Canonical form: UTF-8 JSON, keys sorted by Unicode code point, no
 * whitespace. Two spellings exist in the Python package and both are
 * reproduced exactly:
 *
 * - canonicalBytes(obj): json.dumps(..., ensure_ascii=False), the
 *   form the output_hash commits to and the Ed25519 signature
 *   covers.
 * - canonicalBytesAscii(obj): json.dumps(...) with Python's default
 *   ensure_ascii=True, the form the Section 3.1 metadata hash and
 *   the Section 3.3 input hash are computed over.
 *
 * Numbers: signed material carries integers and strings only
 * (durations are integer milliseconds, money is integer
 * micro-dollars), so the encoding is exact and portable. Integers
 * print as plain decimal digits, like Python ints. Non-integer
 * doubles print with Python's repr algorithm (shortest round-trip
 * digits, Python's fixed/scientific cut-over and exponent padding),
 * so a float that appears in recorded inputs hashes identically in
 * both implementations. One inherent JavaScript limit: a double
 * cannot distinguish the integer 1 from the float 1.0, so an
 * integral float in foreign material serializes as an integer here;
 * Runseal's own builders never emit integral floats into signed
 * material.
 */
import { createHash } from "node:crypto";

function escapeString(s: string, ensureAscii: boolean): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += "\\\\";
    else if (c === 0x08) out += "\\b";
    else if (c === 0x09) out += "\\t";
    else if (c === 0x0a) out += "\\n";
    else if (c === 0x0c) out += "\\f";
    else if (c === 0x0d) out += "\\r";
    else if (c < 0x20 || (ensureAscii && c >= 0x7f)) {
      out += "\\u" + c.toString(16).padStart(4, "0");
    } else {
      out += s[i];
    }
  }
  return out + '"';
}

/** Python repr() for a finite double that is not handled as an int. */
export function pyFloatRepr(x: number): string {
  if (x === 0) return "0.0";
  const neg = x < 0;
  const ax = Math.abs(x);
  const m = /^(\d)(?:\.(\d+))?e([+-]?\d+)$/.exec(ax.toExponential());
  if (!m) throw new Error("cannot format number: " + x);
  const digits = m[1] + (m[2] || "");
  const exp = parseInt(m[3], 10);
  const decpt = exp + 1;
  let body: string;
  if (decpt > -4 && decpt <= 16) {
    if (decpt <= 0) {
      body = "0." + "0".repeat(-decpt) + digits;
    } else if (decpt >= digits.length) {
      body = digits + "0".repeat(decpt - digits.length) + ".0";
    } else {
      body = digits.slice(0, decpt) + "." + digits.slice(decpt);
    }
  } else {
    body = digits.length > 1 ? digits[0] + "." + digits.slice(1) : digits;
    body +=
      "e" + (exp < 0 ? "-" : "+") + Math.abs(exp).toString().padStart(2, "0");
  }
  return (neg ? "-" : "") + body;
}

export function formatCanonicalNumber(n: number): string {
  if (!Number.isFinite(n)) {
    throw new Error("canonical JSON cannot carry a non-finite number");
  }
  if (Number.isInteger(n)) {
    if (Math.abs(n) < 1e21) return BigInt(n).toString();
    return pyFloatRepr(n);
  }
  return pyFloatRepr(n);
}

/** Compare two strings by Unicode code point, as Python sorts str. */
export function compareCodePoints(a: string, b: string): number {
  const ai = [...a];
  const bi = [...b];
  const n = Math.min(ai.length, bi.length);
  for (let i = 0; i < n; i++) {
    const d = ai[i].codePointAt(0)! - bi[i].codePointAt(0)!;
    if (d !== 0) return d;
  }
  return ai.length - bi.length;
}

function serialize(value: unknown, ensureAscii: boolean): string {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") return formatCanonicalNumber(value);
  if (typeof value === "string") return escapeString(value, ensureAscii);
  if (Array.isArray(value)) {
    const parts = value.map((v) =>
      v === undefined || typeof v === "function" || typeof v === "symbol"
        ? "null"
        : serialize(v, ensureAscii),
    );
    return "[" + parts.join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter(
        (k) =>
          obj[k] !== undefined &&
          typeof obj[k] !== "function" &&
          typeof obj[k] !== "symbol",
      )
      .sort(compareCodePoints);
    const parts = keys.map(
      (k) => escapeString(k, ensureAscii) + ":" + serialize(obj[k], ensureAscii),
    );
    return "{" + parts.join(",") + "}";
  }
  throw new Error("canonical JSON cannot carry a value of type " + typeof value);
}

/** Canonical bytes with ensure_ascii=False (the signed form). */
export function canonicalBytes(obj: unknown): Buffer {
  return Buffer.from(serialize(obj, false), "utf8");
}

/** Canonical bytes with Python's ensure_ascii=True (hash-only form). */
export function canonicalBytesAscii(obj: unknown): Buffer {
  return Buffer.from(serialize(obj, true), "utf8");
}

export function sha256Hex(data: string | Buffer): string {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  return createHash("sha256").update(buf).digest("hex");
}

export function objSha256(obj: unknown): string {
  return sha256Hex(canonicalBytes(obj));
}

/** Merkle root over a list of hex sha256 strings. Empty list hashes empty. */
export function merkleRoot(hashes: string[]): string {
  if (hashes.length === 0) return sha256Hex(Buffer.alloc(0));
  let level: Buffer[] = hashes.map((h) => {
    if (!/^(?:[0-9a-fA-F]{2})*$/.test(h)) {
      throw new Error("hash is not valid hex: " + h);
    }
    return Buffer.from(h, "hex");
  });
  while (level.length > 1) {
    const nxt: Buffer[] = [] as Buffer[];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      nxt.push(createHash("sha256").update(Buffer.concat([left, right])).digest());
    }
    level = nxt;
  }
  return level[0].toString("hex");
}
