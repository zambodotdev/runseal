// Runseal receipt verification core, shared with the registry.
// Extracted verbatim from registry/netlify/netlify/functions/
// registry.mjs (the full-parity checkReceipt procedure: the AER-1
// core checks plus the Runseal layer, mirroring runseal/verify.py
// and runseal/aer1.py). The registry copy stays where it is (the
// Netlify registry is frozen); this copy serves the x402 proof
// issuance service so both run the identical 30-check procedure.
// If the reference procedure changes, re-extract; do not fork the
// logic by hand.

const enc = new TextEncoder();

function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256hexBytes(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

// Python json.dumps(value, sort_keys=True, separators=(",", ":")) with
// the default ensure_ascii=True, reproduced for the two AER-1 hashes
// that are computed over a serialization: the Section 3.1 metadata
// hash and the Section 3.3 input hash (runseal/receipt.py:
// metadata_hash_of and input_hash_of). Strings are escaped the way
// Python escapes them (every code unit outside printable ASCII
// becomes a \uXXXX escape), object keys are sorted by code point,
// numbers render with Python's float repr, and there is no
// whitespace.
// Canonical serialization follows the Python reference exactly
// (differential swarm, 2026-12-09): object keys sort by Unicode
// code point, and non-integer numbers render with Python's float
// repr (scientific below 1e-4, exponent zero-padded to two
// digits). The old code used JS String() formatting and UTF-16
// key order, so a receipt whose commitments were computed by the
// reference implementation failed the registry's input hash while
// a JS-formatted one passed: the registry disagreed with the
// offline verifier on genuine receipts. Integer-valued numbers
// render as integers, matching Python ints (a float like 100.0 in
// hashed material is the documented JS residual, the same family
// as the >2^53 integer limit).
function pyFloat(v) {
  const neg = v < 0 ? "-" : "";
  const m = Math.abs(v).toExponential().match(/^(\d)(?:\.(\d+))?e([+-]\d+)$/);
  if (!m) return String(v);
  const digits = (m[1] + (m[2] || "")).replace(/0+$/, "") || "0";
  const E = parseInt(m[3], 10);
  if (E < -4 || E >= 16) {
    const mant = digits.length > 1 ? digits[0] + "." + digits.slice(1) : digits;
    return neg + mant + "e" + (E < 0 ? "-" : "+") + String(Math.abs(E)).padStart(2, "0");
  }
  if (E >= 0) {
    if (digits.length > E + 1) return neg + digits.slice(0, E + 1) + "." + digits.slice(E + 1);
    return neg + digits + "0".repeat(E + 1 - digits.length);
  }
  return neg + "0." + "0".repeat(-E - 1) + digits;
}

function numForm(v) {
  if (typeof v !== "number" || !Number.isFinite(v)) return JSON.stringify(v);
  return Number.isInteger(v) ? String(v) : pyFloat(v);
}

function cmpCodePoints(a, b) {
  const ai = [...a], bi = [...b];
  const n = Math.min(ai.length, bi.length);
  for (let i = 0; i < n; i++) {
    const d = ai[i].codePointAt(0) - bi[i].codePointAt(0);
    if (d) return d;
  }
  return ai.length - bi.length;
}

function sortedKeys(obj) { return Object.keys(obj).sort(cmpCodePoints); }

// Canonical JSON, raw UTF-8 form: the form Runseal payloads and
// field hashes use (runseal/canonical.py canonical_bytes).
function canonRaw(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number") return numForm(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonRaw).join(",") + "]";
  return "{" + sortedKeys(value).map(k => JSON.stringify(k) + ":" + canonRaw(value[k])).join(",") + "}";
}

function pyJsonString(s) {
  const raw = JSON.stringify(s);
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    out += code > 126 ? "\\u" + code.toString(16).padStart(4, "0") : raw[i];
  }
  return out;
}

function pyDumps(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") return numForm(value);
  if (typeof value === "string") return pyJsonString(value);
  if (Array.isArray(value)) return "[" + value.map(pyDumps).join(",") + "]";
  const keys = sortedKeys(value);
  return "{" + keys.map(k => pyJsonString(k) + ":" + pyDumps(value[k])).join(",") + "}";
}

async function sha256hexText(text) {
  return sha256hexBytes(enc.encode(text));
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const B64_STRICT_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const PROV_RE = /^(EXECUTED BY [A-Z0-9][A-Z0-9 ._-]*|OBSERVED VIA GATEWAY|LOGGED BY AGENT)$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

function bytesToHex(bytes) {
  return [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
}

function b64encodeBytes(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58encode(bytes) {
  const digits = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      const n = digits[i] * 256 + carry;
      digits[i] = n % 58;
      carry = Math.floor(n / 58);
    }
    while (carry) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
  }
  let out = "";
  for (const byte of bytes) { if (byte === 0) out += "1"; else break; }
  return out + digits.reverse().map(d => B58_ALPHABET[d]).join("");
}

function didKeyFor(pkBytes) {
  const marked = new Uint8Array(pkBytes.length + 2);
  marked[0] = 0xed; marked[1] = 0x01; marked.set(pkBytes, 2);
  return "did:key:z" + b58encode(marked);
}

function calendarOk(ts) {
  if (typeof ts !== "string" || !RFC3339_RE.test(ts)) return false;
  if (!ts.endsWith("Z")) {
    const off = ts.slice(-6);
    const oh = parseInt(off.slice(1, 3), 10), om = parseInt(off.slice(4, 6), 10);
    if (!(oh >= 0 && oh <= 23 && om >= 0 && om <= 59)) return false;
  }
  const year = +ts.slice(0, 4), month = +ts.slice(5, 7), day = +ts.slice(8, 10);
  const hour = +ts.slice(11, 13), minute = +ts.slice(14, 16), second = +ts.slice(17, 19);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const maxDay = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return day >= 1 && day <= maxDay;
}

async function merkleRoot(hexHashes) {
  if (!hexHashes.length) return sha256hexBytes(new Uint8Array(0));
  let level = hexHashes.map(hexToBytes);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      const both = new Uint8Array(left.length + right.length);
      both.set(left); both.set(right, left.length);
      next.push(hexToBytes(await sha256hexBytes(both)));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

async function checkReceipt(receipt) {
  // Full-parity verification (differential swarm, 2026-12-09). The
  // three-implementation verdict matrix (DIFF-SWARM.md) proved the
  // old 8-check set disagreed with the offline verifier and the
  // browser verifier on 20+ receipt classes: it recomputed nothing
  // inside the payload, verified only signatures[0], ignored the
  // algorithm label, tolerated non-strict base64, accepted the
  // legacy payload envelope, and required canonical_byte_length
  // where the reference checks it only when present. This procedure
  // now mirrors the reference (runseal/verify.py + runseal/aer1.py,
  // and assets/aer1-verify.js): the AER-1 core checks, then the
  // Runseal layer. The verdict is PASS only when every check passes
  // and at least one Ed25519 signature verified. A receipt with no
  // Runseal run record FAILs here: this registry's bare PASS/FAIL
  // cannot express the browser's qualified core-only verdict, so it
  // does not issue one. Legacy schema 0.2/0.3 receipts FAIL: their
  // provenance is not cryptographically bound. The transparency
  // chain against a log stays in the offline verifier (verify
  // --log); the anchor's self-consistency is checked here.
  const checks = [];
  const push = (name, ok) => checks.push({ name, ok: !!ok });
  const finish = () => ({
    verdict: checks.length > 0 && checks.every(c => c.ok) ? "PASS" : "FAIL",
    checks,
    receipt_id: receipt && typeof receipt === "object" && typeof receipt.id === "string" ? receipt.id : null,
  });
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { verdict: "FAIL", checks: [{ name: "payload decodes", ok: false }], receipt_id: null };
  }
  if ("payload" in receipt || "payloadType" in receipt) {
    push("AER-1 form", false);
    push("payload decodes", false);
    return finish();
  }
  const CORE = ["id", "receipt_schema_version", "created_at", "tool", "provenance_class", "canonical_bytes", "output_hash", "verification_status"];
  if (CORE.some(k => !(k in receipt))) {
    push("AER-1 core members present", false);
    return finish();
  }
  push("id is a lowercase UUID", typeof receipt.id === "string" && UUID_RE.test(receipt.id) && receipt.id !== "00000000-0000-0000-0000-000000000000");
  push("receipt_schema_version is a non-empty string", typeof receipt.receipt_schema_version === "string" && !!receipt.receipt_schema_version);
  const calOk = calendarOk(receipt.created_at);
  push("created_at is a calendar-valid RFC 3339 timestamp", calOk);
  if (calOk) push("created_at is not in the future", Date.parse(receipt.created_at) <= Date.now());
  const tool = receipt.tool;
  push("tool names name, version and scope", !!tool && typeof tool === "object" && ["name", "version", "scope"].every(k => typeof tool[k] === "string" && !!tool[k]));
  push("provenance_class is an AER-1 provenance class", typeof receipt.provenance_class === "string" && PROV_RE.test(receipt.provenance_class));
  if ("hash_algorithm" in receipt) push("hash_algorithm agrees with sha256", receipt.hash_algorithm === "sha256");
  push("verification_status is 'verified'", receipt.verification_status === "verified");
  let raw = null, payload = null;
  const cb = receipt.canonical_bytes;
  if (typeof cb === "string" && B64_STRICT_RE.test(cb)) {
    try { raw = b64decode(cb); } catch (e) { raw = null; }
    if (raw !== null && b64encodeBytes(raw) !== cb) raw = null;
  }
  push("payload decodes", raw !== null);
  if (raw !== null) {
    try {
      const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) payload = parsed;
    } catch (e) { payload = null; }
  }
  push("payload present", !!payload);
  let ohOk = false;
  if (raw !== null && typeof receipt.output_hash === "string" && HASH_RE.test(receipt.output_hash)) {
    ohOk = receipt.output_hash === "sha256:" + (await sha256hexBytes(raw));
  }
  push("output hash matches payload", ohOk);
  if (raw !== null && receipt.canonical_byte_length != null) {
    push("canonical byte length matches payload", receipt.canonical_byte_length === raw.length);
  }
  const rsRaw = payload && typeof payload === "object" ? payload.runseal : null;
  const hasRs = !!rsRaw && typeof rsRaw === "object" && !Array.isArray(rsRaw);
  if (receipt.metadata_hash != null) {
    let mOk = false;
    if (typeof receipt.metadata_hash === "string" && HASH_RE.test(receipt.metadata_hash) && tool && typeof tool === "object") {
      const block = {
        created_at: receipt.created_at, id: receipt.id, output_hash: receipt.output_hash,
        provenance_class: receipt.provenance_class, receipt_schema_version: receipt.receipt_schema_version,
        tool: { name: tool.name, scope: tool.scope, version: tool.version },
      };
      mOk = receipt.metadata_hash === "sha256:" + (await sha256hexText(pyDumps(block)));
    }
    push("metadata hash matches receipt members", mOk);
  } else if (hasRs) {
    push("metadata hash matches receipt members", false);
  }
  const innerVersion = payload ? payload.receipt_schema_version : null;
  const isLegacy = innerVersion === "0.2" || innerVersion === "0.3"
    || (innerVersion == null && (receipt.receipt_schema_version === "0.2" || receipt.receipt_schema_version === "0.3"));
  if (payload && isLegacy) {
    push("legacy receipt: provenance is not cryptographically bound in schema 0.2/0.3", false);
  } else if (payload) {
    push("receipt_schema_version: outer matches committed version", innerVersion != null && String(innerVersion) === String(receipt.receipt_schema_version));
    const committed = payload.issuer_claims && typeof payload.issuer_claims === "object" ? payload.issuer_claims.provenance_class : null;
    push("provenance binding: outer class matches the committed claim", committed != null && committed === receipt.provenance_class);
    if (receipt.input_hash != null) {
      let iOk = false;
      if (typeof receipt.input_hash === "string" && HASH_RE.test(receipt.input_hash) && "inputs" in payload) {
        iOk = receipt.input_hash === "sha256:" + (await sha256hexText(pyDumps(payload.inputs)));
      }
      push("input hash matches payload", iOk);
    }
  }
  // Signatures: every entry labeled Ed25519 must verify (the
  // reference core rule); unrecognized algorithms are ignored, as
  // the profile prescribes; the label match is exact-case.
  const sigs = receipt.signatures;
  let verifiedSignerHex = null;
  if (sigs != null && !Array.isArray(sigs)) {
    push("Ed25519 signature over the payload", false);
  } else if (Array.isArray(sigs) && sigs.length && raw !== null) {
    let anyEd = false, allOk = true;
    for (const entry of sigs) {
      if (!entry || typeof entry !== "object") { allOk = false; continue; }
      if (entry.algorithm !== "Ed25519") continue;
      anyEd = true;
      try {
        const pk = b64decode(entry.public_key);
        const sg = b64decode(entry.signature);
        if (pk.length !== 32 || sg.length !== 64) { allOk = false; continue; }
        const key = await crypto.subtle.importKey("raw", pk, { name: "Ed25519" }, false, ["verify"]);
        const good = await crypto.subtle.verify({ name: "Ed25519" }, key, sg, raw);
        if (good && !verifiedSignerHex) verifiedSignerHex = bytesToHex(pk);
        if (!good) allOk = false;
      } catch (e) { allOk = false; }
    }
    push("Ed25519 signature over the payload", anyEd && allOk);
  } else {
    push("Ed25519 signature over the payload", false);
  }
  if (rsRaw != null && !hasRs) push("runseal: run record is an object", false);
  if (payload && !hasRs && rsRaw == null) {
    push("runseal: run record is present", false);
  }
  if (hasRs) {
    const rs = rsRaw;
    push("runseal: receipt_schema_version is the AER-1 0.4 form", receipt.receipt_schema_version === "0.4");
    push("runseal: provenance_class is EXECUTED BY RUNSEAL", receipt.provenance_class === "EXECUTED BY RUNSEAL");
    if (!receipt.metadata_hash) push("runseal: metadata_hash is present", false);
    if (raw !== null) {
      const reBytes = enc.encode(canonRaw(payload));
      let same = reBytes.length === raw.length;
      if (same) { for (let i = 0; i < raw.length; i++) { if (reBytes[i] !== raw[i]) { same = false; break; } } }
      push("runseal: canonical payload re-encodes byte-exactly", same);
    }
    const inp = payload.inputs || {};
    const outp = payload.outputs || {};
    const fh = async (name, value, want, required) => {
      if (want == null) { if (required) push("runseal: " + name + " is present", false); return; }
      const v = value === undefined ? null : value;
      const got = await sha256hexText(typeof v === "string" ? v : canonRaw(v));
      push("runseal: " + name + " recomputes", got === want);
    };
    await fh("code_sha256", inp.code != null ? inp.code : "", inp.code_sha256, true);
    await fh("inputs_sha256", inp.inputs != null ? inp.inputs : null, inp.inputs_sha256, true);
    await fh("environment_sha256", rs.environment, rs.environment_sha256, true);
    await fh("egress_sha256", rs.egress, rs.egress_sha256, true);
    await fh("browser_events_sha256", rs.browser_events, rs.browser_events_sha256, rs.browser_events != null);
    if (rs.policy != null) await fh("policy_sha256", rs.policy, rs.policy_sha256, true);
    if (rs.grader) {
      if (typeof rs.grader !== "object" || Array.isArray(rs.grader)) {
        push("runseal: grader record is an object", false);
      } else if (Object.keys(rs.grader).length) {
        await fh("grader code_sha256", rs.grader.code != null ? rs.grader.code : "", rs.grader.code_sha256, true);
        await fh("grader stdout_sha256", rs.grader.stdout != null ? rs.grader.stdout : "", rs.grader.stdout_sha256, true);
      }
    }
    await fh("stdout_sha256", outp.stdout != null ? outp.stdout : "", outp.stdout_sha256, true);
    await fh("stderr_sha256", outp.stderr != null ? outp.stderr : "", outp.stderr_sha256, true);
    const files = Array.isArray(outp.files) ? outp.files : [];
    const hashes = [];
    for (const f of files) {
      if (!f || typeof f !== "object") { push("runseal: output entry is an object", false); hashes.push(""); continue; }
      hashes.push(typeof f.sha256 === "string" ? f.sha256 : "");
      if (f.content != null) {
        let bytes = null;
        if (f.content_encoding === "base64") { try { bytes = b64decode(f.content); } catch (e) { bytes = null; } }
        else bytes = enc.encode(f.content);
        if (bytes === null) { push("runseal: output " + f.name + " content decodes", false); continue; }
        push("runseal: output " + f.name + " content hashes to its sealed sha256", (await sha256hexBytes(bytes)) === f.sha256);
        push("runseal: output " + f.name + " content size matches", bytes.length === f.size_bytes);
      }
    }
    const root = await merkleRoot(hashes.concat([outp.stdout_sha256 || "", outp.stderr_sha256 || ""]));
    push("runseal: outputs Merkle root recomputes", root === outp.outputs_merkle_root);
    const t = receipt.transparency;
    let anchorOk = false;
    if (t && typeof t === "object"
      && t.output_hash === receipt.output_hash
      && typeof t.prev_hash === "string" && HEX64_RE.test(t.prev_hash)
      && typeof t.entry_hash === "string" && HEX64_RE.test(t.entry_hash)
      && typeof receipt.output_hash === "string" && receipt.output_hash.startsWith("sha256:")) {
      try {
        const prev = hexToBytes(t.prev_hash);
        const oh = hexToBytes(receipt.output_hash.slice("sha256:".length));
        const joined = new Uint8Array(prev.length + oh.length);
        joined.set(prev); joined.set(oh, prev.length);
        anchorOk = t.entry_hash === (await sha256hexBytes(joined));
      } catch (e) { anchorOk = false; }
    }
    push("transparency anchor matches output hash", anchorOk);
    if (!Array.isArray(sigs) || !sigs.length) push("runseal: a signature is present", false);
    else if (!sigs.some(e => e && e.algorithm === "Ed25519")) push("runseal: an Ed25519 signature is present", false);
    if (verifiedSignerHex) {
      const rec = rs.signer && typeof rs.signer === "object" ? rs.signer : {};
      let bindOk = true;
      if (rec.public_key_hex != null && String(rec.public_key_hex).toLowerCase() !== verifiedSignerHex) bindOk = false;
      else if (rec.did != null && rec.did !== didKeyFor(hexToBytes(verifiedSignerHex))) bindOk = false;
      push("runseal: signer record names the key that signed", bindOk);
    }
  }
  return finish();
}


export { checkReceipt };
