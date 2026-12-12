// ===========================================================================
// Runseal x402 hosted proof issuance service: SINGLE-FILE Cloudflare
// Workers bundle (worker-single.mjs).
//
// Generated mechanically from the multi-file bundle in this
// directory (worker.mjs + service.mjs + verify-core.mjs +
// example-receipt.mjs + openapi.json, the four shared files
// byte-identical to ~/workspace/runseal/x402/) so the whole worker
// can be pasted into the Cloudflare dashboard web editor, which
// has no bundler. The only transforms applied, per section below:
//   verify-core.mjs     : the `export { checkReceipt };` line removed
//   example-receipt.mjs : `export const` -> `const`
//   openapi.json        : inlined verbatim as the value of openapiDoc
//   service.mjs         : its two import lines removed; the leading
//                         `export ` stripped from its declarations
//   worker.mjs          : its two import lines removed
// No service logic, amount, payTo, network, asset or config default
// was changed. The entry at the bottom is worker.mjs verbatim
// apart from the imports: it builds the service once per isolate
// from the Worker's env bindings (X402_FACILITATOR_URL,
// REGISTRY_BASE_URL, SITE_BASE_URL, X402_PUBLIC_URL) with the
// production defaults inlined.
//
// Runtime requirement, unchanged from the multi-file bundle:
// compatibility_flags = ["nodejs_compat"] and the compatibility
// date from wrangler.toml (2025-09-01). The flag is load-bearing
// for the Buffer global used by the base64 helpers in service.mjs.
// Deploy steps: see DASHBOARD-DEPLOY.md in this directory.
// ===========================================================================

// ===========================================================================
// [INLINED SOURCE: verify-core.mjs]
// ===========================================================================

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

// ===========================================================================
// [INLINED SOURCE: example-receipt.mjs]
// ===========================================================================

// A genuine Runseal receipt from a real run (job printed "answer: 42"),
// used as the worked example in the x402 discovery metadata so a cold
// agent sees a real, verifiable input, not a placeholder. Generated by
// runsealtech 0.5.9; it passes the full verification core.

const EXAMPLE_RECEIPT = {
  "canonical_byte_length": 3042,
  "canonical_bytes": "eyJpbnB1dHMiOnsiY29kZSI6InByaW50KFwiYW5zd2VyOiA0MlwiKVxuIiwiY29kZV9zaGEyNTYiOiJiNTE0MmJhNjUyM2YzYzg4NjdkMDFhMmEwZTY0NDY5ZDkzZWNmMTM4YjhkZTJmM2U3MGQzMzIzMTYzOGNkZjQyIiwiaW5wdXRzIjp7fSwiaW5wdXRzX3NoYTI1NiI6IjQ0MTM2ZmEzNTViMzY3OGExMTQ2YWQxNmY3ZTg2NDllOTRmYjRmYzIxZmU3N2U4MzEwYzA2MGY2MWNhYWZmOGEiLCJsYW5ndWFnZSI6InB5dGhvbiJ9LCJpc3N1ZXJfY2xhaW1zIjp7InByb3ZlbmFuY2VfY2xhc3MiOiJFWEVDVVRFRCBCWSBSVU5TRUFMIn0sIm91dHB1dHMiOnsiZHVyYXRpb25fbXMiOjM1MywiZXhpdF9jb2RlIjowLCJmaWxlcyI6W10sIm91dHB1dHNfbWVya2xlX3Jvb3QiOiIzMzFhNjJiMjIyNjBjNTY3ZmMzOTlmOTA1ZGNkNjlmNDkwZjhlNGE2MzNhNGI2ZjU3ZTczZTdiOGFiZDc4OWQ5Iiwic3RkZXJyIjoiIiwic3RkZXJyX2J5dGVzIjowLCJzdGRlcnJfcmF3X3NoYTI1NiI6ImUzYjBjNDQyOThmYzFjMTQ5YWZiZjRjODk5NmZiOTI0MjdhZTQxZTQ2NDliOTM0Y2E0OTU5OTFiNzg1MmI4NTUiLCJzdGRlcnJfc2hhMjU2IjoiZTNiMGM0NDI5OGZjMWMxNDlhZmJmNGM4OTk2ZmI5MjQyN2FlNDFlNDY0OWI5MzRjYTQ5NTk5MWI3ODUyYjg1NSIsInN0ZGVycl90cnVuY2F0ZWQiOmZhbHNlLCJzdGRvdXQiOiJhbnN3ZXI6IDQyXG4iLCJzdGRvdXRfYnl0ZXMiOjExLCJzdGRvdXRfcmF3X3NoYTI1NiI6IjFmM2M0ZWExYWJkYzQ5ZmQyZGM3Y2IzZjRhNjhlYTE4M2E2ZDZiYWUxMGUyMjY3YjNmOGI3NjJlMDcwODdiNWUiLCJzdGRvdXRfc2hhMjU2IjoiMWYzYzRlYTFhYmRjNDlmZDJkYzdjYjNmNGE2OGVhMTgzYTZkNmJhZTEwZTIyNjdiM2Y4Yjc2MmUwNzA4N2I1ZSIsInN0ZG91dF90cnVuY2F0ZWQiOmZhbHNlLCJ0aW1lZF9vdXQiOmZhbHNlfSwicmVjZWlwdF9zY2hlbWFfdmVyc2lvbiI6IjAuNCIsInJ1bnNlYWwiOnsiYnJvd3Nlcl9ldmVudHMiOltdLCJicm93c2VyX2V2ZW50c19zaGEyNTYiOiI0ZjUzY2RhMThjMmJhYTBjMDM1NGJiNWY5YTNlY2JlNWVkMTJhYjRkOGUxMWJhODczYzJmMTExNjEyMDJiOTQ1IiwiZWdyZXNzIjp7ImF0dGVtcHRzX29ic2VydmVkIjpbXSwiZW5mb3JjZW1lbnQiOiJuZXR3b3JrIG5hbWVzcGFjZTogdGhlIGd1ZXN0IGhhcyBubyBleHRlcm5hbCBuZXR3b3JrIGludGVyZmFjZXMgYW5kIGxvb3BiYWNrIGlzIGRvd24sIHNvIGNvbm5lY3Rpb25zIGhhdmUgbm93aGVyZSB0byBnbzsgdGhlIGd1ZXN0IGVudmlyb25tZW50IGlzIGJ1aWx0IGZyb20gYW4gYWxsb3dsaXN0IGFuZCBjYXJyaWVzIG5vIHByb3h5IHZhcmlhYmxlcyIsIm9ic2VydmF0aW9uIjoiYXR0ZW1wdHMgYXJlIG5vdCBvYnNlcnZhYmxlIGZyb20gdGhlIGhvc3QgaW4gdGhlIE1WUDsgZW5mb3JjZW1lbnQgaXMgc3RydWN0dXJhbCwgc28gYW4gYXR0ZW1wdCBjYW5ub3Qgc3VjY2VlZCB3aGlsZSB0aGUgbmFtZXNwYWNlIGhvbGRzIiwicG9saWN5IjoiZGVueS1hbGwifSwiZWdyZXNzX3NoYTI1NiI6ImRhYzIwMGU0MDVmYjIxYTI0ZWZmNmUyOGQ1OGE2Y2ViZGYwOTc5MDUzZTFlNjhiZTE1YThkNDg0MWVlZWU1MjkiLCJlbnZpcm9ubWVudCI6eyJpc29sYXRpb24iOiJsb2NhbCBwcm9jZXNzIHdpdGggbmFtZXNwYWNlcyAobm90IGEgbWljcm9WTSk6IHN1YnByb2Nlc3MgaW4gcGlkK21vdW50K25ldHdvcmsgbmFtZXNwYWNlcyB3aXRoIGEgcmVhZC1vbmx5IHN5c3RlbSByb290IGFuZCBhIHdyaXRhYmxlIC93b3JrLCBzaWduZXIgaW4gYSBzZXBhcmF0ZSBwcm9jZXNzIiwibWFjaGluZSI6Ing4Nl82NCIsInBsYXRmb3JtIjoiTGludXgtNy4wLjAtNTYtZ2VuZXJpYy14ODZfNjQtd2l0aC1nbGliYzIuMzkiLCJweXRob25fdmVyc2lvbiI6IjMuMTIuMyIsInJ1bm5lciI6InJ1bnNlYWwtbXZwLXN1YnByb2Nlc3MvMC41LjkifSwiZW52aXJvbm1lbnRfc2hhMjU2IjoiOGYyOGU2ZjhjNTZkM2IzZDJjM2M2YjViZWRkZDA3ZWVjNmIxMDRkMDQxNTRlNTgyNGM0MmQ4NDVkNGUxMTU5NiIsImdyYWRlciI6bnVsbCwiaXNvbGF0aW9uIjp7Imd1ZXN0X3Jvb3QiOiJyZWFkLW9ubHktc3lzdGVtIiwia2V5X2Rpcl9oaWRkZW4iOnRydWUsIm1vZGUiOiJuYW1lc3BhY2VzIiwibW91bnRfbmFtZXNwYWNlIjp0cnVlLCJuZXR3b3JrX25hbWVzcGFjZSI6dHJ1ZSwicGlkX25hbWVzcGFjZSI6dHJ1ZSwic2lnbmVyX3Byb2Nlc3MiOnRydWUsInRtcF9wcml2YXRlIjp0cnVlLCJ1aWRfZHJvcHBlZCI6dHJ1ZX0sImlzc3VlciI6IlJ1bnNlYWwiLCJtZXRlcmluZyI6eyJiaWxsYWJsZV91c2RfbWljcm8iOjEzLCJnaWJfaHJfdXNkX21pY3JvIjoxMjAwMCwiZ2liX3NlY29uZHNfbWlsbGkiOjE0MTIsInZjcHVfaHJfdXNkX21pY3JvIjo0MDAwMCwidmNwdV9zZWNvbmRzX21pbGxpIjo3MDZ9LCJvdXRjb21lIjp7ImV4aXRfY29kZSI6MCwia2luZCI6ImNvbXBsZXRlZCIsInRpbWVkX291dCI6ZmFsc2V9LCJwb2xpY3kiOnsiZWdyZXNzIjoiZGVueS1hbGwiLCJlZ3Jlc3NfZW5mb3JjZW1lbnQiOiJuZXR3b3JrLW5hbWVzcGFjZSIsImZhbGxiYWNrX2FsbG93ZWQiOnRydWUsImdyYWRlcl9sb2NhdGlvbiI6Im5vbmUiLCJwcm9maWxlIjoic3RhbmRhcmQiLCJzaWduZXIiOiJzZXBhcmF0ZS1wcm9jZXNzIn0sInBvbGljeV9zaGEyNTYiOiJhMWU0Mjc4MGY1NTFhZmI2ZDUyZmNlNWMzNmM5YTU4OWI0NjRjMWFkZGJjZGQ5NzYxMDVmZjIwOGIwZGVmOTkxIiwicnVuX2lkIjoicnVuXzg2MTIzNTJkMjBkYTRiYWNiMDNjIiwic2lnbmVyIjp7ImRpZCI6ImRpZDprZXk6ejZNa2s1dERnYmRiMTE0Y25UTlI3NWhHUkR2bVJlTXZ0Nk12akZUS0U1MVY4RTg4IiwibW9kZSI6InNlcGFyYXRlLXByb2Nlc3MtZGFlbW9uIiwicHVibGljX2tleV9oZXgiOiI1M2FjM2VlZjE5MDM2OWZmY2M3MjVkZjI5ZWI2NzVkZTA3MjE0NzcyZGNiMmRmY2E0Zjc5M2YxZDA1Nzc4MGM5In0sInN0YXJ0ZWRfYXRfdW5peF9tcyI6MTc5NzAzMTYzNTA0OCwidmVyaWZ5X3VybCI6Imh0dHBzOi8vcnVuc2VhbC50ZWNoL3ZlcmlmeSJ9LCJ0b29sIjoicnVuc2VhbCJ9",
  "created_at": "2026-12-11T23:27:15.752Z",
  "id": "0e1187cc-96a9-4023-b687-7266c78e993f",
  "input_hash": "sha256:61e7a03d3df0650f91fa37b10e0aebb2c46e3fe6d0c3dce3ac68a620062dcf74",
  "metadata_hash": "sha256:84c5c135c20229d3a41609d8702447e40eac457d93d37f44c3ff42fb044feb6e",
  "output_hash": "sha256:6ae4c096b9ab8cef39c4fb5a39f4a5d7ab12ca47bffaab012a1cb48e61e058ad",
  "provenance_class": "EXECUTED BY RUNSEAL",
  "receipt_schema_version": "0.4",
  "signatures": [
    {
      "algorithm": "Ed25519",
      "public_key": "U6w+7xkDaf/Mcl3ynrZ13gchR3Lcst/KT3k/HQV3gMk=",
      "signature": "YEIM+q0lFdyfmoPGbOkUgAX7cXQtX7JDTrUtCDKVLVLcfPrESk0gTXvEPcsOVEDm2AejmzSX/O+dF3x4cxPyDQ=="
    }
  ],
  "tool": {
    "name": "runseal",
    "scope": "local",
    "version": "0.5.9"
  },
  "transparency": {
    "entry_hash": "517b59bf1b20fda2ce499fa36604f08eccc5c01f1a279169ba6deb833008c49f",
    "index": 0,
    "output_hash": "sha256:6ae4c096b9ab8cef39c4fb5a39f4a5d7ab12ca47bffaab012a1cb48e61e058ad",
    "prev_hash": "2004f8d8807d77ad331f93fb41d3e8a64a3c24987915c3c9e810f65df9898582"
  },
  "verification_status": "verified"
};

// ===========================================================================
// [INLINED SOURCE: openapi.json]
// ===========================================================================

const openapiDoc = {
  "info": {
    "contact": {
      "email": "rambozambo@muse.ai",
      "name": "Runseal",
      "url": "https://runseal.tech"
    },
    "description": "Paid per use proof issuance for Runseal receipts, payable by agents over the x402 protocol: 1.00 USDC on Base mainnet (network eip155:8453, scheme exact) to 0xb753be5Eac5B29c711051DfF91279834e9C9b9AC. POST a genuine Runseal (AER-1) receipt; on payment the service stores it in the public registry, having run the full 30-check verification, and returns the public proof page URL and the verified badge URL for that receipt. The receipt is verified before any payment is settled: a receipt that fails verification is refused with a 422 naming every failed check, and no payment is taken. Storing, verifying and looking up receipts in the registry is free forever; this endpoint sells the issuance performed as a service. It is not a plan or a subscription. By Brennan Zambo.",
    "title": "Runseal hosted proof issuance (x402)",
    "version": "1.0.0",
    "x-guidance": "Use POST /proof when you hold a Runseal (AER-1) receipt and need hosted proof of it: a public proof page and a verified badge that anyone can recheck. The JSON body is the receipt object itself (or an object with the receipt under a \"receipt\" key). The receipt is verified before payment settles; a failing receipt returns 422 with the failed checks named and no payment is taken. Checking a receipt is free at https://runseal.tech/verify and in the public registry; pay for this route only to have the issuance performed and hosted as a service. GET /proof/{receiptId} reads back an existing issuance for free."
  },
  "openapi": "3.1.0",
  "paths": {
    "/": {
      "get": {
        "description": "Returns the full service description: what the paid endpoint issues, its price and payment terms, the input and output shapes, the idempotency rule, and the free registry paths.",
        "responses": {
          "200": {
            "description": "Service description JSON."
          }
        },
        "summary": "Service description (free)"
      }
    },
    "/openapi.json": {
      "get": {
        "responses": {
          "200": {
            "description": "The OpenAPI description of this service."
          }
        },
        "summary": "This OpenAPI document (free)"
      }
    },
    "/proof": {
      "get": {
        "description": "The free description of the paid resource, same body as GET /.",
        "responses": {
          "200": {
            "description": "Service description JSON."
          }
        },
        "summary": "Resource description (free)"
      },
      "post": {
        "description": "Body: a Runseal AER-1 receipt JSON object (or an object with the receipt under a \"receipt\" key). Without a payment header, a valid receipt receives the x402 402 handshake. With a PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (v1) header carrying a signed EIP-3009 authorization, the payment is verified and settled through the facilitator and the issuance is returned. The receipt is always verified first: a failing receipt gets a 422 with the failed checks named and no payment is settled. Issuance is idempotent by receipt id: paying for the same receipt twice issues once and returns the same proof URL.",
        "parameters": [
          {
            "description": "x402 v2 payment payload, base64 encoded JSON.",
            "in": "header",
            "name": "PAYMENT-SIGNATURE",
            "required": false,
            "schema": {
              "type": "string"
            }
          },
          {
            "description": "x402 v1 payment payload, base64 encoded JSON (network \"base\").",
            "in": "header",
            "name": "X-PAYMENT",
            "required": false,
            "schema": {
              "type": "string"
            }
          }
        ],
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "additionalProperties": true,
                "description": "A Runseal AER-1 receipt object.",
                "required": [
                  "id",
                  "receipt_schema_version",
                  "created_at",
                  "tool",
                  "provenance_class",
                  "canonical_bytes",
                  "output_hash",
                  "verification_status"
                ],
                "type": "object"
              }
            }
          },
          "required": true
        },
        "responses": {
          "200": {
            "content": {
              "application/json": {
                "schema": {
                  "properties": {
                    "badge_markdown": {
                      "description": "Ready to paste badge markdown linking the badge to the proof page.",
                      "type": "string"
                    },
                    "badge_url": {
                      "description": "The verified badge SVG, to hotlink or embed.",
                      "type": "string"
                    },
                    "issued": {
                      "type": "boolean"
                    },
                    "issued_at": {
                      "type": "string"
                    },
                    "payment": {
                      "properties": {
                        "amount_atomic": {
                          "type": "string"
                        },
                        "asset": {
                          "type": "string"
                        },
                        "network": {
                          "type": "string"
                        },
                        "pay_to": {
                          "type": "string"
                        },
                        "payer": {
                          "type": "string"
                        },
                        "transaction": {
                          "type": "string"
                        }
                      },
                      "type": "object"
                    },
                    "proof_url": {
                      "description": "Public proof page for this receipt.",
                      "type": "string"
                    },
                    "receipt_id": {
                      "type": "string"
                    },
                    "verification": {
                      "properties": {
                        "checks_passed": {
                          "type": "integer"
                        },
                        "checks_run": {
                          "type": "integer"
                        },
                        "verdict": {
                          "type": "string"
                        }
                      },
                      "type": "object"
                    }
                  },
                  "required": [
                    "issued",
                    "receipt_id",
                    "proof_url",
                    "badge_url",
                    "verification",
                    "payment"
                  ],
                  "type": "object"
                }
              }
            },
            "description": "Proof issued (or the stored issuance, on an idempotent repeat)."
          },
          "402": {
            "description": "x402 Payment Required. The body is the PaymentRequired object (x402Version, error, resource, accepts, extensions.bazaar) and the same object is carried base64 encoded in the PAYMENT-REQUIRED response header. Retry the POST with the payment header set.",
            "headers": {
              "PAYMENT-REQUIRED": {
                "description": "Base64 encoded PaymentRequired JSON.",
                "schema": {
                  "type": "string"
                }
              }
            }
          },
          "409": {
            "description": "A different receipt is already stored under this receipt id; issuance is impossible for this id. No payment was settled."
          },
          "422": {
            "content": {
              "application/json": {
                "schema": {
                  "properties": {
                    "checks": {
                      "type": "array"
                    },
                    "error": {
                      "type": "string"
                    },
                    "failed_checks": {
                      "items": {
                        "type": "string"
                      },
                      "type": "array"
                    },
                    "verdict": {
                      "type": "string"
                    }
                  },
                  "type": "object"
                }
              }
            },
            "description": "The receipt failed verification. The body names every failed check in failed_checks and carries the full checks list. No payment was taken or settled; fix the receipt and retry."
          },
          "502": {
            "description": "The facilitator could not be reached, or settlement could not be confirmed. No issuance was recorded."
          },
          "503": {
            "description": "The registry could not be checked, so issuance cannot be confirmed. No payment was settled."
          }
        },
        "summary": "Issue a hosted proof for one receipt (x402, 1.00 USDC)",
        "x-payment-info": {
          "price": {
            "mode": "fixed",
            "currency": "USD",
            "amount": "1.00"
          },
          "protocols": [
            {
              "x402": {}
            }
          ]
        },
        "tags": [
          "receipts",
          "verification",
          "proof",
          "evals",
          "ai-agents",
          "audit-trail"
        ]
      }
    },
    "/proof/{receiptId}": {
      "get": {
        "parameters": [
          {
            "in": "path",
            "name": "receiptId",
            "required": true,
            "schema": {
              "type": "string"
            }
          }
        ],
        "responses": {
          "200": {
            "description": "The stored issuance record for this receipt id."
          },
          "404": {
            "description": "No proof issuance exists for this receipt id yet."
          }
        },
        "summary": "Read an existing issuance (free)"
      }
    }
  }
};

// ===========================================================================
// [INLINED SOURCE: service.mjs]
// ===========================================================================

// Runseal x402 hosted proof issuance service.
//
// What this sells, per use: POST a genuine Runseal receipt and, on
// payment, the service stores it in the public registry, having run
// the full verification core, and returns the public proof page URL
// and the verified badge URL for that receipt. That is the paid
// layer Starter sells to humans at $12/mo (hosted proof pages, the
// verified badge), metered per use for agents that cannot run a
// PayPal subscription. Storing, verifying and looking up receipts
// in the registry stays free forever; nothing here charges for it.
// Plans, prices and PayPal paths are untouched by this service.
//
// Payment: x402, scheme "exact", 1.00 USDC on Base mainnet
// (network eip155:8453), paid to the address in PAY_TO below.
//
// Order of operations (the safety property of this service):
//   1. The receipt is verified FIRST, before any payment handling.
//      A receipt that fails verification gets a 422 naming every
//      failed check, and no facilitator call is ever made for it,
//      so a payment can never settle for an artifact that will not
//      issue.
//   2. Issuability is confirmed (no conflicting receipt stored
//      under the same id in the registry).
//   3. The payment payload is decoded and checked locally against
//      the requirements (network, payTo, amount, validity window).
//   4. The facilitator verifies, then settles.
//   5. Only after settlement succeeds is the issuance recorded and
//      the receipt stored in the registry.
// Idempotency: issuance is keyed by receipt id. A receipt that was
// already issued returns the same proof URL without settling again,
// whether the repeat request carries a payment or not (the proof
// page is public by design; the paid act was the issuance).
//
// The handler is a fetch-style (Request) => Promise<Response>
// function so the same code runs on Deno Deploy, locally under
// Node for proof, or any fetch-runtime host. Storage sits behind a
// tiny get/set interface (memory for local runs, Deno KV in the
// Deno entry).


// ---------------------------------------------------------------------------
// Offer constants. PAY_TO is the address from Brennan's order of
// 2026-12-11, used verbatim.
// ---------------------------------------------------------------------------
const PAY_TO = "0xb753be5Eac5B29c711051DfF91279834e9C9b9AC";
const NETWORK = "eip155:8453";
const NETWORK_V1 = "base";
const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // USDC on Base
const AMOUNT_ATOMIC = "1000000"; // 1.00 USDC, 6 decimals
const SCHEME = "exact";
const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_FACILITATOR_URL = "https://facilitator.payai.network";
const DEFAULT_REGISTRY_URL = "https://runseal-registry.netlify.app";
const DEFAULT_SITE_URL = "https://runseal.tech";

// 471 characters, inside the CDP facilitator's 500 character
// description limit (listings census, 2026-12-11). The long form
// lives in openapi.json's info.description, which has no limit.
const RESOURCE_DESCRIPTION =
  "Hosted proof issuance for Runseal execution receipts. The service runs the full 30-check " +
  "verification procedure on a submitted AER-1 receipt, stores it in the public registry, and " +
  "returns the receipt's public proof page and verified badge. Verification, storage and lookup " +
  "are free forever; this route performs the issuance as a service for 1.00 USDC on Base. A " +
  "receipt that fails verification is refused before settlement, with the failed checks named. " +
  "By Brennan Zambo.";

const RECEIPT_SCHEMA = {
  type: "object",
  description:
    "A Runseal AER-1 receipt JSON object, exactly as written by the runseal package " +
    "(python3 -m runseal run job.py --out receipt.json). The full object is the POST body; " +
    "a wrapper object with the receipt under a \"receipt\" key is also accepted.",
  required: [
    "id", "receipt_schema_version", "created_at", "tool", "provenance_class",
    "canonical_bytes", "output_hash", "verification_status",
  ],
  properties: {
    id: { type: "string", description: "Lowercase UUID of the receipt." },
    receipt_schema_version: { type: "string", description: "The AER-1 form, \"0.4\" for current receipts." },
    created_at: { type: "string", description: "RFC 3339 timestamp of the run." },
    tool: { type: "object", description: "Object naming name, version and scope of the tool that ran." },
    provenance_class: { type: "string", description: "\"EXECUTED BY RUNSEAL\" for package runs." },
    canonical_bytes: { type: "string", description: "Base64 of the canonical payload bytes the signature covers." },
    output_hash: { type: "string", description: "\"sha256:\" plus the hex digest of the canonical payload." },
    verification_status: { type: "string", description: "\"verified\"." },
    signatures: { type: "array", description: "Ed25519 signature entries over the payload." },
  },
  additionalProperties: true,
};

const ISSUANCE_EXAMPLE = {
  issued: true,
  receipt_id: EXAMPLE_RECEIPT.id,
  proof_url: "https://runseal.tech/proof?r=https%3A%2F%2Frunseal-registry.netlify.app%2Freceipts%2F" + EXAMPLE_RECEIPT.id,
  badge_url: "https://runseal.tech/assets/badge-receipt-verified.svg",
  badge_markdown:
    "[![Receipt verified](https://runseal.tech/assets/badge-receipt-verified.svg)]" +
    "(https://runseal.tech/proof?r=https%3A%2F%2Frunseal-registry.netlify.app%2Freceipts%2F" + EXAMPLE_RECEIPT.id + ")",
  verification: { verdict: "PASS", checks_run: 30, checks_passed: 30 },
  payment: {
    transaction: "0x0000000000000000000000000000000000000000000000000000000000000000",
    network: "eip155:8453",
    payer: "0x0000000000000000000000000000000000000000",
    amount_atomic: "1000000",
    asset: ASSET,
    pay_to: PAY_TO,
  },
  issued_at: "2026-12-11T00:00:00.000Z",
};

// The Bazaar discovery declaration (x402 v2 extension), shaped per
// the facilitator docs read first-hand: the 402 body carries
// extensions.bazaar {info, schema}; the buyer's client echoes it
// into the payment payload and the facilitator catalogs the
// resource from the payments it processes.
function bazaarExtension() {
  return {
    info: {
      input: { type: "http", method: "POST", bodyType: "json", body: EXAMPLE_RECEIPT },
      output: { type: "json", example: ISSUANCE_EXAMPLE },
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", const: "POST" },
            bodyType: { type: "string", const: "json" },
            body: RECEIPT_SCHEMA,
          },
          required: ["type", "method", "body"],
          additionalProperties: false,
        },
        output: {
          type: "object",
          properties: {
            type: { type: "string", const: "json" },
            example: {
              type: "object",
              required: ["issued", "receipt_id", "proof_url", "badge_url", "verification", "payment"],
              properties: {
                issued: { type: "boolean" },
                receipt_id: { type: "string" },
                proof_url: { type: "string" },
                badge_url: { type: "string" },
                badge_markdown: { type: "string" },
                verification: { type: "object" },
                payment: { type: "object" },
                issued_at: { type: "string" },
              },
              additionalProperties: true,
            },
          },
          required: ["type", "example"],
          additionalProperties: false,
        },
      },
      required: ["input", "output"],
    },
  };
}

function requirementsV2(resourceUrl) {
  return {
    scheme: SCHEME,
    network: NETWORK,
    amount: AMOUNT_ATOMIC,
    asset: ASSET,
    payTo: PAY_TO,
    maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
    extra: { name: "USD Coin", version: "2" },
  };
}

function requirementsV1(resourceUrl) {
  return {
    scheme: SCHEME,
    network: NETWORK_V1,
    maxAmountRequired: AMOUNT_ATOMIC,
    resource: resourceUrl,
    description: RESOURCE_DESCRIPTION,
    mimeType: "application/json",
    outputSchema: null,
    payTo: PAY_TO,
    maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
    asset: ASSET,
    extra: { name: "USD Coin", version: "2" },
  };
}

function paymentRequiredBody(resourceUrl, error) {
  return {
    x402Version: 2,
    error,
    resource: {
      url: resourceUrl,
      description: RESOURCE_DESCRIPTION,
      mimeType: "application/json",
      serviceName: "Runseal",
      tags: ["receipts", "verification", "proof", "evals", "ai-agents", "audit-trail"],
    },
    accepts: [requirementsV2(resourceUrl)],
    extensions: { bazaar: bazaarExtension() },
  };
}

// ---------------------------------------------------------------------------
// Storage: minimal async get/set interface.
// ---------------------------------------------------------------------------
class MemoryStore {
  constructor() { this.map = new Map(); }
  async get(key) { return this.map.has(key) ? this.map.get(key) : null; }
  async set(key, value) { this.map.set(key, value); }
}

function denoKvStore(kv) {
  return {
    async get(key) {
      const res = await kv.get(["runseal-x402", key]);
      return res && res.value != null ? res.value : null;
    },
    async set(key, value) { await kv.set(["runseal-x402", key], value); },
  };
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------
const b64encodeJson = (obj) =>
  Buffer.from(JSON.stringify(obj), "utf8").toString("base64");

function b64decodeJson(text) {
  // Strict base64: Node's decoder silently ignores bad characters,
  // which would let malformed payment headers through. Reject
  // anything that is not clean base64 of a JSON object.
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(text.trim())) return null;
  try {
    const parsed = JSON.parse(Buffer.from(text.trim(), "base64").toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch (e) {
    return null;
  }
}

function deepEqual(a, b) {
  return JSON.stringify(sortDeep(a)) === JSON.stringify(sortDeep(b));
}
function sortDeep(v) {
  if (Array.isArray(v)) return v.map(sortDeep);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) out[k] = sortDeep(v[k]);
    return out;
  }
  return v;
}

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const NONCE_RE = /^0x[0-9a-fA-F]{64}$/;

// Decode and locally validate a payment payload against the
// requirements. Returns {ok, version, payload, authorization} or
// {ok: false, error} with a teaching message. Local validation is a
// pre-filter only; the facilitator's /verify is the authority.
function validatePaymentPayload(payload) {
  if (!payload || typeof payload !== "object") return { ok: false, error: "payment payload is not a JSON object" };
  let version, accepted, inner;
  if (payload.x402Version === 2) {
    version = 2;
    accepted = payload.accepted || {};
    inner = payload.payload || {};
    if (accepted.scheme !== SCHEME) return { ok: false, error: "accepted.scheme must be \"exact\"" };
    if (accepted.network !== NETWORK) return { ok: false, error: "accepted.network must be \"eip155:8453\" (Base mainnet)" };
    if (String(accepted.amount) !== AMOUNT_ATOMIC) return { ok: false, error: "accepted.amount must be \"1000000\" (1.00 USDC)" };
    if (typeof accepted.asset !== "string" || accepted.asset.toLowerCase() !== ASSET.toLowerCase())
      return { ok: false, error: "accepted.asset must be the USDC contract on Base, " + ASSET };
    if (typeof accepted.payTo !== "string" || accepted.payTo.toLowerCase() !== PAY_TO.toLowerCase())
      return { ok: false, error: "accepted.payTo must be " + PAY_TO };
  } else if (payload.x402Version === 1) {
    version = 1;
    inner = payload.payload || {};
    if (payload.scheme !== SCHEME) return { ok: false, error: "scheme must be \"exact\"" };
    if (payload.network !== NETWORK_V1) return { ok: false, error: "network must be \"base\" (or use x402Version 2 with \"eip155:8453\")" };
  } else {
    return { ok: false, error: "x402Version must be 1 or 2" };
  }
  const auth = inner.authorization;
  const sig = inner.signature;
  if (typeof sig !== "string" || !/^0x[0-9a-fA-F]+$/.test(sig))
    return { ok: false, error: "payload.signature must be a hex string" };
  if (!auth || typeof auth !== "object")
    return { ok: false, error: "payload.authorization is required (EIP-3009 transferWithAuthorization)" };
  if (!ADDRESS_RE.test(auth.from || "")) return { ok: false, error: "authorization.from must be an address" };
  if (!ADDRESS_RE.test(auth.to || "") || auth.to.toLowerCase() !== PAY_TO.toLowerCase())
    return { ok: false, error: "authorization.to must be the payTo address " + PAY_TO };
  let value;
  try { value = BigInt(auth.value); } catch (e) { return { ok: false, error: "authorization.value must be an integer string in atomic units" }; }
  if (value !== BigInt(AMOUNT_ATOMIC)) return { ok: false, error: "authorization.value must be exactly 1000000 (1.00 USDC)" };
  const now = Math.floor(Date.now() / 1000);
  const validAfter = Number(auth.validAfter || 0);
  const validBefore = Number(auth.validBefore || 0);
  if (!Number.isFinite(validBefore) || validBefore <= now)
    return { ok: false, error: "authorization.validBefore is in the past; sign a fresh authorization" };
  if (!Number.isFinite(validAfter) || validAfter > now)
    return { ok: false, error: "authorization.validAfter is in the future; the authorization is not yet valid" };
  if (!NONCE_RE.test(auth.nonce || "")) return { ok: false, error: "authorization.nonce must be a 32 byte hex string" };
  return { ok: true, version, payload, authorization: auth };
}

// ---------------------------------------------------------------------------
// The service factory.
// ---------------------------------------------------------------------------
function createService(options = {}) {
  const store = options.store || new MemoryStore();
  const facilitatorUrl = (options.facilitatorUrl || process.env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL).replace(/\/+$/, "");
  const registryUrl = (options.registryUrl || process.env.REGISTRY_BASE_URL || DEFAULT_REGISTRY_URL).replace(/\/+$/, "");
  const siteUrl = (options.siteUrl || process.env.SITE_BASE_URL || DEFAULT_SITE_URL).replace(/\/+$/, "");
  const publicBaseUrl = (options.publicBaseUrl || process.env.X402_PUBLIC_URL || "").replace(/\/+$/, "");
  const fetchFn = options.fetchFn || fetch;
  const openapiDoc = options.openapiDoc || null;

  // Per-receipt issuance lock (Lane C battery B8, 2026-12-11):
  // concurrent POST /proof calls for the same receipt id are
  // serialized end to end, so the idempotent-replay check inside
  // handleIssue observes the first call's stored issuance before
  // any second facilitator verify or settle can start. Without
  // this, 10 simultaneous identical requests settled 10 times.
  // Different receipt ids still proceed in parallel.
  const issueLocks = new Map();
  async function withIssueLock(key, fn) {
    const prev = issueLocks.get(key) || Promise.resolve();
    let release;
    const cur = new Promise((r) => { release = r; });
    const chained = prev.then(() => cur);
    issueLocks.set(key, chained);
    await prev;
    try { return await fn(); } finally {
      release();
      if (issueLocks.get(key) === chained) issueLocks.delete(key);
    }
  }

  const cors = {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, HEAD, OPTIONS",
    "access-control-allow-headers": "content-type, payment-signature, x-payment",
    "access-control-expose-headers": "payment-required, payment-response",
  };
  const json = (obj, status = 200, extraHeaders = {}) =>
    new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json", ...cors, ...extraHeaders } });

  function resourceUrlFor(request) {
    const base = publicBaseUrl || new URL(request.url).origin;
    return base + "/proof";
  }

  function paymentRequired(request, error) {
    const body = paymentRequiredBody(resourceUrlFor(request), error);
    return json(body, 402, { "payment-required": b64encodeJson(body) });
  }

  function proofUrlFor(receiptId) {
    const registryReceiptUrl = registryUrl + "/receipts/" + receiptId;
    return siteUrl + "/proof?r=" + encodeURIComponent(registryReceiptUrl);
  }

  function issuanceResponse(record, extraHeaders = {}) {
    return json(record, 200, extraHeaders);
  }

  function serviceDescription(request) {
    const resource = resourceUrlFor(request);
    return {
      service: "Runseal hosted proof issuance (x402)",
      by: "Brennan Zambo",
      what_it_issues:
        "A hosted proof issuance for one Runseal receipt: the receipt is stored in the public registry, " +
        "verified with the full 30-check procedure, and the caller receives the public proof page URL and " +
        "the verified badge URL for that receipt, to cite anywhere.",
      paid_endpoint: {
        method: "POST",
        url: resource,
        price: { amount_atomic: AMOUNT_ATOMIC, amount: "1.00", currency: "USDC", network: NETWORK, asset: ASSET, pay_to: PAY_TO, scheme: SCHEME, max_timeout_seconds: MAX_TIMEOUT_SECONDS },
        protocol: "x402 (x402Version 2 primary; x402Version 1 payloads with network \"base\" also accepted)",
        payment_header: "PAYMENT-SIGNATURE (v2) or X-PAYMENT (v1), base64 encoded JSON payment payload",
        input_schema: RECEIPT_SCHEMA,
        input_example: "See extensions.bazaar.info.input.body in the 402 response for a genuine worked example receipt.",
        output_example: ISSUANCE_EXAMPLE,
        openapi: (publicBaseUrl || new URL(request.url).origin) + "/openapi.json",
        errors: {
          "402": "Payment required, or the payment was rejected; the body's error field and accepts array say what to fix and retry.",
          "409": "A different receipt is already stored under this receipt id; issuance is impossible for this id.",
          "422": "The receipt failed verification. failed_checks names every check that failed; no payment was taken or settled. Fix the receipt and retry.",
          "502": "The facilitator could not be reached or settlement could not be confirmed; no issuance was recorded.",
          "503": "The registry could not be checked, so issuance cannot be confirmed; no payment was settled. Retry shortly.",
        },
        idempotency:
          "Issuance is keyed by receipt id. Paying for the same receipt twice issues once and returns the same proof URL; " +
          "repeats return the stored issuance without settling again.",
        order_of_operations:
          "The receipt is verified before any payment is settled. Settlement happens only for a receipt that passed " +
          "every check and can actually be issued.",
      },
      free_paths: {
        note: "Storing, verifying and looking up receipts in the registry is free forever. This paid route sells the issuance performed as a service, never the receipt or the check.",
        registry: registryUrl,
        store_a_receipt: "POST " + registryUrl + "/receipts",
        verify_a_receipt: "POST " + registryUrl + "/verify",
        look_up_a_receipt: "GET " + registryUrl + "/receipts/:id",
        offline_verifier: "pip install runsealtech, then: python3 -m runseal verify receipt.json",
        browser_verifier: siteUrl + "/verify",
      },
      plans_for_humans: {
        note: "Human plans are unchanged and sold through PayPal on the site. This endpoint is not a plan or a subscription.",
        Hobby: "0 USD per month",
        Starter: "12 USD per month: hosted proof pages, verified badge, priority support",
        Pro: "49 USD per month",
        Eval: "299 USD per month",
        site: siteUrl,
      },
      contact: "rambozambo@muse.ai",
    };
  }

  // Every outbound call is bounded: an unreachable registry or
  // facilitator must fail fast into the coded error paths below
  // (503 / 502), never hang the request. Found by Lane B of the
  // 2026-12-11 swarm hammer: with egress down, the registry check
  // hung past 120 seconds instead of returning its 503.
  const FETCH_TIMEOUT_MS = 10000;
  function timeoutSignal() {
    return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(FETCH_TIMEOUT_MS)
      : undefined;
  }

  async function facilitatorCall(path, body) {
    const res = await fetchFn(facilitatorUrl + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: timeoutSignal(),
    });
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch (e) { parsed = null; }
    return { status: res.status, body: parsed };
  }

  async function handleIssue(request) {
    // Parse the body by hand so malformed JSON is a clean 400.
    let bodyObj = null;
    try { bodyObj = JSON.parse(await request.text()); } catch (e) { bodyObj = null; }
    if (!bodyObj || typeof bodyObj !== "object" || Array.isArray(bodyObj)) {
      return json({ error: "invalid_json_body", message: "POST the receipt as a JSON object (or under a \"receipt\" key)." }, 400);
    }
    const receipt = bodyObj.receipt && typeof bodyObj.receipt === "object" ? bodyObj.receipt : bodyObj;

    // Step 1: verify the receipt FIRST. A failing receipt is a 422
    // that teaches, and no facilitator call is ever made for it.
    const verdict = await checkReceipt(receipt);
    if (verdict.verdict !== "PASS" || !verdict.receipt_id) {
      const failed = verdict.checks.filter((c) => !c.ok).map((c) => c.name);
      return json({
        error: "receipt_failed_verification",
        message:
          "This receipt does not pass the Runseal verification procedure, so no proof will be issued for it and " +
          "no payment has been taken or settled. Fix the failed checks and retry. Locally: pip install runsealtech, " +
          "then python3 -m runseal verify receipt.json runs the same procedure offline and free.",
        verdict: "FAIL",
        failed_checks: failed,
        checks: verdict.checks,
        receipt_id: verdict.receipt_id,
      }, 422);
    }
    const receiptId = verdict.receipt_id;

    // Idempotent replay: this receipt was already issued. Return
    // the same issuance without touching the facilitator.
    const existing = await store.get("issued:" + receiptId);
    if (existing) {
      return issuanceResponse(existing, { "x-idempotent-replay": "true" });
    }

    // Step 2: issuability. A different receipt already stored under
    // this id in the registry can never be overwritten
    // (first-write-wins), so this receipt could never get its proof
    // page. Refuse before payment.
    let storedRaw = null;
    try {
      const res = await fetchFn(registryUrl + "/receipts/" + encodeURIComponent(receiptId), { method: "GET", signal: timeoutSignal() });
      if (res.status === 200) storedRaw = await res.text();
      else if (res.status !== 404) throw new Error("registry status " + res.status);
    } catch (e) {
      return json({
        error: "registry_unreachable",
        message: "The registry could not be checked, so issuance cannot be confirmed. No payment has been taken or settled. Retry shortly.",
      }, 503);
    }
    if (storedRaw !== null) {
      let storedObj = null;
      try { storedObj = JSON.parse(storedRaw); } catch (e) { storedObj = null; }
      if (!storedObj || !deepEqual(storedObj, receipt)) {
        return json({
          error: "receipt_id_conflict",
          message: "A different receipt is already stored under this receipt id, and stored receipts are never overwritten. This receipt cannot be issued a proof page under this id. No payment has been taken or settled.",
          receipt_id: receiptId,
        }, 409);
      }
    }

    // Step 3: payment. No header means the 402 handshake.
    const headerValue = request.headers.get("payment-signature") || request.headers.get("x-payment");
    if (!headerValue) {
      return paymentRequired(request, "payment required: send the receipt again with a PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (v1) header carrying a signed EIP-3009 authorization for 1.00 USDC on Base to the payTo address in accepts");
    }
    const payload = b64decodeJson(headerValue);
    if (!payload) {
      return paymentRequired(request, "invalid payment header: expected base64 encoded JSON. No payment was settled.");
    }
    const checked = validatePaymentPayload(payload);
    if (!checked.ok) {
      return paymentRequired(request, "invalid payment: " + checked.error + ". No payment was settled.");
    }
    const requirements = checked.version === 2 ? requirementsV2(resourceUrlFor(request)) : requirementsV1(resourceUrlFor(request));

    // Replay defense: one authorization nonce pays for one receipt.
    const nonceKey = "nonce:" + checked.authorization.nonce.toLowerCase();
    const nonceSeen = await store.get(nonceKey);
    if (nonceSeen && nonceSeen !== receiptId) {
      return paymentRequired(request, "invalid payment: this authorization nonce was already used for a different receipt. Sign a fresh authorization. No payment was settled.");
    }

    // Step 4: facilitator verify, then settle. The payload is
    // forwarded as received, so any extensions the client echoed
    // (including the bazaar discovery declaration) reach the
    // facilitator untouched.
    let verifyRes;
    try {
      verifyRes = await facilitatorCall("/verify", {
        x402Version: checked.version,
        paymentPayload: payload,
        paymentRequirements: requirements,
      });
    } catch (e) {
      return json({ error: "facilitator_unavailable", message: "The payment facilitator could not be reached to verify the payment. No payment was settled and no issuance was recorded. Retry shortly." }, 502);
    }
    if (!verifyRes.body || verifyRes.body.isValid !== true) {
      const reason = (verifyRes.body && (verifyRes.body.invalidReason || verifyRes.body.invalidMessage)) || "the facilitator rejected the payment";
      return paymentRequired(request, "payment not verified: " + reason + ". No payment was settled.");
    }

    let settleRes;
    try {
      settleRes = await facilitatorCall("/settle", {
        x402Version: checked.version,
        paymentPayload: payload,
        paymentRequirements: requirements,
      });
    } catch (e) {
      return json({ error: "settlement_indeterminate", message: "The settlement call did not complete, so its outcome is unknown. No issuance was recorded. Reconcile the authorization nonce on chain before retrying; do not sign a second authorization for this receipt until the first is resolved." }, 502);
    }
    if (!settleRes.body || settleRes.body.success !== true) {
      const reason = (settleRes.body && settleRes.body.errorReason) || "settlement failed";
      return paymentRequired(request, "payment not settled: " + reason + ". No issuance was recorded.");
    }

    // Step 5: issue. Store the receipt in the registry (the free
    // path, idempotent for identical content), then record the
    // issuance keyed by receipt id.
    let registryStored = storedRaw !== null;
    try {
      const res = await fetchFn(registryUrl + "/receipts", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(receipt),
        signal: timeoutSignal(),
      });
      if (res.status === 200) registryStored = true;
    } catch (e) { /* the record below carries registry_stored as checked above */ }

    const proofUrl = proofUrlFor(receiptId);
    const record = {
      issued: true,
      receipt_id: receiptId,
      proof_url: proofUrl,
      badge_url: siteUrl + "/assets/badge-receipt-verified.svg",
      badge_markdown: "[![Receipt verified](" + siteUrl + "/assets/badge-receipt-verified.svg)](" + proofUrl + ")",
      verification: {
        verdict: "PASS",
        checks_run: verdict.checks.length,
        checks_passed: verdict.checks.filter((c) => c.ok).length,
      },
      registry_stored: registryStored,
      payment: {
        transaction: settleRes.body.transaction || null,
        network: NETWORK,
        payer: settleRes.body.payer || checked.authorization.from,
        amount_atomic: AMOUNT_ATOMIC,
        asset: ASSET,
        pay_to: PAY_TO,
      },
      issued_at: new Date().toISOString(),
    };
    await store.set("issued:" + receiptId, record);
    await store.set(nonceKey, receiptId);
    return issuanceResponse(record, { "payment-response": b64encodeJson(settleRes.body) });
  }

  async function handler(request) {
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    try {
      if ((request.method === "GET" || request.method === "HEAD") && pathname === "/") {
        if (request.method === "HEAD") return new Response(null, { status: 200, headers: { "content-type": "application/json", ...cors } });
        return json(serviceDescription(request));
      }
      if (request.method === "GET" && pathname === "/.well-known/x402") {
        // The discovery manifest the seller indexes crawl
        // (listings census, 2026-12-11): the paid resource, its
        // method, the V1 description and the accepts entry, with
        // the live origin bound from the request or X402_PUBLIC_URL.
        return json({
          x402Version: 2,
          resources: [
            {
              url: resourceUrlFor(request),
              method: "POST",
              description: RESOURCE_DESCRIPTION,
              accepts: [
                {
                  scheme: SCHEME,
                  network: NETWORK,
                  amount: AMOUNT_ATOMIC,
                  asset: ASSET,
                  payTo: PAY_TO,
                  maxTimeoutSeconds: MAX_TIMEOUT_SECONDS,
                },
              ],
            },
          ],
        });
      }
      if (request.method === "GET" && pathname === "/openapi.json") {
        if (!openapiDoc) return json({ error: "openapi document not configured on this instance" }, 404);
        return json(openapiDoc);
      }
      if (request.method === "GET" && pathname === "/proof") {
        return json(serviceDescription(request));
      }
      const m = pathname.match(/^\/proof\/([0-9a-f-]{36})$/);
      if (request.method === "GET" && m) {
        const record = await store.get("issued:" + m[1]);
        if (!record) return json({ error: "not_issued", message: "No proof issuance exists for this receipt id yet. POST the receipt to /proof to issue one." }, 404);
        return json(record);
      }
      if (request.method === "POST" && pathname === "/proof") {
        // Peek at the receipt id (no verification here; handleIssue
        // still verifies first) purely to key the issuance lock,
        // then hand handleIssue a fresh Request over the same body.
        const rawBody = await request.text();
        let lockKey = "unparseable-body";
        try {
          const parsed = JSON.parse(rawBody);
          const rcpt = parsed && parsed.receipt && typeof parsed.receipt === "object" ? parsed.receipt : parsed;
          if (rcpt && typeof rcpt.id === "string") lockKey = rcpt.id;
        } catch (e) { /* malformed bodies share one lock key; handleIssue answers 400 */ }
        const replayRequest = new Request(request.url, {
          method: "POST", headers: request.headers, body: rawBody.length ? rawBody : undefined,
        });
        return withIssueLock(lockKey, () => handleIssue(replayRequest));
      }
      return json({ error: "not found" }, 404);
    } catch (e) {
      return json({ error: "internal error" }, 500);
    }
  }

  return { handler, config: { facilitatorUrl, registryUrl, siteUrl } };
}

// ===========================================================================
// [INLINED SOURCE: worker.mjs entry]
// ===========================================================================

// Cloudflare Workers entry for the x402 proof issuance service.
//
// Written for this bundle; the four files it wraps (service.mjs,
// verify-core.mjs, example-receipt.mjs, openapi.json) are
// byte-identical to the sources in ~/workspace/runseal/x402/ and
// are shared unchanged with the Node and Deno bundles.
//
// How it works: the service is a fetch-style handler factory
// (createService in service.mjs). This entry builds the handler
// once per isolate from the Worker's env bindings and exports it
// as the module's fetch handler. openapi.json is imported as a
// module; wrangler's bundler inlines JSON imports at deploy time.
//
// Runtime requirements (see DEPLOY.md for the full assessment):
// wrangler.toml sets compatibility_flags = ["nodejs_compat"],
// which is load-bearing for exactly two things in the unmodified
// service.mjs: the Buffer global (the base64 helpers at service.mjs
// lines 235 and 243, used for the PAYMENT-REQUIRED and
// PAYMENT-RESPONSE headers) and process.env (the config reads at
// lines 320-323, behind the option overrides). verify-core.mjs
// needs neither: it is pure WebCrypto / atob / btoa / TextEncoder.
//
// Storage: MemoryStore, the service's own fallback class. Issuance
// records live in the isolate's memory and do not survive isolate
// recycling; the durable upgrade is a KV-backed store adapter
// implementing the same async get/set interface against a KV
// binding, wired where MemoryStore is constructed below. That
// adapter is documented in DEPLOY.md, not built here.


let cachedHandler = null;

function handlerFor(env) {
  if (cachedHandler) return cachedHandler;
  const { handler } = createService({
    store: new MemoryStore(),
    openapiDoc,
    // Every option is passed explicitly, with the production
    // defaults inlined, so behavior never depends on how the
    // runtime populates process.env.
    facilitatorUrl: env.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    registryUrl: env.REGISTRY_BASE_URL || "https://runseal-registry.netlify.app",
    siteUrl: env.SITE_BASE_URL || "https://runseal.tech",
    publicBaseUrl: env.X402_PUBLIC_URL || "",
  });
  cachedHandler = handler;
  return cachedHandler;
}

export default {
  async fetch(request, env, ctx) {
    return handlerFor(env)(request);
  },
};
