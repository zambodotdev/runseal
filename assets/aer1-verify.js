/* Runseal browser verifier: the AER-1 offline verifier, in the page.
 *
 * Verifies any AER-1 receipt (draft-zambo-aer1-26) fully offline:
 * nothing is uploaded, no network call is made, the receipt never
 * leaves the browser. Two layers, mirroring the Python verifier in
 * the runsealtech package (runseal verify / runseal verify --core):
 *
 * 1. AER-1 core: core members, canonical base64 spelling, strict
 *    UTF-8, the output commitment, the Section 3.1 metadata hash,
 *    the Section 3.3 input commitment, version agreement and
 *    provenance binding, and the Ed25519 signature profile (checked
 *    where WebCrypto supports Ed25519).
 * 2. Runseal layer, when the payload carries a runseal member: the
 *    committed run record with every field hash recomputed, the
 *    outputs Merkle root, the transparency anchor, and a required
 *    Ed25519 signature that must actually verify. A Runseal receipt
 *    with no signature, or with no Ed25519 signature, fails; there
 *    is no signer-mode exception, because the signer record sits
 *    inside the payload anyone can write. Browser demo receipts are
 *    a separate flat shape (demo: true), never reach this layer, and
 *    the pages give them a DEMO verdict, never a PASS.
 *    If this browser cannot check Ed25519 at all (no WebCrypto
 *    support), the result carries sigUnverified and the pages must
 *    not issue a PASS for a sealed receipt whose seal went unchecked.
 *
 * Known browser divergence: JSON.parse represents integers above
 * 2^53 as doubles, and JavaScript number formatting and UTF-16 key
 * ordering can differ from Python in extreme payloads. A genuine
 * foreign receipt using those edge cases can therefore fail the
 * browser byte-exact check while passing the reference CLI. This is
 * a false-FAIL interop limit, never a reason to accept a receipt.
 */
(function () {
  "use strict";

  function sha256hexBytes(bytes) {
    return crypto.subtle.digest("SHA-256", bytes).then(function (buf) {
      return [...new Uint8Array(buf)].map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
    });
  }
  function sha256hexText(text) {
    return sha256hexBytes(new TextEncoder().encode(text));
  }
  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function b64encodeBytes(bytes) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }
  function b64decodeBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  /* Canonical JSON, raw UTF-8 form (Python json.dumps with
   * ensure_ascii=False, sorted keys, compact): the form Runseal
   * payloads and field hashes use. */
  function canonRaw(value) {
    if (value === null || typeof value !== "object") {
      if (typeof value === "number" && Number.isFinite(value) && !Number.isInteger(value)) return String(value);
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) return "[" + value.map(canonRaw).join(",") + "]";
    return "{" + Object.keys(value).sort().map(function (k) {
      return JSON.stringify(k) + ":" + canonRaw(value[k]);
    }).join(",") + "}";
  }
  function escapeAsciiString(s) {
    let out = '"';
    for (const ch of s) {
      const cp = ch.codePointAt(0);
      if (ch === '"') out += '\\"';
      else if (ch === "\\") out += "\\\\";
      else if (cp === 8) out += "\\b";
      else if (cp === 9) out += "\\t";
      else if (cp === 10) out += "\\n";
      else if (cp === 12) out += "\\f";
      else if (cp === 13) out += "\\r";
      else if (cp < 0x20 || cp > 0x7e) {
        if (cp > 0xffff) {
          const v = cp - 0x10000;
          out += "\\u" + (0xd800 + (v >> 10)).toString(16).padStart(4, "0");
          out += "\\u" + (0xdc00 + (v & 0x3ff)).toString(16).padStart(4, "0");
        } else {
          out += "\\u" + cp.toString(16).padStart(4, "0");
        }
      } else out += ch;
    }
    return out + '"';
  }
  /* Section 7.1 canonical form (ASCII escaping, integer-valued
   * numbers in integer form): the metadata block and the input
   * commitment are computed over this serialization. */
  function canonAscii(value) {
    if (value === null) return "null";
    if (typeof value === "string") return escapeAsciiString(value);
    if (typeof value === "number") {
      if (Number.isInteger(value) && Math.abs(value) < 9007199254740992) return String(value);
      return String(value);
    }
    if (typeof value === "boolean") return value ? "true" : "false";
    if (Array.isArray(value)) return "[" + value.map(canonAscii).join(",") + "]";
    return "{" + Object.keys(value).sort().map(function (k) {
      return escapeAsciiString(k) + ":" + canonAscii(value[k]);
    }).join(",") + "}";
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
    return [...level[0]].map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const HASH_RE = /^sha256:[0-9a-f]{64}$/;
  const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
  const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
  const PROV_RE = /^(EXECUTED BY [A-Z0-9][A-Z0-9 ._-]*|OBSERVED VIA GATEWAY|LOGGED BY AGENT)$/;
  const HEX64_RE = /^[0-9a-f]{64}$/;
  const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  function bytesToHex(bytes) {
    return [...bytes].map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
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
    return out + digits.reverse().map(function (d) { return B58_ALPHABET[d]; }).join("");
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

  async function verifyAer1(receipt) {
    const checks = [];
    function line(name, status, detail) {
      checks.push({ name: name, status: status, detail: detail || "" });
    }
    function fail(name, detail) { line(name, "FAIL", detail); }
    let coreOk = true;
    let runsealOk = null;
    let outcome = null;

    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      fail("input is a JSON object", "the receipt must be a JSON object");
      return { coreOk: false, runsealOk: null, checks: checks, outcome: null };
    }
    if ("payload" in receipt || "payloadType" in receipt) {
      fail("AER-1 form", "this is a pre-AER-1 Runseal receipt (the retired in-toto/DSSE envelope sealed by runsealtech 0.2.x and earlier); it is not an AER-1 receipt and cannot be verified here. Re-run the work with runsealtech 0.3.0 or later to get an AER-1 receipt.");
      return { coreOk: false, runsealOk: null, checks: checks, outcome: null };
    }
    const CORE = ["id", "receipt_schema_version", "created_at", "tool", "provenance_class", "canonical_bytes", "output_hash", "verification_status"];
    const missing = CORE.filter(function (k) { return !(k in receipt); });
    if (missing.length) {
      fail("AER-1 core members present", "missing: " + missing.join(", "));
      return { coreOk: false, runsealOk: null, checks: checks, outcome: null };
    }
    if (typeof receipt.id !== "string" || !UUID_RE.test(receipt.id)) fail("id is a lowercase UUID");
    else if (receipt.id === "00000000-0000-0000-0000-000000000000") fail("id is a lowercase UUID", "the nil UUID is not a receipt id");
    else line("id is a lowercase UUID", "PASS");
    if (typeof receipt.receipt_schema_version !== "string" || !receipt.receipt_schema_version) fail("receipt_schema_version is a non-empty string");
    if (!calendarOk(receipt.created_at)) fail("created_at is a calendar-valid RFC 3339 timestamp", String(receipt.created_at));
    else {
      line("created_at is a calendar-valid RFC 3339 timestamp", "PASS");
      const createdMs = Date.parse(receipt.created_at);
      if (Number.isFinite(createdMs) && createdMs > Date.now() + 5 * 60 * 1000) {
        fail("created_at is not in the future", "created_at is more than five minutes ahead of this browser clock");
      } else line("created_at is not in the future", "PASS");
    }
    const tool = receipt.tool;
    if (!tool || typeof tool !== "object" || !["name", "version", "scope"].every(function (k) { return typeof tool[k] === "string" && tool[k]; })) {
      fail("tool names name, version and scope");
    } else line("tool names name, version and scope", "PASS");
    if (typeof receipt.provenance_class !== "string" || !PROV_RE.test(receipt.provenance_class)) fail("provenance_class is an AER-1 provenance class", String(receipt.provenance_class));
    if (receipt.verification_status !== "verified") fail("verification_status is 'verified'", String(receipt.verification_status));

    let raw = null, payload = null;
    const cb = receipt.canonical_bytes;
    if (typeof cb !== "string" || !B64_RE.test(cb)) {
      fail("canonical_bytes is strict base64");
    } else {
      try { raw = b64decodeBytes(cb); } catch (e) { raw = null; }
      if (raw === null) fail("canonical_bytes is strict base64");
      else {
        if (b64encodeBytes(raw) !== cb) fail("canonical_bytes is the canonical base64 spelling");
        else line("canonical_bytes is strict base64, canonical spelling", "PASS");
        try {
          const text = new TextDecoder("utf-8", { fatal: true }).decode(raw);
          payload = JSON.parse(text);
          if (!payload || typeof payload !== "object" || Array.isArray(payload)) { fail("canonical payload is a JSON object"); payload = null; }
        } catch (e) { fail("canonical bytes decode as strict UTF-8 JSON"); }
      }
    }
    if (typeof receipt.output_hash !== "string" || !HASH_RE.test(receipt.output_hash)) {
      fail("output_hash is sha256: plus a lowercase hex digest");
    } else if (raw) {
      const got = "sha256:" + (await sha256hexBytes(raw));
      if (got !== receipt.output_hash) fail("output_hash equals sha256(canonical_bytes)", "recomputed " + got);
      else line("output_hash equals sha256(canonical_bytes)", "PASS");
    }
    if (raw && receipt.canonical_byte_length != null && receipt.canonical_byte_length !== raw.length) {
      fail("canonical_byte_length matches the decoded bytes");
    }
    if (receipt.metadata_hash != null) {
      if (typeof receipt.metadata_hash !== "string" || !HASH_RE.test(receipt.metadata_hash)) fail("metadata_hash is sha256: plus a lowercase hex digest");
      else if (tool && typeof tool === "object") {
        const block = {
          created_at: receipt.created_at, id: receipt.id, output_hash: receipt.output_hash,
          provenance_class: receipt.provenance_class, receipt_schema_version: receipt.receipt_schema_version,
          tool: { name: tool.name, scope: tool.scope, version: tool.version }
        };
        const got = "sha256:" + (await sha256hexText(canonAscii(block)));
        if (got !== receipt.metadata_hash) fail("metadata_hash matches the Section 3.1 metadata block", "recomputed " + got);
        else line("metadata_hash matches the Section 3.1 metadata block", "PASS");
      }
    }
    const innerVersion = payload && typeof payload === "object" ? payload.receipt_schema_version : null;
    const isLegacy = innerVersion === "0.2" || innerVersion === "0.3" ||
      (innerVersion == null && (receipt.receipt_schema_version === "0.2" || receipt.receipt_schema_version === "0.3"));
    if (payload && !isLegacy) {
      if (innerVersion == null || String(innerVersion) !== String(receipt.receipt_schema_version)) {
        fail("receipt_schema_version: outer matches committed version", "outer=" + receipt.receipt_schema_version + " committed=" + innerVersion);
      } else line("receipt_schema_version: outer matches committed version", "PASS");
      const committed = payload.issuer_claims && typeof payload.issuer_claims === "object" ? payload.issuer_claims.provenance_class : null;
      if (committed == null || committed !== receipt.provenance_class) {
        fail("provenance binding: outer class matches the committed claim", "outer=" + receipt.provenance_class + " committed=" + committed);
      } else line("provenance binding: outer class matches the committed claim", "PASS");
      if (receipt.input_hash != null) {
        if (typeof receipt.input_hash !== "string" || !HASH_RE.test(receipt.input_hash)) fail("input_hash is sha256: plus a lowercase hex digest");
        else if ("inputs" in payload) {
          const got = "sha256:" + (await sha256hexText(canonAscii(payload.inputs)));
          if (got !== receipt.input_hash) fail("input_hash matches the recorded inputs (Section 3.3 layout)", "recomputed " + got);
          else line("input_hash matches the recorded inputs (Section 3.3 layout)", "PASS");
        }
      }
    } else if (payload && isLegacy) {
      line("legacy receipt (schema " + (innerVersion || receipt.receipt_schema_version) + ")", "SKIP", "provenance is not cryptographically bound in this version; the output commitment above is what was checked");
    }
    // Signature profile layer.
    let sigChecked = false, sigOk = true, sigSkipped = false;
    let verifiedSignerPublicKeyHex = null, verifiedSignerDid = null;
    const sigs = receipt.signatures;
    if (Array.isArray(sigs) && sigs.length && raw) {
      for (const entry of sigs) {
        if (!entry || typeof entry !== "object") { fail("signature entry is an object"); sigOk = false; continue; }
        if (entry.algorithm !== "Ed25519") continue;
        try {
          const pk = b64decodeBytes(entry.public_key);
          const sig = b64decodeBytes(entry.signature);
          if (pk.length !== 32 || sig.length !== 64) { fail("Ed25519 signature entry has a 32-byte key and 64-byte signature"); sigOk = false; continue; }
          const key = await crypto.subtle.importKey("raw", pk, { name: "Ed25519" }, false, ["verify"]);
          const good = await crypto.subtle.verify({ name: "Ed25519" }, key, sig, raw);
          sigChecked = true;
          if (good && !verifiedSignerPublicKeyHex) {
            verifiedSignerPublicKeyHex = bytesToHex(pk);
            verifiedSignerDid = didKeyFor(pk);
          }
          if (!good) { fail("Ed25519 signature verifies over the canonical bytes"); sigOk = false; }
        } catch (e) { sigSkipped = true; }
      }
      if (sigChecked && sigOk) line("Ed25519 signature verifies over the canonical bytes", "PASS");
      if (sigSkipped && !sigChecked) line("Ed25519 signature", "SKIP", "WebCrypto Ed25519 is unavailable in this browser; the CLI verifier checks the signature offline");
    }
    const sigPresent = Array.isArray(sigs) && sigs.length > 0;
    const sigHasEd = sigPresent && sigs.some(function (e) { return e && e.algorithm === "Ed25519"; });
    const sigUnverified = sigPresent && !!raw && sigHasEd && !sigChecked;
    const unsignedCore = !!raw && !sigChecked && !sigSkipped;
    if (unsignedCore) {
      line("a signature is present", "SKIP", sigPresent ? "no Ed25519 signature entry was verified" : "this receipt carries no signature");
    }
    coreOk = checks.every(function (c) { return c.status !== "FAIL"; });

    /* ---- Runseal layer ---- */
    const rs = payload && typeof payload === "object" ? payload.runseal : null;
    if (rs && typeof rs === "object") {
      runsealOk = true;
      function rfail(name, detail) { fail("runseal: " + name, detail); runsealOk = false; }
      if (receipt.receipt_schema_version !== "0.4") rfail("receipt_schema_version is the AER-1 0.4 form");
      if (receipt.provenance_class !== "EXECUTED BY RUNSEAL") rfail("provenance_class is EXECUTED BY RUNSEAL");
      if (!receipt.metadata_hash) rfail("metadata_hash is present (Runseal receipts carry it)");
      if (raw && payload && canonRaw(payload) !== new TextDecoder().decode(raw)) {
        // Compare as bytes, not text: re-encode and compare digests.
        const reBytes = new TextEncoder().encode(canonRaw(payload));
        if (reBytes.length !== raw.length || ![...reBytes].every(function (b, i) { return b === raw[i]; })) {
          rfail("canonical payload re-encodes byte-exactly");
        }
      }
      const inp = payload.inputs || {};
      const outp = payload.outputs || {};
      async function fieldHash(name, value, want, required) {
        if (want == null) {
          if (required) rfail(name + " is present", "the Runseal profile requires this field hash");
          return;
        }
        const got = await sha256hexText(typeof value === "string" ? value : canonRaw(value));
        if (got !== want) rfail(name + " recomputes", "recomputed " + got);
        else line("runseal: " + name + " recomputes", "PASS");
      }
      await fieldHash("code_sha256", inp.code != null ? inp.code : "", inp.code_sha256, true);
      await fieldHash("inputs_sha256", inp.inputs != null ? inp.inputs : null, inp.inputs_sha256, true);
      await fieldHash("environment_sha256", rs.environment, rs.environment_sha256, true);
      await fieldHash("egress_sha256", rs.egress, rs.egress_sha256, true);
      await fieldHash("browser_events_sha256", rs.browser_events, rs.browser_events_sha256);
      if (rs.policy != null) await fieldHash("policy_sha256", rs.policy, rs.policy_sha256);
      if (rs.grader) {
        await fieldHash("grader code_sha256", rs.grader.code != null ? rs.grader.code : "", rs.grader.code_sha256);
        await fieldHash("grader stdout_sha256", rs.grader.stdout != null ? rs.grader.stdout : "", rs.grader.stdout_sha256);
      }
      await fieldHash("stdout_sha256", outp.stdout != null ? outp.stdout : "", outp.stdout_sha256, true);
      await fieldHash("stderr_sha256", outp.stderr != null ? outp.stderr : "", outp.stderr_sha256, true);
      const files = Array.isArray(outp.files) ? outp.files : [];
      const hashes = [];
      for (const f of files) {
        if (!f || typeof f !== "object") { rfail("output entry is an object"); continue; }
        hashes.push(typeof f.sha256 === "string" ? f.sha256 : "");
        if (f.content != null) {
          let bytes;
          if (f.content_encoding === "base64") { try { bytes = b64decodeBytes(f.content); } catch (e) { bytes = null; } }
          else bytes = new TextEncoder().encode(f.content);
          if (bytes === null) { rfail("output " + f.name + " content decodes"); continue; }
          const got = await sha256hexBytes(bytes);
          if (got !== f.sha256) rfail("output " + f.name + " content hashes to its sealed sha256");
          if (bytes.length !== f.size_bytes) rfail("output " + f.name + " content size matches");
        }
      }
      const root = await merkleRoot(hashes.concat([outp.stdout_sha256 || "", outp.stderr_sha256 || ""]));
      if (root !== outp.outputs_merkle_root) rfail("outputs Merkle root recomputes", "recomputed " + root);
      else line("runseal: outputs Merkle root recomputes", "PASS");
      const t = receipt.transparency;
      if (!t || typeof t !== "object") rfail("transparency anchor is present");
      else {
        if (t.output_hash !== receipt.output_hash) rfail("transparency anchor names the receipt output_hash", "anchor names " + String(t.output_hash));
        if (typeof t.prev_hash !== "string" || !HEX64_RE.test(t.prev_hash) || typeof t.entry_hash !== "string" || !HEX64_RE.test(t.entry_hash)) {
          rfail("transparency anchor hashes are 64 lowercase hex characters");
        } else {
          try {
            const ohHex = String(receipt.output_hash).split(":")[1];
            if (!HEX64_RE.test(ohHex)) throw new Error("output hash is malformed");
            const both = new Uint8Array(64);
            both.set(hexToBytes(t.prev_hash)); both.set(hexToBytes(ohHex), 32);
            const expect = await sha256hexBytes(both);
            if (expect !== t.entry_hash) rfail("transparency entry_hash binds prev_hash and output_hash");
            else line("runseal: transparency anchor binds prev_hash and output_hash", "PASS");
          } catch (e) { rfail("transparency anchor is well formed"); }
        }
      }
      if (!Array.isArray(sigs) || !sigs.length) {
        rfail("a signature is present (Runseal receipts are signed)");
      } else if (!sigHasEd) {
        rfail("an Ed25519 signature is present (Runseal receipts are sealed with Ed25519)");
      } else if (sigUnverified) {
        line("runseal: signature", "SKIP", "the seal could not be checked in this browser (WebCrypto Ed25519 unavailable), so no PASS is issued; the CLI verifier checks the signature offline");
      }
      if (verifiedSignerPublicKeyHex) {
        const signerRec = rs.signer && typeof rs.signer === "object" ? rs.signer : {};
        if (signerRec.public_key_hex != null && String(signerRec.public_key_hex).toLowerCase() !== verifiedSignerPublicKeyHex) {
          rfail("signer record names the key that signed", "the committed signer record names a different key");
        } else if (signerRec.did != null && signerRec.did !== verifiedSignerDid) {
          rfail("signer DID names the key that signed", "the committed signer DID does not match the verified signing key");
        } else line("runseal: signer record names the key that signed", "PASS");
      }
      outcome = rs.outcome || null;
      runsealOk = runsealOk && checks.every(function (c) { return c.status !== "FAIL"; });
    }
    return {
      coreOk: coreOk, runsealOk: runsealOk, checks: checks, outcome: outcome,
      sigUnverified: sigUnverified, isLegacy: isLegacy, unsignedCore: unsignedCore,
      signatureVerified: !!verifiedSignerPublicKeyHex,
      verifiedSignerPublicKeyHex: verifiedSignerPublicKeyHex,
      verifiedSignerDid: verifiedSignerDid
    };
  }

  window.RunsealVerify = {
    verifyAer1: verifyAer1,
    canonRaw: canonRaw,
    canonAscii: canonAscii,
    sha256hexText: sha256hexText,
    sha256hexBytes: sha256hexBytes,
    merkleRoot: merkleRoot,
    b64encodeBytes: b64encodeBytes,
    b64decodeBytes: b64decodeBytes
  };
})();
