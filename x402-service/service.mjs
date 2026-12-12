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

import { checkReceipt } from "./verify-core.mjs";
import { EXAMPLE_RECEIPT } from "./example-receipt.mjs";

// ---------------------------------------------------------------------------
// Offer constants. PAY_TO is the address from Brennan's order of
// 2026-12-11, used verbatim.
// ---------------------------------------------------------------------------
export const PAY_TO = "0xb753be5Eac5B29c711051DfF91279834e9C9b9AC";
export const NETWORK = "eip155:8453";
export const NETWORK_V1 = "base";
export const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // USDC on Base
export const AMOUNT_ATOMIC = "1000000"; // 1.00 USDC, 6 decimals
export const SCHEME = "exact";
export const MAX_TIMEOUT_SECONDS = 300;
export const DEFAULT_FACILITATOR_URL = "https://facilitator.payai.network";
export const DEFAULT_REGISTRY_URL = "https://runseal-registry.netlify.app";
export const DEFAULT_SITE_URL = "https://runseal.tech";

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

export function requirementsV2(resourceUrl) {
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

export function requirementsV1(resourceUrl) {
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
export class MemoryStore {
  constructor() { this.map = new Map(); }
  async get(key) { return this.map.has(key) ? this.map.get(key) : null; }
  async set(key, value) { this.map.set(key, value); }
}

export function denoKvStore(kv) {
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
export function createService(options = {}) {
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
