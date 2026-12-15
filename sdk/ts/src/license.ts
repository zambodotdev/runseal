/**
 * Runseal license and free taste metering. A direct port of the
 * Python runsealtech module (runseal/license.py), sharing the same
 * files in the same Runseal home, so an install meters once across
 * both packages: $RUNSEAL_HOME/license.json is the license,
 * $RUNSEAL_HOME/license-state.json is the counter, and a license
 * minted for the Python package activates this one and the other
 * way round (the issuer signature is over the same canonical
 * bytes, verified against the same embedded issuer key, offline).
 *
 * The free package is a taste, not the solved problem: an install
 * may seal up to TASTE_RUNS runs with no license. Sealing is the
 * only metered action. Verification is never capped, on any plan
 * or none.
 */
import * as fs from "node:fs";
import * as path from "node:path";

import { canonicalBytesAscii } from "./canonical";
import * as ed25519 from "./ed25519";
import { keyDir } from "./receipt";
import { pyRepr } from "./verify";

export const ISSUER_PUBLIC_KEY_HEX =
  "2ae140cc9888e8bdee0671a03d87637cc5a283aa6cc9b93a6d6edfd0afea3ba1";

export const TASTE_RUNS = 25;

/** plan -> sealed runs per month (null = unlimited) */
export const PLAN_ALLOWANCES: Record<string, number | null> = {
  starter: 500,
  pro: 5000,
  eval: null,
};

export const LICENSE_FILENAME = "license.json";
export const STATE_FILENAME = "license-state.json";
export const BULK_TOKEN_FILENAME = "bulk-token";

/** plan -> bulk verify receipts per call with an enrollment token */
export const BULK_CAPS: Record<string, number> = {
  starter: 25,
  pro: 500,
  eval: 10000,
};
export const BULK_VERIFY_URL =
  "https://runseal-bulkverify.rambo-ops.workers.dev/verify-bulk";

const SIGNED_FIELDS = ["plan", "monthly_allowance", "expires"];
const OPTIONAL_SIGNED_FIELDS = ["bulk_token"];

export interface LicenseDoc {
  plan?: unknown;
  monthly_allowance?: unknown;
  expires?: unknown;
  signature?: unknown;
  bulk_token?: unknown;
  [key: string]: unknown;
}

export interface LicenseState {
  taste_runs: number;
  months: Record<string, number>;
  [key: string]: unknown;
}

/** The exact bytes the issuer signature covers. */
export function canonicalLicenseBytes(body: LicenseDoc): Buffer {
  const payload: Record<string, unknown> = {};
  for (const k of SIGNED_FIELDS) payload[k] = body[k] ?? null;
  for (const k of OPTIONAL_SIGNED_FIELDS) {
    if (body[k] !== null && body[k] !== undefined) payload[k] = body[k];
  }
  return canonicalBytesAscii(payload);
}

function monthKey(nowSec: number): string {
  const t = new Date(nowSec * 1000);
  const y = t.getUTCFullYear().toString().padStart(4, "0");
  const m = (t.getUTCMonth() + 1).toString().padStart(2, "0");
  return `${y}-${m}`;
}

export function licensePath(home?: string): string {
  return path.join(home || keyDir(), LICENSE_FILENAME);
}

function statePath(home?: string): string {
  return path.join(home || keyDir(), STATE_FILENAME);
}

function loadState(home?: string): LicenseState {
  try {
    const state = JSON.parse(fs.readFileSync(statePath(home), "utf8"));
    if (state === null || typeof state !== "object" || Array.isArray(state)) {
      return { taste_runs: 0, months: {} };
    }
    if (
      state.months === null ||
      typeof state.months !== "object" ||
      Array.isArray(state.months)
    ) {
      state.months = {};
    }
    if (!Number.isInteger(state.taste_runs)) state.taste_runs = 0;
    return state as LicenseState;
  } catch {
    return { taste_runs: 0, months: {} };
  }
}

function saveState(state: LicenseState, home?: string): void {
  const dir = home || keyDir();
  const p = statePath(dir);
  const tmp = p + ".tmp";
  const sorted: Record<string, unknown> = {};
  for (const k of Object.keys(state).sort()) sorted[k] = state[k];
  fs.writeFileSync(tmp, JSON.stringify(sorted));
  try {
    fs.chmodSync(tmp, 0o600);
  } catch {
    /* best effort */
  }
  fs.renameSync(tmp, p);
}

function hexParseLenient(s: string): Buffer {
  const clean = s.replace(/ /g, "");
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(clean)) {
    throw new Error("signature is not hex");
  }
  return Buffer.from(clean, "hex");
}

/** Validate a parsed license document. Returns [status, detail]
 * with status "ok", "invalid" or "expired". Pure and offline. */
export function checkLicense(
  doc: unknown,
  now?: number,
): [string, string] {
  const nowSec = now === undefined ? Math.floor(Date.now() / 1000) : Math.floor(now);
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) {
    return ["invalid", "the license file is not a JSON object"];
  }
  const d = doc as LicenseDoc;
  const plan = d.plan;
  if (typeof plan !== "string" || !(plan in PLAN_ALLOWANCES)) {
    return ["invalid", "unknown plan " + pyRepr(plan ?? null)];
  }
  const allowance = d.monthly_allowance ?? null;
  if (allowance !== PLAN_ALLOWANCES[plan]) {
    return [
      "invalid",
      `monthly_allowance ${pyRepr(allowance)} does not match the ${plan} plan`,
    ];
  }
  const expires = d.expires;
  if (typeof expires !== "number" || !Number.isInteger(expires)) {
    return ["invalid", "expires is not a unix timestamp"];
  }
  if ("bulk_token" in d && d.bulk_token !== null && d.bulk_token !== undefined) {
    const token = d.bulk_token;
    if (typeof token !== "string" || token.length < 16) {
      return ["invalid", "bulk_token is not an enrollment token string"];
    }
  }
  const sigHex = d.signature;
  if (typeof sigHex !== "string") return ["invalid", "signature is missing"];
  let sig: Buffer;
  let pk: Buffer;
  try {
    sig = hexParseLenient(sigHex);
    pk = Buffer.from(ISSUER_PUBLIC_KEY_HEX, "hex");
  } catch {
    return ["invalid", "signature is not hex"];
  }
  if (!ed25519.checkValid(sig, canonicalLicenseBytes(d), pk)) {
    return ["invalid", "signature does not verify"];
  }
  if (expires <= nowSec) return ["expired", "the license expired"];
  return ["ok", ""];
}

export function bulkTokenPath(home?: string): string {
  return path.join(home || keyDir(), BULK_TOKEN_FILENAME);
}

export function saveBulkToken(token: string, home?: string): string {
  const dir = home || keyDir();
  const p = bulkTokenPath(dir);
  const tmp = p + ".tmp";
  fs.writeFileSync(tmp, token.trim() + "\n");
  try {
    fs.chmodSync(tmp, 0o600);
  } catch {
    /* best effort */
  }
  fs.renameSync(tmp, p);
  return p;
}

export function loadBulkToken(home?: string): string | null {
  try {
    const token = fs.readFileSync(bulkTokenPath(home), "utf8").trim();
    return token || null;
  } catch {
    return null;
  }
}

/** Read and validate $RUNSEAL_HOME/license.json. Returns
 * [status, docOrNull, detail] with status one of "ok", "missing",
 * "invalid", "expired". */
export function loadLicense(
  home?: string,
  now?: number,
): [string, LicenseDoc | null, string] {
  const p = licensePath(home);
  if (!fs.existsSync(p)) return ["missing", null, ""];
  let doc: unknown;
  try {
    doc = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch (e) {
    return ["invalid", null, `the license file is not valid JSON (${(e as Error).message})`];
  }
  const [status, detail] = checkLicense(doc, now);
  if (status !== "ok") return [status, null, detail];
  return ["ok", doc as LicenseDoc, ""];
}

export const STARTER_PAY_URL = "https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL";
export const PRO_PAY_URL = "https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W";
export const EVAL_PAY_URL = "https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4";

export const CLAIM_MAILTO =
  "mailto:rambozambo@muse.ai" +
  "?subject=Runseal%20license%20claim" +
  "&body=Project%20name%3A%20%0APlan%3A%20%0APayPal%20receipt%3A%20" +
  "%0ASource%3A%20run-26%20refusal";

export function monthlyClaimMailto(plan: string): string {
  return (
    "mailto:rambozambo@muse.ai" +
    "?subject=Runseal%20license%20upgrade%20claim" +
    "&body=Project%20name%3A%20%0APlan%3A%20" +
    plan +
    "%0APayPal%20receipt%3A%20"
  );
}

/** The taste/license gate refused a sealed run. `message` is the
 * refusal text itself; `warning` carries the ignored-license note
 * when one applies. */
export class Refusal extends Error {
  readonly warning: string | null;
  constructor(message: string, warning: string | null = null) {
    super(message);
    this.name = "Refusal";
    this.warning = warning;
  }
}

export function tasteMessage(): string {
  return (
    `Your first ${TASTE_RUNS} runs are sealed, in your own workflow. The next one\n` +
    "is where the free taste stops: this install has no sealed runs left\n" +
    "without a license.\n" +
    "Pick the plan that fits and pay in one tap:\n" +
    `  Starter $12 once, 500 sealed runs a month: ${STARTER_PAY_URL}\n` +
    `  Pro $49 once, 5,000 sealed runs a month: ${PRO_PAY_URL}\n` +
    `  Eval $299 once, unlimited sealed runs: ${EVAL_PAY_URL}\n` +
    "Every plan also carries the watched layer: a named collection page\n" +
    "where your enrolled receipts are re-verified every day, with the\n" +
    "dated record kept from the day you enroll (it cannot be backdated).\n" +
    "Then claim in one send (project name plus license request):\n" +
    `  ${CLAIM_MAILTO}\n` +
    "Support answers with a first response within one business day.\n" +
    "Your license file comes back by email; it also carries your bulk\n" +
    "verify enrollment token inside it, and installing it is one command:\n" +
    "  runseal activate license.json\n" +
    "The very next runseal run seals, and bulk verify is on at your plan\n" +
    "cap. No restart, no config edit, no second file.\n" +
    "Verification is never capped, on any plan or none: runseal verify,\n" +
    "verify-pack, publish and regrade are not metered."
  );
}

const PLAN_ORDER = ["starter", "pro", "eval"];
const UPGRADE_LINES: Record<string, string> = {
  pro: "  Pro $49 once, 5,000 sealed runs a month: " + PRO_PAY_URL + "\n",
  eval: "  Eval $299 once, unlimited sealed runs: " + EVAL_PAY_URL + "\n",
};

export function monthlyMessage(
  plan: string,
  allowance: number,
  month: string,
): string {
  const upgrades = PLAN_ORDER.slice(PLAN_ORDER.indexOf(plan) + 1)
    .map((p) => UPGRADE_LINES[p] || "")
    .join("");
  const allowanceText = allowance.toLocaleString("en-US");
  return (
    `Your ${plan} license has sealed its ${allowanceText} runs for ${month}. The allowance\n` +
    "resets on the first of next month. To keep sealing now, upgrade in\n" +
    "one tap:\n" +
    upgrades +
    "Then claim in one send (project name plus license request):\n" +
    `  ${monthlyClaimMailto(plan)}\n` +
    "Support answers with a first response within one business day.\n" +
    "When the new license file arrives (it carries your bulk verify\n" +
    "enrollment token inside it), install it with one command:\n" +
    "  runseal activate license.json\n" +
    "The very next runseal run seals. No restart, no config edit.\n" +
    "Verification is never capped: runseal verify, verify-pack, publish\n" +
    "and regrade are not metered."
  );
}

export type GateResult = [boolean, string | null, string | null];

/** Decide whether a new sealed run may proceed. Returns
 * [allowed, message, warning]: allowed false means nothing may
 * run and message is the refusal text. */
export function gate(home?: string, now?: number): GateResult {
  const dir = home || keyDir();
  const nowSec = now === undefined ? Math.floor(Date.now() / 1000) : Math.floor(now);
  const [status, doc, detail] = loadLicense(dir, nowSec);
  let warning: string | null = null;
  if (status === "invalid" || status === "expired") {
    warning =
      `note: the license at ${licensePath(dir)} is ${status} (${detail}), so it is ignored and ` +
      "free taste rules apply.";
  }
  if (status === "ok" && doc) {
    const allowance = PLAN_ALLOWANCES[doc.plan as string];
    if (allowance === null) return [true, null, null];
    const state = loadState(dir);
    const used = state.months[monthKey(nowSec)] || 0;
    if (used < (allowance as number)) return [true, null, null];
    return [
      false,
      monthlyMessage(doc.plan as string, allowance as number, monthKey(nowSec)),
      null,
    ];
  }
  const state = loadState(dir);
  if (state.taste_runs < TASTE_RUNS) return [true, null, warning];
  return [false, tasteMessage(), warning];
}

/** gate() as the sealing paths use it: throws Refusal when the run
 * may not proceed, returns the ignored-license warning (or null)
 * when it may. */
export function gateOrRaise(home?: string, now?: number): string | null {
  const [allowed, message, warning] = gate(home, now);
  if (!allowed) throw new Refusal(message as string, warning);
  return warning;
}

/** Count one run that produced a sealed receipt. Never throws:
 * metering must not break a run that already sealed. */
export function recordSealedRun(home?: string, now?: number): void {
  try {
    const dir = home || keyDir();
    const nowSec = now === undefined ? Math.floor(Date.now() / 1000) : Math.floor(now);
    const [status, doc] = loadLicense(dir, nowSec);
    const state = loadState(dir);
    if (status === "ok" && doc) {
      if (PLAN_ALLOWANCES[doc.plan as string] === null) return;
      const key = monthKey(nowSec);
      state.months[key] = (state.months[key] || 0) + 1;
    } else {
      state.taste_runs = (state.taste_runs || 0) + 1;
    }
    saveState(state, dir);
  } catch {
    /* metering must not break a run that already sealed */
  }
}

/** Install a license file into the Runseal home, and its bulk
 * verify enrollment token beside it when the license carries one
 * and validates. Returns [status, detail]. */
export function activateLicense(
  srcPath: string,
  home?: string,
): [string, string] {
  const dir = home || keyDir();
  let doc: unknown;
  try {
    doc = JSON.parse(fs.readFileSync(srcPath, "utf8"));
  } catch (e) {
    return ["invalid", `the license file is not valid JSON (${(e as Error).message})`];
  }
  const [status, detail] = checkLicense(doc);
  const dest = licensePath(dir);
  const tmp = dest + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(doc));
  try {
    fs.chmodSync(tmp, 0o600);
  } catch {
    /* best effort */
  }
  fs.renameSync(tmp, dest);
  if (status === "ok") {
    const token = (doc as LicenseDoc).bulk_token;
    if (typeof token === "string" && token) saveBulkToken(token, dir);
  }
  return [status, detail];
}
