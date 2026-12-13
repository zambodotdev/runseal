"""Runseal license and free taste metering (0.6.0).

The free package is a taste, not the solved problem: an install
may seal up to TASTE_RUNS runs with no license. Sealing is the
only metered action. Verification (runseal verify, verify-pack,
publish, regrade, replay) is never capped, on any plan or none:
checking proof stays free and unlimited forever.

A license is a JSON file at $RUNSEAL_HOME/license.json:

    {"plan": "pro", "monthly_allowance": 5000,
     "expires": 1798761600, "signature": "<hex ed25519>"}

The signature is Ed25519 over the canonical JSON of the other
three fields, made by the Runseal issuer key. The package embeds
only the issuer public key and verifies offline; it never talks
to a server to decide. Allowances are fixed by plan (starter
500 per month, pro 5000 per month, eval unlimited) and a license
whose stated allowance does not match its plan is invalid, as is
an expired, malformed or forged one: any license that does not
verify is treated as no license, and taste rules apply.

Counters live in $RUNSEAL_HOME/license-state.json: the lifetime
taste count, and per-month counts for licensed sealing. Only a
run that actually produces a sealed receipt is counted.
"""
import json
import os
import time

from . import ed25519
from .signer import key_dir

ISSUER_PUBLIC_KEY_HEX = "2ae140cc9888e8bdee0671a03d87637cc5a283aa6cc9b93a6d6edfd0afea3ba1"

TASTE_RUNS = 25

# plan -> sealed runs per month (None = unlimited)
PLAN_ALLOWANCES = {"starter": 500, "pro": 5000, "eval": None}

LICENSE_FILENAME = "license.json"
STATE_FILENAME = "license-state.json"

_SIGNED_FIELDS = ("plan", "monthly_allowance", "expires")


def canonical_license_bytes(body):
    """The exact bytes the issuer signature covers: the license
    fields other than the signature, as canonical JSON."""
    payload = {k: body.get(k) for k in _SIGNED_FIELDS}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _month_key(now):
    t = time.gmtime(now)
    return "%04d-%02d" % (t.tm_year, t.tm_mon)


def license_path(home=None):
    return os.path.join(home or key_dir(), LICENSE_FILENAME)


def _state_path(home=None):
    return os.path.join(home or key_dir(), STATE_FILENAME)


def _load_state(home=None):
    try:
        with open(_state_path(home)) as f:
            state = json.load(f)
        if not isinstance(state, dict):
            return {"taste_runs": 0, "months": {}}
        if not isinstance(state.get("months"), dict):
            state["months"] = {}
        if not isinstance(state.get("taste_runs"), int):
            state["taste_runs"] = 0
        return state
    except Exception:
        return {"taste_runs": 0, "months": {}}


def _save_state(state, home=None):
    home = home or key_dir()
    path = _state_path(home)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, sort_keys=True)
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)


def check_license(doc, now=None):
    """Validate a parsed license document. Returns (status, detail):
    status is "ok", "invalid" or "expired". Pure and offline."""
    now = int(time.time()) if now is None else int(now)
    if not isinstance(doc, dict):
        return "invalid", "the license file is not a JSON object"
    plan = doc.get("plan")
    if plan not in PLAN_ALLOWANCES:
        return "invalid", "unknown plan %r" % (plan,)
    allowance = doc.get("monthly_allowance")
    if allowance != PLAN_ALLOWANCES[plan]:
        return (
            "invalid",
            "monthly_allowance %r does not match the %s plan" % (allowance, plan),
        )
    expires = doc.get("expires")
    if not isinstance(expires, int) or isinstance(expires, bool):
        return "invalid", "expires is not a unix timestamp"
    sig_hex = doc.get("signature")
    if not isinstance(sig_hex, str):
        return "invalid", "signature is missing"
    try:
        sig = bytes.fromhex(sig_hex)
        pk = bytes.fromhex(ISSUER_PUBLIC_KEY_HEX)
    except Exception:
        return "invalid", "signature is not hex"
    if not ed25519.checkvalid(sig, canonical_license_bytes(doc), pk):
        return "invalid", "signature does not verify"
    if expires <= now:
        return "expired", "the license expired"
    return "ok", ""


def load_license(home=None, now=None):
    """Read and validate $RUNSEAL_HOME/license.json.
    Returns (status, doc_or_None, detail) with status one of
    "ok", "missing", "invalid", "expired"."""
    path = license_path(home)
    if not os.path.exists(path):
        return "missing", None, ""
    try:
        with open(path) as f:
            doc = json.load(f)
    except Exception as e:
        return "invalid", None, "the license file is not valid JSON (%s)" % e
    status, detail = check_license(doc, now=now)
    if status != "ok":
        return status, None, detail
    return "ok", doc, ""


STARTER_PAY_URL = "https://www.paypal.com/ncp/payment/U6YN2QC4BE4TL"
PRO_PAY_URL = "https://www.paypal.com/ncp/payment/7GQ7GS8JXEF2W"
EVAL_PAY_URL = "https://www.paypal.com/ncp/payment/AVPS8TSRA83Q4"

CLAIM_MAILTO = (
    "mailto:rambozambo@muse.ai"
    "?subject=Runseal%20license%20claim"
    "&body=Project%20name%3A%20%0APlan%3A%20%0APayPal%20receipt%3A%20"
)


def taste_message(home=None):
    home = home or key_dir()
    return (
        "Your first %d runs are sealed, in your own workflow. The next one\n"
        "is where the free taste stops: this install has no sealed runs left\n"
        "without a license.\n"
        "Pick the plan that fits and pay in one tap:\n"
        "  Starter $12/mo, 500 sealed runs a month: %s\n"
        "  Pro $49/mo, 5,000 sealed runs a month: %s\n"
        "  Eval $299/mo, unlimited sealed runs: %s\n"
        "Every plan also carries the watched layer: a named collection page\n"
        "where your enrolled receipts are re-verified every day, with the\n"
        "dated record kept from the day you enroll (it cannot be backdated).\n"
        "Then claim in one send (project name plus license request):\n"
        "  %s\n"
        "Support answers with a first response within one business day.\n"
        "Your license file comes back by email; installing it is one command:\n"
        "  runseal activate license.json\n"
        "The very next runseal run seals. No restart, no config edit.\n"
        "Verification is never capped, on any plan or none: runseal verify,\n"
        "verify-pack, publish and regrade stay free and unlimited forever."
        % (TASTE_RUNS, STARTER_PAY_URL, PRO_PAY_URL, EVAL_PAY_URL, CLAIM_MAILTO)
    )


def monthly_message(plan, allowance, month, home=None):
    home = home or key_dir()
    return (
        "Your %s license has sealed its %d runs for %s. The allowance\n"
        "resets on the first of next month. To keep sealing now, upgrade in\n"
        "one tap:\n"
        "  Pro $49/mo, 5,000 sealed runs a month: %s\n"
        "  Eval $299/mo, unlimited sealed runs: %s\n"
        "Then claim in one send (project name plus license request):\n"
        "  %s\n"
        "Support answers with a first response within one business day.\n"
        "When the new license file arrives, install it with one command:\n"
        "  runseal activate license.json\n"
        "The very next runseal run seals. No restart, no config edit.\n"
        "Verification is never capped: runseal verify, verify-pack, publish\n"
        "and regrade stay free and unlimited forever."
        % (plan, allowance, month, PRO_PAY_URL, EVAL_PAY_URL, CLAIM_MAILTO)
    )


def gate(home=None, now=None):
    """Decide whether a new sealed run may proceed.

    Returns (allowed, message, warning):
    - allowed True: message is None; warning may carry a line about
      an ignored license (invalid or expired) that the caller should
      show while taste or license rules proceed.
    - allowed False: message is the refusal text; nothing may run.
    """
    home = home or key_dir()
    now = int(time.time()) if now is None else int(now)
    status, doc, detail = load_license(home, now=now)
    warning = None
    if status in ("invalid", "expired"):
        warning = (
            "note: the license at %s is %s (%s), so it is ignored and "
            "free taste rules apply."
            % (license_path(home), status, detail)
        )
    if status == "ok":
        allowance = PLAN_ALLOWANCES[doc["plan"]]
        if allowance is None:
            return True, None, None
        state = _load_state(home)
        used = state["months"].get(_month_key(now), 0)
        if used < allowance:
            return True, None, None
        return False, monthly_message(doc["plan"], allowance, _month_key(now), home), None
    state = _load_state(home)
    if state["taste_runs"] < TASTE_RUNS:
        return True, None, warning
    return False, taste_message(home), warning


def record_sealed_run(home=None, now=None):
    """Count one run that produced a sealed receipt. Licensed
    sealing counts against the month; unlicensed sealing counts
    against the lifetime taste. Eval sealing is unlimited and is
    not counted. Never raises: metering must not break a run that
    already sealed."""
    try:
        home = home or key_dir()
        now = int(time.time()) if now is None else int(now)
        status, doc, _detail = load_license(home, now=now)
        state = _load_state(home)
        if status == "ok":
            if PLAN_ALLOWANCES[doc["plan"]] is None:
                return
            key = _month_key(now)
            state["months"][key] = state["months"].get(key, 0) + 1
        else:
            state["taste_runs"] = state.get("taste_runs", 0) + 1
        _save_state(state, home)
    except Exception:
        pass
