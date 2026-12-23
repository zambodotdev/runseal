"""Runseal license and free taste metering (0.6.0).

The free package is a taste, not the solved problem: an install
may seal up to TASTE_RUNS runs with no license. Sealing is the
only metered action. Verification (runseal verify, verify-pack,
publish, regrade, replay) is never capped, on any plan or none:
checking proof is never capped.

Since 0.6.3 the gate is enforced inside the runner's sealing
paths (Sandbox.run_code and Sandbox.run_eval), so every entry
point meets the same wall and shares one counter: the CLI, the
MCP server, the library API and every framework adapter that
seals through the library. A refused run raises Refusal before
anything executes. The two house-corpus paths are exempt by an
explicit internal flag, not by accident: `runseal init`'s
cheat-check demo and `runseal redteam` seal the scaffolded
candidates and the house cheat corpus, not the user's own code,
and the taste meters sealing the user's work.

A license is a JSON file at $RUNSEAL_HOME/license.json:

    {"plan": "pro", "monthly_allowance": 5000,
     "expires": 1798761600, "signature": "<hex ed25519>",
     "bulk_token": "<bulk verify enrollment token>"}

The signature is Ed25519 over the canonical JSON of the other
fields, made by a Runseal issuer key. The package embeds the
issuer public keys and verifies offline; it never talks to a
server to decide. Two keys are trusted: the primary issuer key
(the mint tool's key, held offline) and, since 0.6.6, the claim
mint key, whose private half lives only as a secret on the
claim service at runseal-claim.rambozambo.workers.dev, so the
self-serve claim page can mint in the buyer's own visit without
the primary key ever leaving its offline home. A signature from
any other key is a forgery. Allowances are fixed by plan
(starter 500 per month, pro 5000 per month, eval unlimited) and
a license whose stated allowance does not match its plan is
invalid, as is an expired, malformed or forged one: any license
that does not verify is treated as no license, and taste rules
apply.

The bulk_token field is optional and signed when present: it is
the enrollment token for the bulk verify API at the plan cap
(starter 25, pro 500, eval 10,000 receipts per call), provisioned
when the license is minted, so one file carries both credentials.
`runseal activate` installs it at $RUNSEAL_HOME/bulk-token (0600)
next to the license. A license with no bulk_token (every license
issued before 0.6.2) stays valid; it simply activates no token.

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

# The claim mint key (0.6.6): the self-serve claim service's
# signing key. Its private half is a secret on that service only;
# the primary issuer key above is never on a server.
CLAIM_MINT_PUBLIC_KEY_HEX = "cb82ff1b0e00eb11b0ba7bd0fafd6ac376a1d41287cc3939aff627983899ae13"

ISSUER_PUBLIC_KEYS_HEX = (ISSUER_PUBLIC_KEY_HEX, CLAIM_MINT_PUBLIC_KEY_HEX)

TASTE_RUNS = 25

# plan -> sealed runs per month (None = unlimited)
PLAN_ALLOWANCES = {"starter": 500, "pro": 5000, "eval": None}

LICENSE_FILENAME = "license.json"
STATE_FILENAME = "license-state.json"
BULK_TOKEN_FILENAME = "bulk-token"

# plan -> bulk verify receipts per call with an enrollment token
BULK_CAPS = {"starter": 25, "pro": 500, "eval": 10000}
BULK_VERIFY_URL = "https://runseal-bulkverify.rambo-ops.workers.dev/verify-bulk"

_SIGNED_FIELDS = ("plan", "monthly_allowance", "expires")
_OPTIONAL_SIGNED_FIELDS = ("bulk_token",)


def canonical_license_bytes(body):
    """The exact bytes the issuer signature covers: the license
    fields other than the signature, as canonical JSON. Optional
    signed fields are covered when present, so a license minted
    before they existed produces the same bytes it always did."""
    payload = {k: body.get(k) for k in _SIGNED_FIELDS}
    for k in _OPTIONAL_SIGNED_FIELDS:
        if body.get(k) is not None:
            payload[k] = body[k]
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


try:
    import fcntl
except Exception:  # pragma: no cover, non-POSIX platforms
    fcntl = None


class _state_lock:
    """Exclusive lock around one license-state read-modify-write.

    Parallel processes sealing against one home (a CI fleet, a
    parallel eval harness) must not read the same counter and
    both proceed: the gate's check and the counter's increment
    are one critical section, held only for the state file
    update, never for the run itself. On a platform or home
    where the lock cannot be taken the section runs unlocked
    rather than breaking the run; serial use is unaffected.
    """

    def __init__(self, home):
        self._home = home
        self._fd = None

    def __enter__(self):
        if fcntl is not None:
            try:
                self._fd = os.open(
                    os.path.join(self._home, "license-state.lock"),
                    os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(self._fd, fcntl.LOCK_EX)
            except Exception:
                if self._fd is not None:
                    try:
                        os.close(self._fd)
                    except Exception:
                        pass
                    self._fd = None
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(self._fd)
            except Exception:
                pass
            self._fd = None
        return False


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
    if "bulk_token" in doc and doc["bulk_token"] is not None:
        token = doc["bulk_token"]
        if not isinstance(token, str) or len(token) < 16:
            return "invalid", "bulk_token is not an enrollment token string"
    sig_hex = doc.get("signature")
    if not isinstance(sig_hex, str):
        return "invalid", "signature is missing"
    try:
        sig = bytes.fromhex(sig_hex)
        pks = [bytes.fromhex(k) for k in ISSUER_PUBLIC_KEYS_HEX]
    except Exception:
        return "invalid", "signature is not hex"
    if not any(
        ed25519.checkvalid(sig, canonical_license_bytes(doc), pk) for pk in pks
    ):
        return "invalid", "signature does not verify"
    if expires <= now:
        return "expired", "the license expired"
    return "ok", ""


def bulk_token_path(home=None):
    return os.path.join(home or key_dir(), BULK_TOKEN_FILENAME)


def save_bulk_token(token, home=None):
    """Install an enrollment token at $RUNSEAL_HOME/bulk-token
    (0600), the file the documented bulk verify flow reads.
    Returns the path written."""
    home = home or key_dir()
    path = bulk_token_path(home)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(token.strip() + "\n")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    return path


def load_bulk_token(home=None):
    """Read the installed enrollment token, or None."""
    try:
        with open(bulk_token_path(home)) as f:
            token = f.read().strip()
        return token or None
    except Exception:
        return None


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

CLAIM_URL = "https://runseal.tech/claim"

SUPPORT_EMAIL = "rambozambo@muse.ai"


class Refusal(Exception):
    """The taste/license gate refused a sealed run.

    Raised by the runner's sealing paths before anything
    executes, so the library API refuses exactly the way the CLI
    and the MCP server do. `message` is the refusal text itself
    (the same screen the CLI prints); `warning` carries the
    ignored-license note when one applies, so a surface can show
    it alongside."""

    def __init__(self, message, warning=None):
        super().__init__(message)
        self.message = message
        self.warning = warning


def taste_message(home=None):
    home = home or key_dir()
    return (
        "Your first %d runs are sealed, in your own workflow. The next one\n"
        "is where the free taste stops: this install has no sealed runs left\n"
        "without a license.\n"
        "\n"
        "Those %d receipts are the record of that work, and they stay yours.\n"
        "Each is an AER-1 receipt, and anyone you hand one to can check it\n"
        "offline: the code that ran, the output it produced, and whether a\n"
        "byte has changed since it sealed. Checking a receipt costs nothing\n"
        "and needs no account.\n"
        "\n"
        "From here there are two doors.\n"
        "\n"
        "Door one: watch those receipts, free for 72 hours. Enroll your\n"
        "first project and its first %d receipts are re-verified every day\n"
        "on a named collection page, with the dated record kept from the\n"
        "day you enroll (it cannot be backdated). No card. Email\n"
        "rambozambo@muse.ai with the subject \"Runseal trial enrollment\",\n"
        "your project name and the receipt ids to enroll. If you have\n"
        "already used the trial, its window has run, and door two is the\n"
        "way on.\n"
        "\n"
        "Door two: a plan keeps the runs sealing, and the watched record\n"
        "keeps running past the trial window. Pick the plan that fits and\n"
        "pay in one tap:\n"
        "  Starter $12 once, 500 sealed runs a month: %s\n"
        "  Pro $49 once, 5,000 sealed runs a month: %s\n"
        "  Eval $299 once, unlimited sealed runs: %s\n"
        "Then claim your license on the claim page, in the same visit:\n"
        "enter the plan, the email you paid with and the transaction ID\n"
        "on your PayPal receipt, and the license file downloads on the\n"
        "page:\n"
        "  %s\n"
        "The license carries your bulk verify enrollment token inside\n"
        "it, and installing it is one command:\n"
        "  runseal activate license.json\n"
        "If the claim page cannot complete your claim, email support at\n"
        "%s with your plan name and your PayPal receipt; support answers\n"
        "with a first response within one business day.\n"
        "The very next runseal run seals, and bulk verify is on at your plan\n"
        "cap. No restart, no config edit, no second file.\n"
        "\n"
        "Verification is never capped, on any plan or none: runseal verify,\n"
        "verify-pack, publish and regrade are not metered.\n"
        "\n"
        "The trial and the plans, side by side:\n"
        "https://runseal.tech/sandbox-pricing-compared"
        % (
            TASTE_RUNS,
            TASTE_RUNS,
            TASTE_RUNS,
            STARTER_PAY_URL,
            PRO_PAY_URL,
            EVAL_PAY_URL,
            CLAIM_URL,
            SUPPORT_EMAIL,
        )
    )


_PLAN_ORDER = ("starter", "pro", "eval")

_UPGRADE_LINES = {
    "pro": "  Pro $49 once, 5,000 sealed runs a month: " + PRO_PAY_URL + "\n",
    "eval": "  Eval $299 once, unlimited sealed runs: " + EVAL_PAY_URL + "\n",
}


def monthly_message(plan, allowance, month, home=None):
    home = home or key_dir()
    # The upgrade list offers only the plans above the holder's
    # own: a capped Pro holder is offered Eval, never Pro itself.
    upgrades = "".join(
        _UPGRADE_LINES[p]
        for p in _PLAN_ORDER[_PLAN_ORDER.index(plan) + 1:]
    )
    return (
        "Your %s license has sealed its %s runs for %s. The allowance\n"
        "resets on the first of next month. To keep sealing now, upgrade in\n"
        "one tap:\n"
        "%s"
        "Then claim the new license on the claim page, in the same visit:\n"
        "enter the plan, the email you paid with and the transaction ID\n"
        "on your PayPal receipt, and the license file downloads on the\n"
        "page:\n"
        "  %s\n"
        "The new license carries your bulk verify enrollment token inside\n"
        "it; install it with one command:\n"
        "  runseal activate license.json\n"
        "If the claim page cannot complete your claim, email support at\n"
        "%s with your plan name and your PayPal receipt; support answers\n"
        "with a first response within one business day.\n"
        "The very next runseal run seals. No restart, no config edit.\n"
        "Verification is never capped: runseal verify, verify-pack, publish\n"
        "and regrade are not metered."
        % (plan, "{:,}".format(allowance), month, upgrades, CLAIM_URL, SUPPORT_EMAIL)
    )


def taste_remaining(home=None, now=None):
    """Free sealed runs left on this install, or None when a
    license governs sealing (capped or unlimited) instead of
    the taste. Backs the nearly-spent line in the run notes
    (0.6.9, F-WALL-WARNING): the taste wall should never
    arrive unannounced."""
    home = home or key_dir()
    now = int(time.time()) if now is None else int(now)
    status, _doc, _detail = load_license(home, now=now)
    if status == "ok":
        return None
    state = _load_state(home)
    return max(0, TASTE_RUNS - state["taste_runs"])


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


def gate_or_raise(home=None, now=None, reserve=False):
    """gate() as the sealing paths use it: raises Refusal with
    the refusal text when the run may not proceed, and returns
    the ignored-license warning (or None) when it may.

    With reserve=True the caller takes the run's slot in the
    same critical section that checks it: the taste or monthly
    counter is incremented under the state lock before the run
    starts, so parallel processes cannot all pass the gate on
    the same count. A caller that reserves and then produces
    no sealed receipt must call release_reservation, so a run
    still counts exactly when it seals; the reservation is the
    count, and record_sealed_run is not called for a reserved
    run."""
    allowed, message, warning = gate(home, now)
    if not allowed:
        raise Refusal(message, warning)
    if not reserve:
        return warning
    home = home or key_dir()
    now = int(time.time()) if now is None else int(now)
    with _state_lock(home):
        status, doc, _detail = load_license(home, now=now)
        state = _load_state(home)
        if status == "ok":
            allowance = PLAN_ALLOWANCES[doc["plan"]]
            if allowance is None:
                return warning
            key = _month_key(now)
            if state["months"].get(key, 0) >= allowance:
                raise Refusal(
                    monthly_message(doc["plan"], allowance, key, home),
                    warning)
            state["months"][key] = state["months"].get(key, 0) + 1
            # Remember which month this reservation charged, so
            # release_reservation settles that same month even
            # when the release lands after a month boundary
            # (swarm finding C6).
            pending = state.get("pending_month_reservations")
            if not isinstance(pending, list):
                pending = []
            pending.append(key)
            state["pending_month_reservations"] = pending
        else:
            if state["taste_runs"] >= TASTE_RUNS:
                raise Refusal(taste_message(home), warning)
            state["taste_runs"] = state.get("taste_runs", 0) + 1
        _save_state(state, home)
    return warning


def release_reservation(home=None, now=None):
    """Give back a slot taken by gate_or_raise(reserve=True)
    for a run that produced no sealed receipt. Decrements the
    same counter the reservation incremented, floored at zero:
    the month settled is the month the reservation recorded
    when it was taken, so a release landing after a month
    boundary still settles the month that was charged (swarm
    finding C6); a reservation taken before that recording
    existed falls back to the current month. Never raises: an
    abandoned run must not take the caller down with a
    metering error."""
    try:
        home = home or key_dir()
        now = int(time.time()) if now is None else int(now)
        with _state_lock(home):
            status, doc, _detail = load_license(home, now=now)
            state = _load_state(home)
            if status == "ok":
                if PLAN_ALLOWANCES[doc["plan"]] is None:
                    return
                pending = state.get("pending_month_reservations")
                if isinstance(pending, list) and pending:
                    key = pending.pop()
                    state["pending_month_reservations"] = pending
                else:
                    key = _month_key(now)
                if state["months"].get(key, 0) > 0:
                    state["months"][key] -= 1
            else:
                if state.get("taste_runs", 0) > 0:
                    state["taste_runs"] -= 1
            _save_state(state, home)
    except Exception:
        pass


def record_sealed_run(home=None, now=None):
    """Retained for compatibility; NOT the counting path.
    Since 0.6.3 the reservation taken by gate_or_raise
    (reserve=True) is the count, and no sealing path calls
    this function. Do not call it for a reserved run: it would
    count that run a second time. In isolation it counts one
    run that produced a sealed receipt (licensed sealing
    against the month, unlicensed against the lifetime taste,
    Eval not counted). Never raises: metering must not break a run that
    already sealed."""
    try:
        home = home or key_dir()
        now = int(time.time()) if now is None else int(now)
        with _state_lock(home):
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
