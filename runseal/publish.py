"""Publish: store receipts in the public registry in one step.

Building an evidence pack used to end at a note: the receipts
could also be stored, by hand, one curl per receipt. Publish is
that step as a command: it takes receipt files or an evidence
pack, verifies each receipt locally first (a receipt that does
not verify is never sent), POSTs each one to the registry's
store route, and prints the proof page URL for every receipt
that lands.

Registry semantics are the documented ones (see
skills/runseal/references/registry-and-pricing.md): the body is
the bare receipt JSON; first write wins, so different bytes
under an id that is already stored answer 409 and the first
receipt stays; a receipt the registry's own checks refuse
answers 400 with the reason; re-storing identical bytes is
idempotent. Storing, verifying and looking up receipts in the
registry costs nothing and needs no account.
"""
import json
import time
import urllib.error
import urllib.request

from .evidence import PACK_TYPE
from .verify import verify_receipt

DEFAULT_REGISTRY_URL = "https://runseal-registry.netlify.app"
PROOF_PAGE_URL = "https://runseal.tech/proof"


def proof_url(receipt_id, registry_url=DEFAULT_REGISTRY_URL):
    """The proof page for a stored receipt: the registry URL of
    the receipt, carried on the proof page's r parameter (a bare
    id does not load)."""
    return "%s?r=%s/receipts/%s" % (PROOF_PAGE_URL, registry_url.rstrip("/"), receipt_id)


def _post(url, body, timeout):
    """One POST of a receipt body. Returns (status, response
    bytes). HTTP error statuses are answers, not exceptions;
    transport failures raise."""
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "runseal-publish")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _body_json(raw):
    try:
        parsed = json.loads(raw)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def publish_receipt(
    receipt,
    registry_url=DEFAULT_REGISTRY_URL,
    timeout=30,
    transport=None,
    retries=2,
    retry_delay=0.5,
):
    """Store one receipt. Returns a result dict:

    status "stored" (proof_url set), "unverified" (the local
    verifier refused it; nothing was sent, verify_reasons set),
    "conflict" (different bytes already stored under this id),
    "rejected" (the registry's checks refused it; detail names
    the reason the registry gave), "unreachable" (no answer from
    the registry; detail says why) or "error" (an unexpected
    HTTP status; http_status set).

    A transport failure (no answer at all: a dropped connection,
    a proxy reset, a timeout) is retried up to `retries` more
    times with a growing delay, because the store is idempotent
    for identical bytes and a transient failure mid-route says
    nothing about the registry. An HTTP answer, of any status,
    is the registry speaking and is never retried.
    """
    rid = receipt.get("id") if isinstance(receipt, dict) else None
    result = {"receipt_id": rid, "registry_url": registry_url}
    ok, reasons = verify_receipt(receipt)
    if not ok:
        result["status"] = "unverified"
        result["verify_reasons"] = reasons
        return result
    # The body is the receipt in the CLI's own file form, so the
    # bytes stored are the bytes the receipt file carries.
    body = json.dumps(receipt, indent=2, sort_keys=True).encode("utf-8")
    post = transport or _post
    status = raw = None
    failure = None
    for attempt in range(retries + 1):
        try:
            status, raw = post(registry_url.rstrip("/") + "/receipts", body, timeout)
            failure = None
            break
        except Exception as e:
            failure = e
            if attempt < retries:
                time.sleep(retry_delay * (attempt + 1))
    if failure is not None:
        result["status"] = "unreachable"
        result["detail"] = "%s: %s" % (type(failure).__name__, failure)
        return result
    result["http_status"] = status
    parsed = _body_json(raw)
    if status in (200, 201):
        result["status"] = "stored"
        result["proof_url"] = proof_url(rid, registry_url)
        return result
    if status == 409:
        result["status"] = "conflict"
        result["stored_url"] = "%s/receipts/%s" % (registry_url.rstrip("/"), rid)
        return result
    if status == 400:
        result["status"] = "rejected"
        detail = None
        if parsed:
            detail = parsed.get("reason") or parsed.get("error")
            check = parsed.get("verification") or {}
            checks = check.get("checks") or []
            failed = [c.get("name") for c in checks if isinstance(c, dict) and not c.get("ok")]
            if failed:
                detail = (detail + "; " if detail else "") + (
                    "failed checks: %s" % ", ".join(str(n) for n in failed)
                )
        result["detail"] = detail or "the registry's verification refused this receipt"
        return result
    result["status"] = "error"
    result["detail"] = (raw or b"")[:200].decode("utf-8", errors="replace")
    return result


def receipts_of(document):
    """The receipts a loaded JSON document carries: an evidence
    pack's embedded receipts, or the document itself when it is
    a bare receipt. Returns None when it is neither."""
    if not isinstance(document, dict):
        return None
    if document.get("pack_type") == PACK_TYPE:
        receipts = document.get("receipts")
        return receipts if isinstance(receipts, list) else None
    if "canonical_bytes" in document and "id" in document:
        return [document]
    return None


def publish_document(
    document,
    registry_url=DEFAULT_REGISTRY_URL,
    timeout=30,
    transport=None,
    retries=2,
    retry_delay=0.5,
):
    """Store every receipt a receipt file or evidence pack
    carries. Returns a list of publish_receipt results, or None
    when the document is neither a receipt nor a pack."""
    receipts = receipts_of(document)
    if receipts is None:
        return None
    return [
        publish_receipt(
            r,
            registry_url=registry_url,
            timeout=timeout,
            transport=transport,
            retries=retries,
            retry_delay=retry_delay,
        )
        for r in receipts
    ]
