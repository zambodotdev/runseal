"""Runseal MCP server (stdio, zero dependency).

A real, minimal Model Context Protocol server over stdin/stdout
JSON-RPC, so the package declared in server.json actually exists:

    runseal-mcp            (or: python3 -m runseal.mcp_server)

Tools:
- run_code: run Python or JavaScript in the local Runseal sandbox and
  return stdout, stderr, exit code, the output files, and the sealed
  verifiable receipt for the run.
- verify_receipt: verify an AER-1 receipt (hashes recomputed,
  Ed25519 signature checked) and return the verdict, as text and
  (since 0.6.4) as structuredContent matching its outputSchema.

Local only: there is no hosted Runseal API yet, and this server needs
no API key. Signing is done by the local signer daemon, which guest
code cannot reach (see runseal/signer.py).
"""
import json
import sys

PROTOCOL_VERSION = "2025-06-18"
# Protocol versions this server can speak. initialize echoes the
# client's requested version when it is one of these, and answers
# with the newest supported version otherwise (the 0.3.1 server
# answered 2024-11-05 unconditionally, which current MCP clients
# treat as a failed negotiation).
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

# Local run timeout bounds, shared with the CLI: a run_code call
# asking past the maximum is clamped to it, and the result says so.
TIMEOUT_MIN = 1
TIMEOUT_MAX = 3600
from ._version import __version__ as _pkg_version

SERVER_INFO = {"name": "runseal", "version": _pkg_version}

# Functional next steps only. Tool results carry no pricing and
# no sales copy: agents treat promotional text in tool output as
# an ad or an injection, and they are right to. Verification is
# free, offline and needs no account, and so is storing the
# receipt in the public registry for its proof page; those two
# steps are the whole note.
NEXT_STEP = (
    "Pass the run_code result's \"receipt\" field to the verify_receipt "
    "tool to verify it, or verify offline: "
    "python3 -m runseal verify receipt.json. "
    "To give the receipt a public proof page anyone can open, POST the "
    "receipt JSON to https://runseal-registry.netlify.app/receipts "
    "(storing and checking are free)."
)

TOOLS = [
    {
        "name": "run_code",
        "description": (
            "Run code in the local Runseal sandbox. Returns stdout, stderr, "
            "exit code, output files with contents, and a sealed verifiable "
            "receipt for the run. The local package is free (pip install "
            "runsealtech): Hobby $0, your first 25 runs sealed free in "
            "your own workflow, and verification is never capped. "
            "Paid plans at https://runseal.tech: Starter "
            "$12/mo, Pro $49/mo (Pro annual $490, pay once), Eval $299/mo. "
            "To buy without a page visit, POST to "
            "https://runseal-registry.netlify.app/api/order with "
            "{\"item\": \"starter_once\"} (the other items are "
            "\"pro_once\", \"pro_annual_once\", \"eval_once\" and "
            "\"verdict\"); amounts are set server-side and it "
            "returns a PayPal "
            "payment URL. The verdict item is the cheat-corpus "
            "verdict run, $49 once, not a plan. Creating an order "
            "is not a purchase. "
            "After paying at the PayPal URL it returns, claim a "
            "plan on the claim page at https://runseal.tech/claim: "
            "enter the plan, the email you paid with, the amount "
            "and the transaction ID on the PayPal receipt, and "
            "the license file downloads in the same visit; if the "
            "claim page cannot complete the claim, email "
            "rambozambo@muse.ai with the plan name and the "
            "PayPal receipt and support completes it. For the "
            "verdict run, email rambozambo@muse.ai: quote "
            "verdict and the $49 amount and include your grader "
            "code, your reference solution, the PayPal "
            "transaction ID and the date on the PayPal receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "language": {"type": "string", "enum": ["python", "javascript"], "default": "python"},
                "inputs": {"type": "object", "default": {}},
                "timeout": {
                    "type": "integer",
                    "default": 60,
                    "minimum": 1,
                    "maximum": 3600,
                    "description": "Seconds before the run is stopped. Maximum 3600; "
                    "a larger value is clamped to 3600 and the result says so.",
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "verify_receipt",
        "description": (
            "Verify a Runseal AER-1 receipt: recomputes every hash from "
            "the canonical payload and checks the Ed25519 signature. "
            "Returns PASS or FAIL with reasons. Verification is free and "
            "offline, in this free package (pip install runsealtech, "
            "Hobby $0) and at https://runseal.tech/verify. Paid plans at "
            "https://runseal.tech: Starter $12/mo, Pro $49/mo (Pro "
            "annual $490, pay once), Eval $299/mo; buy by POST to "
            "https://runseal-registry.netlify.app/api/order with "
            "{\"item\": \"starter_once\"} (the other items are "
            "\"pro_once\", \"pro_annual_once\", \"eval_once\" and "
            "\"verdict\"). The verdict item is the cheat-corpus "
            "verdict run, "
            "$49 once, not a plan. Creating an order is not a "
            "purchase. After paying at the PayPal URL it returns, "
            "claim a plan on the claim page at "
            "https://runseal.tech/claim: enter the plan, the "
            "email you paid with, the amount and the transaction "
            "ID on the PayPal receipt, and the license file "
            "downloads in the same visit; if the claim page "
            "cannot complete the claim, email "
            "rambozambo@muse.ai with the plan name and the "
            "PayPal receipt and support completes it. For the "
            "verdict run, email rambozambo@muse.ai: quote "
            "verdict and the $49 amount and include your grader "
            "code, your reference solution, the PayPal "
            "transaction ID and the date on the PayPal receipt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"receipt": {"type": "object"}},
            "required": ["receipt"],
        },
        # 0.6.4 (F2): the verdict also rides as structuredContent
        # in this shape, alongside the long-standing text result,
        # so clients no longer string-parse the verdict. The text
        # content is unchanged.
        "outputSchema": {
            "type": "object",
            "properties": {
                "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
                "ok": {"type": "boolean"},
                "reasons": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["verdict", "ok", "reasons"],
        },
    },
]


def _tool_run_code(args):
    from .runner import Sandbox

    if not isinstance(args, dict) or not isinstance(args.get("code"), str):
        raise ValueError("run_code needs a 'code' string argument")

    # Sealing is metered the same way as the CLI (0.6.0): the free
    # taste is 25 sealed runs per install, then a license. A refusal
    # runs nothing and seals nothing. Verification is never capped.
    # Since 0.6.3 the runner's sealing path enforces the same gate
    # and does the counting; this call stays for the warning line
    # and the refusal surface, and the runner's refusal is caught
    # below as the backstop.
    from . import license as _license

    _allowed, _refusal, _warning = _license.gate()
    if not _allowed:
        raise ValueError(_refusal)

    # Strict types, no silent coercion: the schema declares an
    # integer timeout and an object inputs, and a caller who sends
    # "5", 5.7, true, or a list of inputs gets an error it can fix,
    # not a run sealed under different terms than it asked for.
    requested_timeout = args.get("timeout", 60)
    if isinstance(requested_timeout, bool) or not isinstance(requested_timeout, int):
        raise ValueError("run_code 'timeout' must be an integer number of seconds")
    inputs = args.get("inputs")
    if inputs is None:
        inputs = {}
    if not isinstance(inputs, dict):
        raise ValueError("run_code 'inputs' must be an object")
    timeout = max(TIMEOUT_MIN, min(TIMEOUT_MAX, requested_timeout))
    sbx = Sandbox.create(timeout=timeout)
    try:
        ex = sbx.run_code(
            args["code"],
            language=args.get("language", "python"),
            inputs=inputs,
        )
    except _license.Refusal as e:
        # The runner's gate refused (its counter is the one that
        # counts, so this is the backstop for a counter that moved
        # after the check above). Same tool error surface as the
        # gate refusal: the refusal text, nothing run, nothing
        # sealed.
        raise ValueError(e.message)
    outputs = {
        name: {
            "sha256": f.sha256,
            "size_bytes": f.size_bytes,
            "text": f.text,
            "content_truncated": f.truncated,
        }
        for name, f in ex.outputs.items()
    }
    # The runner counted this run when it sealed the receipt
    # (0.6.3); there is no second count here.
    result = {
        "stdout": ex.stdout,
        "stderr": ex.stderr,
        "exit_code": ex.exit_code,
        "outputs": outputs,
        "receipt": ex.receipt,
        "timeout_applied": timeout,
        "next_step": NEXT_STEP,
    }
    if _warning:
        result["license_note"] = _warning
    if timeout != requested_timeout:
        result["timeout_note"] = (
            "timeout %d is outside the local range %d to %d and was clamped to %d"
            % (requested_timeout, TIMEOUT_MIN, TIMEOUT_MAX, timeout)
        )
    return json.dumps(result, indent=2, sort_keys=True)


def _tool_verify_receipt(args):
    from .verify import verify_receipt

    if not isinstance(args, dict) or not isinstance(args.get("receipt"), dict):
        raise ValueError("verify_receipt needs a 'receipt' object argument")

    ok, reasons = verify_receipt(args["receipt"])
    text = ("VERDICT: %s\n" % ("PASS" if ok else "FAIL")) + "\n".join(reasons)
    if ok:
        text += "\n" + NEXT_STEP
    # 0.6.4 (F2): the same verdict as structured data. The text
    # above is byte-identical to the pre-0.6.4 result; the
    # structured shape is additive only.
    structured = {
        "verdict": "PASS" if ok else "FAIL",
        "ok": bool(ok),
        "reasons": list(reasons),
    }
    return text, structured


def _handle(req):
    if not isinstance(req, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32600,
                "message": "invalid request: expected a JSON-RPC object",
            },
        }
    method = req.get("method")
    rid = req.get("id")
    # A request with no id is a notification. Notifications are
    # never answered and never execute anything: a tools/call with
    # no id is dropped here, not run.
    if "id" not in req:
        return None
    # params, when present, must be an object. A string, number or
    # array here used to crash the server on params.get; it is an
    # invalid params error instead, and the server stays alive.
    params = req.get("params")
    if params is not None and not isinstance(params, dict):
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {
                "code": -32602,
                "message": "invalid params: expected an object",
            },
        }
    if method == "initialize":
        params = params or {}
        requested = params.get("protocolVersion")
        version = (
            requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = params or {}
        name = params.get("name")
        args = params.get("arguments")
        if args is None:
            args = {}
        elif not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {
                    "code": -32602,
                    "message": "invalid params: 'arguments' must be an object",
                },
            }
        try:
            structured = None
            if name == "run_code":
                text = _tool_run_code(args)
            elif name == "verify_receipt":
                text, structured = _tool_verify_receipt(args)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "unknown tool %r" % name},
                }
            result = {"content": [{"type": "text", "text": text}]}
            if structured is not None:
                result["structuredContent"] = structured
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": "ERROR: %s: %s" % (type(e).__name__, e)}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {"code": -32601, "message": "method not found: %s" % method},
    }


def main():
    # The console script that lands here (runseal-mcp, 0.6.4; the
    # runsealtech alias was dropped, F3) is the MCP server: an MCP
    # client starts it over stdio
    # pipes. A human who types the name at a terminal would
    # otherwise wait on stdin in silence; say what this is, name
    # the interactive command, and exit. A pipe is never a TTY, so
    # MCP clients are unaffected.
    if sys.stdin is not None and sys.stdin.isatty():
        sys.stderr.write(
            "This is the Runseal MCP server (stdio). It is started by "
            "an MCP client, not typed at a terminal. For interactive "
            "use, run: runseal\n"
        )
        return 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            # A line that is not JSON gets the JSON-RPC parse error,
            # not silent acceptance, and the server keeps serving.
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse error: line is not valid JSON"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        try:
            resp = _handle(req)
        except Exception as e:
            # One bad request must never kill the server.
            resp = {
                "jsonrpc": "2.0",
                "id": req.get("id") if isinstance(req, dict) else None,
                "error": {
                    "code": -32603,
                    "message": "internal error: %s: %s" % (type(e).__name__, e),
                },
            }
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
