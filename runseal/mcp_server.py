"""Runseal MCP server (stdio, zero dependency).

A real, minimal Model Context Protocol server over stdin/stdout
JSON-RPC, so the package declared in server.json actually exists:

    runseal-mcp            (or: python3 -m runseal.mcp_server)

Tools:
- run_code: run Python or JavaScript in the local Runseal sandbox and
  return stdout, stderr, exit code, the output files, and the sealed
  verifiable receipt for the run.
- verify_receipt: verify an AER-1 receipt (hashes recomputed,
  Ed25519 signature checked) and return the verdict.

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

# A verify hint only. Tool results carry no pricing and no sales
# copy: agents treat promotional text in tool output as an ad or an
# injection, and they are right to. Verification is free, offline
# and needs no account; that is the whole note.
NEXT_STEP = (
    "Verify any receipt with the verify_receipt tool, or offline: "
    "python3 -m runseal verify receipt.json"
)

TOOLS = [
    {
        "name": "run_code",
        "description": (
            "Run code in the local Runseal sandbox. Returns stdout, stderr, "
            "exit code, output files with contents, and a sealed verifiable "
            "receipt for the run."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "language": {"type": "string", "enum": ["python", "javascript"], "default": "python"},
                "inputs": {"type": "object", "default": {}},
                "timeout": {
                    "type": "integer",
                    "default": 10,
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
            "Returns PASS or FAIL with reasons."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"receipt": {"type": "object"}},
            "required": ["receipt"],
        },
    },
]


def _tool_run_code(args):
    from .runner import Sandbox

    if not isinstance(args, dict) or not isinstance(args.get("code"), str):
        raise ValueError("run_code needs a 'code' string argument")

    requested_timeout = int(args.get("timeout", 10))
    timeout = max(TIMEOUT_MIN, min(TIMEOUT_MAX, requested_timeout))
    sbx = Sandbox.create(timeout=timeout)
    ex = sbx.run_code(
        args["code"],
        language=args.get("language", "python"),
        inputs=args.get("inputs") or {},
    )
    outputs = {
        name: {
            "sha256": f.sha256,
            "size_bytes": f.size_bytes,
            "text": f.text,
            "content_truncated": f.truncated,
        }
        for name, f in ex.outputs.items()
    }
    result = {
        "stdout": ex.stdout,
        "stderr": ex.stderr,
        "exit_code": ex.exit_code,
        "outputs": outputs,
        "receipt": ex.receipt,
        "timeout_applied": timeout,
        "next_step": NEXT_STEP,
    }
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
    return text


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
    if method == "initialize":
        params = req.get("params") or {}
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
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "run_code":
                text = _tool_run_code(args)
            elif name == "verify_receipt":
                text = _tool_verify_receipt(args)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {"code": -32602, "message": "unknown tool %r" % name},
                }
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"content": [{"type": "text", "text": text}]},
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": "ERROR: %s: %s" % (type(e).__name__, e)}],
                    "isError": True,
                },
            }
    if rid is None:
        return None  # notification, no response
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {"code": -32601, "message": "method not found: %s" % method},
    }


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        resp = _handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
