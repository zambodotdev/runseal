"""A Google ADK code tool whose every execution is one sealed run.

An ADK agent that executes code through a tool normally gets the
code's output and nothing else, so the agent's record of what ran
is whatever the code said it did. This tool runs the code in the
Runseal sandbox instead: the run is sealed into a verifiable
AER-1 receipt by a host-side signer the guest cannot reach, and
the tool result carries the output, the receipt itself and the
offline verification verdict together. Anyone holding the result
can check the receipt later, with no account, and learn exactly
which code produced it.

The receipt, not this module, is the evidence: verify any of
them offline with `runseal verify` or `runseal.verify_receipt`.
"""
from __future__ import annotations

import json
import os

from google.adk.tools import FunctionTool

from runseal import Sandbox, verify_receipt

from ._version import __version__

__all__ = ["RunsealCodeTool", "create_runseal_tool", "run_code"]


def _seal(code: str, language: str, timeout: int,
          receipts_dir: str | None, receipts: list) -> dict:
    language = (language or "python").lower()
    if language in ("js", "node"):
        language = "javascript"
    if language not in ("python", "javascript"):
        raise ValueError(
            "the Runseal runner executes python and javascript; "
            "got language %r" % language
        )
    sandbox = Sandbox.create(timeout=timeout)
    execution = sandbox.run_code(code, language=language)
    receipt = execution.receipt
    ok, _messages = verify_receipt(receipt)
    receipts.append(receipt)
    if receipts_dir:
        os.makedirs(receipts_dir, exist_ok=True)
        path = os.path.join(receipts_dir, "%s.json" % receipt["id"])
        with open(path, "w", encoding="utf-8") as f:
            json.dump(receipt, f, indent=2, sort_keys=True)
    run = execution.run
    return {
        "stdout": run["stdout"],
        "stderr": run["stderr"],
        "exit_code": run["exit_code"],
        "outcome": run["outcome"],
        "receipt_id": receipt["id"],
        "verdict": "PASS" if ok else "FAIL",
        "receipt": receipt,
    }


class RunsealCodeTool:
    """Run code as sealed Runseal runs, as a Google ADK tool.

    `tool` is a ready `google.adk.tools.FunctionTool` named
    `run_code`; hand it to any ADK agent's tool list. Every call
    runs the code once in the Runseal guest (PID, mount and
    network namespaces, egress deny-all), seals the run into a
    verifiable AER-1 receipt, verifies the receipt offline, and
    returns the run's stdout, stderr and exit code together with
    the receipt id, the full receipt and the verdict.

    Every receipt is appended to `self.receipts`; with
    `receipts_dir` set, each is also written there as JSON, one
    file per receipt id. `run_code(...)` on the class runs the
    same sealing directly, with no agent involved.

    A program that fails still produces an authentic receipt:
    the result carries its exit code and stderr, and the verdict
    attests the record, which states the failure. An unsupported
    language raises ValueError, because no run happened and
    there is nothing to seal.
    """

    def __init__(self, timeout: int = 60, receipts_dir: str | None = None):
        self.timeout = timeout
        self.receipts_dir = receipts_dir
        self.receipts: list = []

        def run_code(code: str, language: str = "python") -> dict:
            """Run Python or JavaScript code in the Runseal sandbox.

            Returns the code's output together with a verifiable
            AER-1 receipt for the run and its verification
            verdict, so the result can be proven to a third party
            later. Use it whenever the agent's code execution has
            to be checkable, not just reported.

            Args:
                code: The full program to run.
                language: "python" (default) or "javascript".

            Returns:
                A dict with stdout, stderr, exit_code, outcome,
                receipt_id, verdict and the full receipt.
            """
            return _seal(code, language, self.timeout,
                         self.receipts_dir, self.receipts)

        self._func = run_code
        self.tool = FunctionTool(run_code)

    def run_code(self, code: str, language: str = "python") -> dict:
        """Run code directly as one sealed run (no agent needed)."""
        return self._func(code, language)


def create_runseal_tool(**kwargs) -> FunctionTool:
    """Build a Google ADK tool that runs code as sealed Runseal runs.

    Returns a `FunctionTool` named `run_code`, ready to hand to
    an ADK agent. Accepts the `RunsealCodeTool` fields, for
    example `create_runseal_tool(timeout=120,
    receipts_dir="receipts")`.
    """
    return RunsealCodeTool(**kwargs).tool


def run_code(code: str, language: str = "python", timeout: int = 60,
             receipts_dir: str | None = None) -> dict:
    """Run one program as a sealed Runseal run and return its record.

    The module-level convenience form: same sealing as the tool,
    no agent and no class instance. Returns the run's stdout,
    stderr, exit code and outcome, plus the receipt id, the full
    AER-1 receipt and the offline verification verdict computed
    at run time.
    """
    return _seal(code, language, timeout, receipts_dir, [])
