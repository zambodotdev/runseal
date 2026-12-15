"""A LlamaIndex tool whose every call is one sealed Runseal run.

LlamaIndex agents call tools to act on the world; a code-execution
tool normally returns output and nothing else, so the agent's
record of what ran is whatever the agent says ran. This tool runs
the code in the Runseal sandbox instead: the run is sealed into a
verifiable AER-1 receipt by a host-side signer the guest cannot
reach, and the tool returns the output, the receipt itself and
the offline verification verdict together. Anyone holding the
tool result can check the receipt later, with no account, and
learn exactly which code produced it.

The receipt, not this module, is the evidence: verify any of
them offline with `runseal verify` or `runseal.verify_receipt`.
"""
from __future__ import annotations

import json
import os

from llama_index.core.tools import BaseTool, ToolMetadata
from pydantic import BaseModel, Field

from runseal import Sandbox, verify_receipt

from ._version import __version__

__all__ = ["RunsealCodeTool", "RunsealCodeInput", "create_runseal_tool"]


class RunsealCodeInput(BaseModel):
    """Arguments the calling agent supplies to the tool."""

    code: str = Field(
        ...,
        description=(
            "Source code to execute in the sealed Runseal sandbox. "
            "The full program, exactly as it should run."
        ),
    )
    language: str = Field(
        default="python",
        description="The code's language: 'python' or 'javascript'.",
    )


class RunsealCodeTool(BaseTool):
    """Run code as a sealed Runseal run; return output + receipt.

    Every call executes the supplied code once, in the Runseal
    guest (PID, mount and network namespaces, egress deny-all),
    seals the run into a verifiable AER-1 receipt, verifies the
    receipt offline, and returns one JSON string carrying the
    run's stdout, stderr, exit code, the receipt id, the full
    receipt, and the verification verdict.
    """

    def __init__(
        self,
        timeout: int = 60,
        receipts_dir: str | None = None,
    ) -> None:
        super().__init__()
        self._timeout = timeout
        self._receipts_dir = receipts_dir

    @property
    def metadata(self) -> ToolMetadata:
        return ToolMetadata(
            name="runseal_run_code",
            description=(
                "Run Python or JavaScript code in the Runseal sandbox. "
                "Returns the code's output together with a verifiable "
                "AER-1 receipt for the run and its verification verdict, "
                "so the result can be proven to a third party later. "
                "Use it whenever the agent's code execution has to be "
                "checkable, not just reported."
            ),
            fn_schema=RunsealCodeInput,
        )

    def __call__(self, code: str, language: str = "python") -> str:
        return self._execute(code, language)

    def call(self, code: str, language: str = "python") -> str:
        return self._execute(code, language)

    def _execute(self, code: str, language: str = "python") -> str:
        language = (language or "python").lower()
        if language in ("js", "node"):
            language = "javascript"
        if language not in ("python", "javascript"):
            return json.dumps(
                {
                    "error": (
                        "the Runseal runner executes python and "
                        "javascript; got language %r" % language
                    ),
                    "receipt_id": None,
                    "verdict": None,
                }
            )
        sandbox = Sandbox.create(timeout=self._timeout)
        execution = sandbox.run_code(code, language=language)
        receipt = execution.receipt
        ok, _messages = verify_receipt(receipt)
        if self._receipts_dir:
            os.makedirs(self._receipts_dir, exist_ok=True)
            path = os.path.join(
                self._receipts_dir, "%s.json" % receipt["id"]
            )
            with open(path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2, sort_keys=True)
        run = execution.run
        return json.dumps(
            {
                "stdout": run["stdout"],
                "stderr": run["stderr"],
                "exit_code": run["exit_code"],
                "outcome": run["outcome"],
                "receipt_id": receipt["id"],
                "verdict": "PASS" if ok else "FAIL",
                "receipt": receipt,
            }
        )


def create_runseal_tool(**kwargs) -> RunsealCodeTool:
    """Build a RunsealCodeTool with sandbox options.

    Accepts the tool's own options, for example
    `create_runseal_tool(timeout=120, receipts_dir="receipts")`.
    """
    return RunsealCodeTool(**kwargs)
