"""A Haystack component whose every run is one sealed Runseal run.

Haystack pipelines and agents that execute generated or untrusted
code normally get the code's output and nothing else, so the
pipeline's record of what ran is whatever the code said it did.
This component runs the code in the Runseal sandbox instead: the
run is sealed into a verifiable AER-1 receipt by a host-side
signer the guest cannot reach, and the component's outputs carry
the output, the receipt itself and the offline verification
verdict together. Anyone holding the pipeline result can check
the receipt later, with no account, and learn exactly which code
produced it.

The receipt, not this module, is the evidence: verify any of
them offline with `runseal verify` or `runseal.verify_receipt`.
"""
from __future__ import annotations

import json
import os

from haystack import component
from haystack.tools import ComponentTool

from runseal import Sandbox, verify_receipt

from ._version import __version__

__all__ = ["RunsealCodeRunner", "create_runseal_tool"]


@component
class RunsealCodeRunner:
    """Run code as a sealed Runseal run, as a Haystack component.

    Inputs: `code` (the full program) and `language` (`python`
    or `javascript`, default `python`). Outputs: the run's
    `stdout`, `stderr`, `exit_code` and `outcome`, plus
    `receipt_id`, the full `receipt`, and the offline
    verification `verdict` computed at run time.

    A program that fails still produces an authentic receipt:
    the outputs carry its exit code and stderr, and the verdict
    attests the record, which states the failure. An unsupported
    language raises ValueError, because no run happened and there
    is nothing to seal.
    """

    def __init__(self, timeout: int = 60, receipts_dir: str | None = None):
        self.timeout = timeout
        self.receipts_dir = receipts_dir

    @component.output_types(
        stdout=str,
        stderr=str,
        exit_code=int,
        outcome=dict,
        receipt_id=str,
        verdict=str,
        receipt=dict,
    )
    def run(self, code: str, language: str = "python") -> dict:
        language = (language or "python").lower()
        if language in ("js", "node"):
            language = "javascript"
        if language not in ("python", "javascript"):
            raise ValueError(
                "the Runseal runner executes python and javascript; "
                "got language %r" % language
            )
        sandbox = Sandbox.create(timeout=self.timeout)
        execution = sandbox.run_code(code, language=language)
        receipt = execution.receipt
        ok, _messages = verify_receipt(receipt)
        if self.receipts_dir:
            os.makedirs(self.receipts_dir, exist_ok=True)
            path = os.path.join(self.receipts_dir, "%s.json" % receipt["id"])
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


def create_runseal_tool(**kwargs) -> ComponentTool:
    """Build a Haystack tool that runs code as sealed Runseal runs.

    Wraps a `RunsealCodeRunner` in a `ComponentTool`, ready to
    hand to a Haystack agent. Accepts the component's own fields,
    for example `create_runseal_tool(timeout=120,
    receipts_dir="receipts")`.
    """
    return ComponentTool(
        component=RunsealCodeRunner(**kwargs),
        name="runseal_run_code",
        description=(
            "Run Python or JavaScript code in the Runseal sandbox. "
            "Returns the code's output together with a verifiable "
            "AER-1 receipt for the run and its verification "
            "verdict, so the result can be proven to a third party "
            "later. Use it whenever the agent's code execution has "
            "to be checkable, not just reported."
        ),
    )
