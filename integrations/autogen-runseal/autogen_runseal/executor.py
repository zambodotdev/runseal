"""An AutoGen code executor whose every block is one sealed run.

AutoGen's code executors run model-written code and return the
output; the framework's record of what ran is the conversation
itself. This executor runs each block in the Runseal sandbox
instead: the block executes in the guest (PID, mount and
network namespaces, egress deny-all), a host-side signer the
guest cannot reach seals the run into a verifiable AER-1
receipt, and the executor keeps every receipt it mints. Anyone
holding a receipt can check it later, offline, with no
account, and learn exactly which code produced the output the
agent acted on.

The receipt, not this module, is the evidence: verify any of
them offline with `runseal verify` or `runseal.verify_receipt`.
"""
from __future__ import annotations

import asyncio
import json
import os
from typing import List, Sequence

from autogen_core import CancellationToken
from autogen_core.code_executor import CodeBlock, CodeExecutor, CodeResult

from runseal import Sandbox, verify_receipt

from ._version import __version__

__all__ = ["RunsealCodeExecutor"]

_SUPPORTED = ("python", "javascript")


class RunsealCodeExecutor(CodeExecutor):
    """Execute AutoGen code blocks as sealed Runseal runs.

    Each block in a call is one Runseal run and mints one
    receipt, in order. Outputs are concatenated in block order,
    the way AutoGen's local executor presents them. The exit
    code is the first non-zero block's exit code, or 0 when
    every block completed cleanly.

    Receipts accumulate on `receipts` for the life of the
    executor; with `receipts_dir` set, each is also written
    there as JSON, one file per receipt id.
    """

    def __init__(
        self,
        timeout: int = 60,
        receipts_dir: str | None = None,
    ) -> None:
        self._timeout = timeout
        self._receipts_dir = receipts_dir
        self._receipts: list[dict] = []

    @property
    def receipts(self) -> list[dict]:
        """Every receipt this executor has minted, in run order."""
        return list(self._receipts)

    def verify_all(self) -> list[tuple[str, bool]]:
        """Offline-verify every minted receipt.

        Returns (receipt id, verified) pairs in run order.
        """
        return [
            (receipt["id"], verify_receipt(receipt)[0])
            for receipt in self._receipts
        ]

    async def execute_code_blocks(
        self,
        code_blocks: Sequence[CodeBlock],
        cancellation_token: CancellationToken,
    ) -> CodeResult:
        outputs: list[str] = []
        exit_code = 0
        for block in code_blocks:
            if cancellation_token.is_cancelled():
                raise asyncio.CancelledError()
            language = (block.language or "python").lower()
            if language in ("js", "node"):
                language = "javascript"
            if language not in _SUPPORTED:
                outputs.append(
                    "runseal executor: language %r is not "
                    "supported; the Runseal runner executes "
                    "python and javascript. The block was not "
                    "run and no receipt was minted for it."
                    % (block.language,)
                )
                if exit_code == 0:
                    exit_code = 1
                continue
            receipt, run = await asyncio.to_thread(
                self._run_one, block.code, language
            )
            self._receipts.append(receipt)
            combined = run["stdout"] + run["stderr"]
            outputs.append(combined)
            if exit_code == 0 and run["exit_code"] != 0:
                exit_code = run["exit_code"]
        return CodeResult(exit_code=exit_code, output="".join(outputs))

    def _run_one(self, code: str, language: str) -> tuple[dict, dict]:
        sandbox = Sandbox.create(timeout=self._timeout)
        execution = sandbox.run_code(code, language=language)
        receipt = execution.receipt
        if self._receipts_dir:
            os.makedirs(self._receipts_dir, exist_ok=True)
            path = os.path.join(
                self._receipts_dir, "%s.json" % receipt["id"]
            )
            with open(path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2, sort_keys=True)
        return receipt, execution.run

    async def start(self) -> None:
        """No persistent sandbox to start; each block is a run."""

    async def stop(self) -> None:
        """No persistent sandbox to stop."""

    async def restart(self) -> None:
        """Nothing to restart; receipts are kept."""
