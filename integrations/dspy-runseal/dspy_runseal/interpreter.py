"""A DSPy PythonInterpreter whose every execution is one sealed run.

DSPy programs that reason over code (CodeAct and friends) hand
their generated code to a `PythonInterpreter`. The stock
interpreter runs the code in a Deno sandbox and returns the
result; nothing about the run is provable later. This interpreter
keeps the same `execute(code, variables)` surface and runs the
code in the Runseal sandbox instead: the run is sealed into a
verifiable AER-1 receipt by a host-side signer the guest cannot
reach, and the receipt is kept on the interpreter, so anyone can
check later exactly which code produced the value the program
reasoned over.

The mapping is stated plainly, because a sealed run is a process,
not an expression evaluator:

- `variables` are passed as the run's recorded inputs. The guest
  program reads them from `inputs.json` in its working directory,
  the stable inputs channel every Runseal run gets.
- The program's printed output is its result: `execute` returns
  the run's stdout with the trailing newline stripped, as a
  string.
- A program that fails still seals an authentic receipt (the
  record states the failure), and `execute` then raises
  `CodeInterpreterError` with the run's stderr, the way the stock
  interpreter raises on a failed program. The receipt is on
  `self.receipts` either way.

The receipt, not this module, is the evidence: verify any of
them offline with `runseal verify` or `runseal.verify_receipt`.
"""
from __future__ import annotations

import json
import os

from dspy.primitives.python_interpreter import (
    CodeInterpreterError,
    PythonInterpreter,
)

from runseal import Sandbox, verify_receipt

from ._version import __version__

__all__ = ["RunsealPythonInterpreter", "run_code", "create_tool"]


class RunsealPythonInterpreter(PythonInterpreter):
    """Run DSPy-generated code as sealed Runseal runs.

    A drop-in for `dspy.PythonInterpreter` anywhere an interpreter
    is accepted: `execute(code, variables)` runs the code once in
    the Runseal guest (PID, mount and network namespaces, egress
    deny-all), seals the run into a verifiable AER-1 receipt,
    verifies the receipt offline, and returns the run's stdout.

    Every receipt is appended to `self.receipts`; with
    `receipts_dir` set, each is also written there as JSON, one
    file per receipt id.
    """

    def __init__(self, timeout: int = 60, receipts_dir: str | None = None, **kwargs):
        super().__init__(**kwargs)
        self.timeout = timeout
        self.receipts_dir = receipts_dir
        self.receipts: list[dict] = []

    @property
    def last_receipt(self) -> dict | None:
        """The receipt of the most recent sealed run, if any."""
        return self.receipts[-1] if self.receipts else None

    def execute(self, code: str, variables: dict | None = None):
        inputs = None
        if variables:
            try:
                json.dumps(variables)
            except (TypeError, ValueError) as e:
                raise TypeError(
                    "Runseal run inputs must be JSON values, because "
                    "they are recorded in the receipt and handed to "
                    "the guest as inputs.json: %s" % e
                ) from e
            inputs = dict(variables)
        sandbox = Sandbox.create(timeout=self.timeout)
        execution = sandbox.run_code(code, language="python", inputs=inputs)
        receipt = execution.receipt
        self.receipts.append(receipt)
        if self.receipts_dir:
            os.makedirs(self.receipts_dir, exist_ok=True)
            path = os.path.join(self.receipts_dir, "%s.json" % receipt["id"])
            with open(path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2, sort_keys=True)
        run = execution.run
        if run["exit_code"] != 0:
            raise CodeInterpreterError(
                "the sealed run failed with exit code %s "
                "(receipt %s):\n%s"
                % (run["exit_code"], receipt["id"], run["stderr"].strip())
            )
        return run["stdout"].rstrip("\n")


def run_code(code: str, language: str = "python", timeout: int = 60) -> str:
    """Run code as one sealed run; return output + receipt as JSON.

    The plain function behind the interpreter and the tool: it
    returns one JSON string carrying the run's stdout, stderr,
    exit code, the receipt id, the full receipt, and the offline
    verification verdict.
    """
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
    sandbox = Sandbox.create(timeout=timeout)
    execution = sandbox.run_code(code, language=language)
    receipt = execution.receipt
    ok, _messages = verify_receipt(receipt)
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


def create_tool(**kwargs):
    """Build a `dspy.Tool` that runs code as sealed Runseal runs.

    For ReAct-style DSPy agents that call tools rather than an
    interpreter. Accepts `timeout` (per-run seconds). The tool's
    result is the JSON string `run_code` returns: output, receipt
    and verdict together.
    """
    import dspy

    timeout = kwargs.get("timeout", 60)

    def _runseal_run_code(code: str, language: str = "python") -> str:
        return run_code(code, language=language, timeout=timeout)

    return dspy.Tool(
        _runseal_run_code,
        name="runseal_run_code",
        desc=(
            "Run Python or JavaScript code in the Runseal sandbox. "
            "Returns the code's output together with a verifiable "
            "AER-1 receipt for the run and its verification "
            "verdict, so the result can be proven to a third party "
            "later."
        ),
    )
