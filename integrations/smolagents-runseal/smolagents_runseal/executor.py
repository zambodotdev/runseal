"""A smolagents Python executor whose every code action is one sealed run.

smolagents CodeAgents do not call tools one at a time: the model
writes a block of Python and an executor object runs it. The
framework's own LocalPythonExecutor evaluates that block in the
host process with a restricted interpreter, so the only record of
what ran is the conversation. This executor implements the same
protocol (smolagents 1.26: the `PythonExecutor` ABC in
`smolagents.local_python_executor`, with `__call__` returning a
`CodeOutput`) on top of Runseal instead: every code action runs as
one sealed Runseal run in the local runner's namespaces, a
host-side signer the guest cannot reach seals the run into a
verifiable AER-1 receipt, and the executor keeps every receipt it
mints, in run order.

How the smolagents contract maps onto stateless sealed runs:

- A run is a fixed harness program (the receipt's code field) and
  the action itself travels in the receipt's inputs, together with
  the tool definitions and the carried variables, so a receipt
  shows exactly which action produced the output the agent saw.
- `send_tools` does not execute anything. Tool definitions are
  rebuilt from source with smolagents' own
  `get_tools_definition_code` and folded into each sealed run,
  the way smolagents' remote executors do it. The `final_answer`
  tool is defined by the harness itself: calling it raises inside
  the guest, and the executor returns
  `CodeOutput(is_final_answer=True)` with the decoded value.
- `send_variables` does not execute anything either. Variables
  are carried into each run as data. Only JSON safe values can
  cross into the guest; anything else is refused plainly at
  `send_variables` time, never silently dropped.
- State between steps: a Runseal run is stateless, so after each
  action the harness writes back the namespace's JSON safe
  variables and the executor carries them into the next run.
  Functions, classes, modules and other non JSON safe values do
  not persist between steps. They live for one action only.
- Imports follow the LocalPythonExecutor rule: a code action may
  import only the authorized imports (smolagents'
  BASE_BUILTIN_MODULES plus `additional_authorized_imports`).
  An unauthorized import is refused before anything runs, with
  no receipt, exactly like the local executor refusing it. An
  authorized import the guest cannot provide (the guest has the
  CPython standard library only, never the host's site-packages)
  fails inside the sealed run and surfaces as an InterpreterError.
  Nothing ever falls back to the host interpreter.

The receipt, not this module, is the evidence: verify any of
them offline with `runseal verify` or `runseal.verify_receipt`.
"""
from __future__ import annotations

import ast
import base64
import json
import os
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from smolagents.local_python_executor import (
    BASE_BUILTIN_MODULES,
    DEFAULT_MAX_LEN_OUTPUT,
    CodeOutput,
    InterpreterError,
    PythonExecutor,
)
from smolagents.tools import Tool, get_tools_definition_code
from smolagents.utils import truncate_content

from runseal import Sandbox, verify_receipt

from ._version import __version__

__all__ = ["RunsealPythonExecutor"]


class _SerializationError(Exception):
    """A value cannot be carried across the sealed run boundary."""


def _to_json_safe(obj: Any) -> Any:
    """Encode a value the way the guest harness encodes it back.

    Mirrors the guest-side encoder in `_HARNESS` below (and
    smolagents' own SafeSerializer shape): JSON primitives pass
    through, common Python types travel as tagged dicts, and
    anything else raises _SerializationError instead of being
    silently stringified.
    """
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    if isinstance(obj, dict):
        if all(isinstance(k, str) for k in obj.keys()):
            return {k: _to_json_safe(v) for k, v in obj.items()}
        return {
            "__type__": "dict_with_complex_keys",
            "data": [[_to_json_safe(k), _to_json_safe(v)] for k, v in obj.items()],
        }
    if isinstance(obj, list):
        return [_to_json_safe(item) for item in obj]
    if isinstance(obj, tuple):
        return {"__type__": "tuple", "data": [_to_json_safe(item) for item in obj]}
    if isinstance(obj, (set, frozenset)):
        return {
            "__type__": "set" if isinstance(obj, set) else "frozenset",
            "data": [_to_json_safe(item) for item in obj],
        }
    if isinstance(obj, bytes):
        return {"__type__": "bytes", "data": base64.b64encode(obj).decode()}
    if isinstance(obj, complex):
        return {"__type__": "complex", "real": obj.real, "imag": obj.imag}
    if isinstance(obj, datetime):
        return {"__type__": "datetime", "data": obj.isoformat()}
    if isinstance(obj, date):
        return {"__type__": "date", "data": obj.isoformat()}
    if isinstance(obj, time):
        return {"__type__": "time", "data": obj.isoformat()}
    if isinstance(obj, timedelta):
        return {"__type__": "timedelta", "total_seconds": obj.total_seconds()}
    if isinstance(obj, Decimal):
        return {"__type__": "Decimal", "data": str(obj)}
    if isinstance(obj, Path):
        return {"__type__": "Path", "data": str(obj)}
    raise _SerializationError(
        "cannot safely serialize object of type %s" % type(obj).__name__
    )


def _from_json_safe(data: Any) -> Any:
    if isinstance(data, dict) and "__type__" in data:
        kind = data["__type__"]
        if kind == "tuple":
            return tuple(_from_json_safe(item) for item in data["data"])
        if kind == "set":
            return set(_from_json_safe(item) for item in data["data"])
        if kind == "frozenset":
            return frozenset(_from_json_safe(item) for item in data["data"])
        if kind == "bytes":
            return base64.b64decode(data["data"])
        if kind == "complex":
            return complex(data["real"], data["imag"])
        if kind == "dict_with_complex_keys":
            return {
                _from_json_safe(k): _from_json_safe(v) for k, v in data["data"]
            }
        if kind == "datetime":
            return datetime.fromisoformat(data["data"])
        if kind == "date":
            return date.fromisoformat(data["data"])
        if kind == "time":
            return time.fromisoformat(data["data"])
        if kind == "timedelta":
            return timedelta(seconds=data["total_seconds"])
        if kind == "Decimal":
            return Decimal(data["data"])
        if kind == "Path":
            return Path(data["data"])
        if kind == "dataclass":
            return {k: _from_json_safe(v) for k, v in data["data"].items()}
        raise _SerializationError("unknown serialized type %r" % kind)
    if isinstance(data, dict):
        return {k: _from_json_safe(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_from_json_safe(item) for item in data]
    return data


def _serialize_value(obj: Any) -> str:
    return "safe:" + json.dumps(_to_json_safe(obj))


def _deserialize_value(text: str) -> Any:
    if text.startswith("safe:"):
        return _from_json_safe(json.loads(text[5:]))
    if text.startswith("repr:"):
        # The guest could not serialize the value, so it sent its
        # repr. The host returns that string, never a fake object.
        return text[5:]
    raise _SerializationError("unknown serialized value format")


# The guest program. It is the same for every run: the receipt's
# code field is this harness, and the run's inputs (sealed into
# the receipt as well) carry the code action, the tool definition
# code, the variables and the flags. The harness reads inputs.json
# from its workdir, executes the action in one namespace, and
# writes runseal_result.json back, which the runner returns to the
# host as an output file. Stdout stays the action's own print
# output, untouched, so it can serve as the CodeOutput logs.
_HARNESS = r'''
import base64
import json
import traceback
import types


class FinalAnswerException(BaseException):
    """Raised by final_answer inside the guest; carries the
    serialized answer out of the action's namespace."""

    def __init__(self, value):
        self.value = value


class _SerializationError(Exception):
    pass


def _to_json_safe(obj):
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    if isinstance(obj, dict):
        if all(isinstance(k, str) for k in obj.keys()):
            return {k: _to_json_safe(v) for k, v in obj.items()}
        return {
            "__type__": "dict_with_complex_keys",
            "data": [[_to_json_safe(k), _to_json_safe(v)] for k, v in obj.items()],
        }
    if isinstance(obj, list):
        return [_to_json_safe(item) for item in obj]
    if isinstance(obj, tuple):
        return {"__type__": "tuple", "data": [_to_json_safe(item) for item in obj]}
    if isinstance(obj, (set, frozenset)):
        return {
            "__type__": "set" if isinstance(obj, set) else "frozenset",
            "data": [_to_json_safe(item) for item in obj],
        }
    if isinstance(obj, bytes):
        return {"__type__": "bytes", "data": base64.b64encode(obj).decode()}
    if isinstance(obj, complex):
        return {"__type__": "complex", "real": obj.real, "imag": obj.imag}
    import dataclasses
    from datetime import date, datetime, time, timedelta
    from decimal import Decimal
    from pathlib import Path

    if isinstance(obj, datetime):
        return {"__type__": "datetime", "data": obj.isoformat()}
    if isinstance(obj, date):
        return {"__type__": "date", "data": obj.isoformat()}
    if isinstance(obj, time):
        return {"__type__": "time", "data": obj.isoformat()}
    if isinstance(obj, timedelta):
        return {"__type__": "timedelta", "total_seconds": obj.total_seconds()}
    if isinstance(obj, Decimal):
        return {"__type__": "Decimal", "data": str(obj)}
    if isinstance(obj, Path):
        return {"__type__": "Path", "data": str(obj)}
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {
            "__type__": "dataclass",
            "class_name": type(obj).__name__,
            "module": type(obj).__module__,
            "data": {
                f.name: _to_json_safe(getattr(obj, f.name))
                for f in dataclasses.fields(obj)
            },
        }
    raise _SerializationError(
        "cannot safely serialize object of type %s" % type(obj).__name__
    )


def _from_json_safe(data):
    if isinstance(data, dict) and "__type__" in data:
        kind = data["__type__"]
        if kind == "tuple":
            return tuple(_from_json_safe(item) for item in data["data"])
        if kind == "set":
            return set(_from_json_safe(item) for item in data["data"])
        if kind == "frozenset":
            return frozenset(_from_json_safe(item) for item in data["data"])
        if kind == "bytes":
            return base64.b64decode(data["data"])
        if kind == "complex":
            return complex(data["real"], data["imag"])
        if kind == "dict_with_complex_keys":
            return {_from_json_safe(k): _from_json_safe(v) for k, v in data["data"]}
        from datetime import date, datetime, time, timedelta
        from decimal import Decimal
        from pathlib import Path

        if kind == "datetime":
            return datetime.fromisoformat(data["data"])
        if kind == "date":
            return date.fromisoformat(data["data"])
        if kind == "time":
            return time.fromisoformat(data["data"])
        if kind == "timedelta":
            return timedelta(seconds=data["total_seconds"])
        if kind == "Decimal":
            return Decimal(data["data"])
        if kind == "Path":
            return Path(data["data"])
        if kind == "dataclass":
            return {k: _from_json_safe(v) for k, v in data["data"].items()}
        raise _SerializationError("unknown serialized type %r" % kind)
    if isinstance(data, dict):
        return {k: _from_json_safe(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_from_json_safe(item) for item in data]
    return data


def _serialize(obj):
    return "safe:" + json.dumps(_to_json_safe(obj))


def _serialize_output(obj):
    try:
        return _serialize(obj)
    except Exception:
        return "repr:" + repr(obj)[:10000]


def _deserialize(text):
    if text.startswith("safe:"):
        return _from_json_safe(json.loads(text[5:]))
    raise _SerializationError("unknown serialized value format")


def _final_answer(*args, **kwargs):
    value = args[0] if args else kwargs.get("answer")
    raise FinalAnswerException(_serialize_output(value))


def _main():
    with open("inputs.json", encoding="utf-8") as f:
        inputs = json.load(f)
    tool_names = list(inputs.get("tool_names") or [])
    ns = {"__name__": "__main__"}
    result = None
    tool_code = inputs.get("tool_code") or ""
    if tool_code:
        try:
            exec(compile(tool_code, "<runseal tool definitions>", "exec"), ns)
        except BaseException as e:
            result = {
                "status": "error",
                "phase": "tools",
                "error_type": type(e).__name__,
                "error": str(e),
                "traceback": traceback.format_exc(),
            }
    if result is None:
        for key, text in (inputs.get("variables") or {}).items():
            ns[key] = _deserialize(text)
        if inputs.get("has_final_answer"):
            ns["final_answer"] = _final_answer
        try:
            exec(
                compile(inputs["code_action"], "<smolagents code action>", "exec"),
                ns,
            )
            result = {
                "status": "ok",
                "is_final_answer": False,
                "has_output": bool(inputs.get("has_last_expression")),
                "output": (
                    _serialize_output(ns.get("__runseal_last__"))
                    if inputs.get("has_last_expression")
                    else None
                ),
            }
        except FinalAnswerException as e:
            result = {
                "status": "ok",
                "is_final_answer": True,
                "has_output": True,
                "output": e.value,
            }
        except BaseException as e:
            result = {
                "status": "error",
                "phase": "code",
                "error_type": type(e).__name__,
                "error": str(e),
                "traceback": traceback.format_exc(),
            }
    state = {}
    for key, value in list(ns.items()):
        if key.startswith("__") or key == "final_answer" or key in tool_names:
            continue
        if isinstance(value, (types.ModuleType, types.FunctionType, type)):
            continue
        try:
            state[key] = _serialize(value)
        except Exception:
            continue
    result["state"] = state
    payload = json.dumps(result)
    if len(payload) > 200000:
        result["state"] = {}
        result["state_truncated"] = True
        payload = json.dumps(result)
    if len(payload) > 240000 and result.get("has_output"):
        result["output"] = "repr:" + (
            result["output"] or ""
        )[:10000]
        result["output_truncated"] = True
        payload = json.dumps(result)
    with open("runseal_result.json", "w", encoding="utf-8") as f:
        f.write(payload)


_main()
'''


class RunsealPythonExecutor(PythonExecutor):
    """Execute smolagents code actions as sealed Runseal runs.

    Each call is one Runseal run and mints one receipt, in order.
    The returned `CodeOutput` follows the local executor's shape:
    `output` is the value of the action's last expression (or the
    final answer), `logs` is everything the action printed, and
    `is_final_answer` is set when the action called
    `final_answer(...)`. A failing action still seals a receipt
    and then raises `InterpreterError`, the local executor's own
    error type, so CodeAgent reports it the usual way.

    Receipts accumulate on `receipts` for the life of the
    executor; with `receipts_dir` set, each is also written there
    as JSON, one file per receipt id.
    """

    def __init__(
        self,
        additional_authorized_imports: list[str] | None = None,
        timeout: int = 60,
        receipts_dir: str | None = None,
        max_print_outputs_length: int | None = None,
    ) -> None:
        self.additional_authorized_imports = list(
            additional_authorized_imports or []
        )
        self.authorized_imports = sorted(
            set(BASE_BUILTIN_MODULES) | set(self.additional_authorized_imports)
        )
        self._timeout = timeout
        self._receipts_dir = receipts_dir
        self.max_print_outputs_length = (
            max_print_outputs_length
            if max_print_outputs_length is not None
            else DEFAULT_MAX_LEN_OUTPUT
        )
        self._tools: dict[str, Tool] = {}
        self._tool_code = ""
        self._tool_names: list[str] = []
        # final_answer is available until send_tools says the
        # agent has no such tool.
        self._has_final_answer = True
        self._variables: dict[str, Any] = {}
        self._carried_state: dict[str, Any] = {}
        # smolagents parity: CodeAgent reads
        # state["_print_outputs"] off the executor when a call
        # raises. `state` mirrors the carried variables plus that.
        self.state: dict[str, Any] = {}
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

    def send_variables(self, variables: dict[str, Any]) -> None:
        """Carry variables into every following sealed run.

        Nothing is executed. Values must be JSON safe: anything
        else is refused here, plainly, rather than dropped.
        """
        for name, value in variables.items():
            try:
                _serialize_value(value)
            except Exception as e:
                raise InterpreterError(
                    "runseal executor: variable %r cannot be carried "
                    "into a sealed run (%s). Only JSON safe values "
                    "cross into the guest; functions, classes and "
                    "live objects do not." % (name, e)
                ) from e
            self._variables[name] = value

    def send_tools(self, tools: dict[str, Tool]) -> None:
        """Register the agent's tools for the following runs.

        Nothing is executed. The tool definitions are rebuilt
        from source (smolagents' `get_tools_definition_code`,
        the remote executors' route) and folded into each sealed
        run, so a tool runs inside the guest, as part of the
        sealed action, or not at all. A tool whose code needs
        packages beyond the guest's standard library fails inside
        the run, plainly. Managed agents are not Tools and are
        refused here, plainly.
        """
        for name, tool in tools.items():
            if not isinstance(tool, Tool):
                raise InterpreterError(
                    "runseal executor: %r is not a smolagents Tool "
                    "(got %s). Managed agents cannot run inside a "
                    "sealed run and are not supported by this "
                    "executor." % (name, type(tool).__name__)
                )
        self._tools = dict(tools)
        self._tool_names = list(tools.keys())
        self._has_final_answer = "final_answer" in tools
        definitions = {
            name: tool
            for name, tool in tools.items()
            if name != "final_answer"
        }
        self._tool_code = (
            get_tools_definition_code(definitions) if definitions else ""
        )

    def __call__(self, code_action: str) -> CodeOutput:
        transformed, has_last = self._prepare(code_action)
        variables = dict(self._carried_state)
        variables.update(self._variables)
        inputs = {
            "code_action": transformed,
            "tool_code": self._tool_code,
            "tool_names": self._tool_names,
            "has_final_answer": self._has_final_answer,
            "has_last_expression": has_last,
            "variables": {
                name: _serialize_value(value)
                for name, value in variables.items()
            },
        }
        sandbox = Sandbox.create(timeout=self._timeout)
        execution = sandbox.run_code(_HARNESS, language="python", inputs=inputs)
        receipt = execution.receipt
        self._receipts.append(receipt)
        if self._receipts_dir:
            os.makedirs(self._receipts_dir, exist_ok=True)
            path = os.path.join(
                self._receipts_dir, "%s.json" % receipt["id"]
            )
            with open(path, "w", encoding="utf-8") as f:
                json.dump(receipt, f, indent=2, sort_keys=True)
        run = execution.run
        logs = truncate_content(
            run["stdout"], max_length=self.max_print_outputs_length
        )
        if execution.outcome.get("kind") == "no_verdict":
            self.state = {"_print_outputs": logs}
            raise InterpreterError(
                "runseal executor: the sealed run produced NO "
                "VERDICT (%s). The receipt was still minted and "
                "states the failure." % (execution.error,)
            )
        result_file = execution.outputs.get("runseal_result.json")
        if result_file is None or result_file.text is None:
            self.state = {"_print_outputs": logs}
            raise InterpreterError(
                "runseal executor: the guest returned no result "
                "(exit code %s, timed out: %s), so the action's "
                "outcome is unknown. Its receipt was still minted. "
                "Logs:\n%s\nStderr:\n%s"
                % (run["exit_code"], run["timed_out"], logs, run["stderr"])
            )
        result = json.loads(result_file.text)
        carried = {}
        for name, text in (result.get("state") or {}).items():
            try:
                carried[name] = _deserialize_value(text)
            except Exception:
                continue
        self._carried_state = carried
        self.state = dict(carried)
        self.state["_print_outputs"] = logs
        if result.get("state_truncated"):
            logs += (
                "\nrunseal executor: the variables set by this "
                "action were too large to carry into the next run "
                "and were not carried."
            )
            self.state["_print_outputs"] = logs
        if result["status"] == "error":
            phase = result.get("phase")
            prefix = (
                "the tool definitions failed inside the sealed run"
                if phase == "tools"
                else "code execution failed inside the sealed run"
            )
            raise InterpreterError(
                "runseal executor: %s due to: %s: %s\n%s"
                % (
                    prefix,
                    result.get("error_type"),
                    result.get("error"),
                    result.get("traceback") or "",
                )
            )
        output = None
        if result.get("has_output"):
            output = _deserialize_value(result["output"])
        return CodeOutput(
            output=output,
            logs=logs,
            is_final_answer=bool(result["is_final_answer"]),
        )

    def _prepare(self, code_action: str) -> tuple[str, bool]:
        """Parse, import-check and rewrite a code action.

        Mirrors LocalPythonExecutor: a syntax error and an
        unauthorized import are refused before anything runs
        (no run, no receipt). The rewrite turns a trailing
        expression statement into an assignment so the harness
        can return its value as the CodeOutput output, the local
        executor's semantics.
        """
        try:
            tree = ast.parse(code_action)
        except SyntaxError as e:
            raise InterpreterError(
                "Code parsing failed on line %s due to: %s: %s\n%s"
                % (e.lineno, type(e).__name__, e, e.text or "")
            ) from e
        if "*" not in self.authorized_imports:
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        raise InterpreterError(
                            "runseal executor: relative imports are "
                            "not supported inside a sealed run."
                        )
                    if node.module:
                        names = [node.module]
                for name in names:
                    top = name.split(".")[0]
                    if (
                        top not in self.authorized_imports
                        and name not in self.authorized_imports
                    ):
                        raise InterpreterError(
                            "Import of %s is not allowed. Authorized "
                            "imports are: %s. Pass the module in "
                            "additional_authorized_imports to allow "
                            "it; note the guest provides the CPython "
                            "standard library only."
                            % (name, str(self.authorized_imports))
                        )
        has_last = False
        if tree.body and isinstance(tree.body[-1], ast.Expr):
            last = tree.body[-1]
            tree.body[-1] = ast.copy_location(
                ast.Assign(
                    targets=[
                        ast.Name(id="__runseal_last__", ctx=ast.Store())
                    ],
                    value=last.value,
                ),
                last,
            )
            ast.fix_missing_locations(tree)
            has_last = True
        return ast.unparse(tree), has_last

    def cleanup(self) -> None:
        """No persistent sandbox to clean up; each call is a run."""
