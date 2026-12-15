"""dspy-runseal: a DSPy code interpreter that seals every run.

`RunsealPythonInterpreter` is a drop-in for
`dspy.PythonInterpreter`: hand it to any DSPy module that takes
an interpreter and every program it executes runs in the Runseal
sandbox and comes back with a verifiable AER-1 receipt for the
run. `create_tool` exposes the same sealing as a `dspy.Tool` for
ReAct-style agents.
"""
from ._version import __version__
from .interpreter import RunsealPythonInterpreter, create_tool, run_code

__all__ = [
    "RunsealPythonInterpreter",
    "run_code",
    "create_tool",
    "__version__",
]
