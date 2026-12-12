"""smolagents-runseal: a smolagents executor that seals runs.

`RunsealPythonExecutor` implements smolagents' `PythonExecutor`
protocol: pass it to a `CodeAgent` as `executor=` and every code
action the agent executes becomes a sealed Runseal run with a
verifiable AER-1 receipt, kept on the executor in run order.
"""
from ._version import __version__
from .executor import RunsealPythonExecutor

__all__ = ["RunsealPythonExecutor", "__version__"]
