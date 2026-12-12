"""autogen-runseal: an AutoGen code executor that seals runs.

`RunsealCodeExecutor` implements AutoGen's `CodeExecutor`
protocol: pass it to a `CodeExecutorAgent` (or any component
that takes a code executor) and every code block the agent
executes becomes a sealed Runseal run with a verifiable AER-1
receipt, kept on the executor in run order.
"""
from ._version import __version__
from .executor import RunsealCodeExecutor

__all__ = ["RunsealCodeExecutor", "__version__"]
