"""llamaindex-runseal: a LlamaIndex tool that seals every code run.

`RunsealCodeTool` is a standard LlamaIndex `BaseTool`: hand it to
any agent the way you hand it any other tool. Every call runs the
code in the Runseal sandbox and returns the output together with
a verifiable AER-1 receipt for the run and its offline
verification verdict.
"""
from ._version import __version__
from .tool import RunsealCodeInput, RunsealCodeTool, create_runseal_tool

__all__ = [
    "RunsealCodeTool",
    "RunsealCodeInput",
    "create_runseal_tool",
    "__version__",
]
