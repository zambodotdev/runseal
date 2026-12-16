"""google-adk-runseal: a Google ADK code tool that seals every run.

`RunsealCodeTool` wraps code execution as a Google ADK
`FunctionTool`: hand its `tool` to any ADK agent and every
program the agent runs executes in the Runseal sandbox and comes
back with a verifiable AER-1 receipt for the run.
`create_runseal_tool` returns the bare `FunctionTool`, and the
module-level `run_code` seals one run with no agent involved.
"""
from ._version import __version__
from .tool import RunsealCodeTool, create_runseal_tool, run_code

__all__ = [
    "RunsealCodeTool",
    "create_runseal_tool",
    "run_code",
    "__version__",
]
