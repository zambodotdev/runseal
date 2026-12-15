"""haystack-runseal: a Haystack component that seals every code run.

`RunsealCodeRunner` is a standard Haystack component: drop it
into any pipeline, or wrap it with `create_runseal_tool` and
hand it to an agent. Every run executes in the Runseal sandbox
and the component's outputs carry a verifiable AER-1 receipt for
the run and its offline verification verdict.
"""
from ._version import __version__
from .component import RunsealCodeRunner, create_runseal_tool

__all__ = [
    "RunsealCodeRunner",
    "create_runseal_tool",
    "__version__",
]
