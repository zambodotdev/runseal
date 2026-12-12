"""Runseal workspace integration for Pydantic AI.

Exports the workspace backend (for direct use, including
`agent.run(..., workspace=...)`) and the `RunsealWorkspace`
capability that supplies it to runs.
"""
from pydantic_ai_runseal._version import __version__ as _package_version
from pydantic_ai_runseal.backend import RunsealWorkspaceBackend
from pydantic_ai_runseal.capability import RunsealWorkspace

__all__ = ["RunsealWorkspace", "RunsealWorkspaceBackend"]
