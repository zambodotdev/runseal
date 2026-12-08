"""Runseal sandbox integration for LangChain Deep Agents.

Exports the Deep Agents sandbox backend. The Deep Agents Code
lifecycle provider lives in langchain_runseal.provider and is
registered under the `deepagents_code.sandbox_providers` entry
point group; it is not imported here because it depends on the
Deep Agents Code package, which plain Deep Agents users may not
have installed.
"""
from langchain_runseal._version import __version__ as _package_version
from langchain_runseal.sandbox import RunsealSandbox

__all__ = ["RunsealSandbox"]
