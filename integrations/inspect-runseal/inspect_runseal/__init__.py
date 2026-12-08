"""Runseal sandbox provider for Inspect AI.

Registers the `runseal` sandbox type with Inspect: every tool
command in the sample runs as a sealed Runseal run and produces a
verifiable AER-1 receipt.
"""
from .environment import RunsealSandboxConfig, RunsealSandboxEnvironment

__all__ = ["RunsealSandboxConfig", "RunsealSandboxEnvironment"]
