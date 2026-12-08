"""Entry point target for the `inspect_ai` entry point group.

Inspect loads this module at startup (entry_points(group=
"inspect_ai") -> ep.load()). Importing the environment module here
runs its @sandboxenv registration, which is what makes the
`runseal` sandbox type available to tasks.
"""
from .environment import RunsealSandboxEnvironment

__all__ = ["RunsealSandboxEnvironment"]
