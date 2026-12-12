"""Runseal environment provider for Harbor.

    from harbor_runseal import RunsealEnvironment

Harbor selects the environment by import path
("harbor_runseal:RunsealEnvironment"); importing this package in
application code is only needed to reference the options type.
"""
from .environment import RunsealEnvironment, RunsealEnvironmentOptions

__all__ = ["RunsealEnvironment", "RunsealEnvironmentOptions"]
