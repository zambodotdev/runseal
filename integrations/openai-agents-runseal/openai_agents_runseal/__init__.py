"""Runseal sandbox provider for the OpenAI Agents SDK.

    from agents import Runner
    from agents.run_config import RunConfig, SandboxRunConfig
    from agents.sandbox import SandboxAgent
    from openai_agents_runseal import RunsealSandboxClient

    client = RunsealSandboxClient()
    result = await Runner.run(
        SandboxAgent(name="worker", instructions="..."),
        "...",
        run_config=RunConfig(sandbox=SandboxRunConfig(client=client)),
    )

Every command the SDK executes in the session is one sealed Runseal
run with a verifiable receipt (an AER-1 receipt, signed host-side
with Ed25519); when the session stops, its receipts are collected
into an offline-verifiable evidence pack under the client's
receipts directory.
"""
from .provider import (
    RunsealSandboxClient,
    RunsealSandboxClientOptions,
    RunsealSandboxSession,
    RunsealSandboxSessionState,
)

__all__ = [
    "RunsealSandboxClient",
    "RunsealSandboxClientOptions",
    "RunsealSandboxSession",
    "RunsealSandboxSessionState",
]
__version__ = "0.1.10"
