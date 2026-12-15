"""The `RunsealWorkspace` capability: give agent runs a workspace
whose every command is a sealed Runseal run.

    from pydantic_ai import Agent
    from pydantic_ai_runseal import RunsealWorkspace

    agent = Agent(
        'anthropic:claude-opus-5-5',
        capabilities=[RunsealWorkspace('~/project')],
    )

The capability serves refs of provider "runseal" and declines every
other provider's ref, so a ref in message history can never point it
at another provider's environment.
"""
from __future__ import annotations

import os
import tempfile
import uuid
from collections.abc import Mapping
from dataclasses import KW_ONLY, dataclass, field
from pathlib import Path

from pydantic_ai._run_context import AgentDepsT, RunContext
from pydantic_ai.capabilities.abstract import AbstractCapability
from pydantic_ai.workspaces import ReadOnlyWorkspace, Workspace, WorkspaceBackend, WorkspaceRef

from pydantic_ai_runseal.backend import PROVIDER, RunsealWorkspaceBackend

__all__ = ("RunsealWorkspace",)


@dataclass
class RunsealWorkspace(AbstractCapability[AgentDepsT]):
    """Gives runs a Runseal workspace: commands execute inside the
    Runseal guest as sealed runs, each producing a verifiable AER-1
    receipt, instead of running as plain host subprocesses.

    Args:
        base_dir: The staged workspace directory. A leading "~" is
            expanded to the home directory. When omitted, a
            fresh directory under the system temp dir is chosen for
            this capability instance.
        receipts_dir: Directory that receives one JSON file per
            receipt, named by receipt id.
        timeout: Default per-command timeout in seconds.
        read_only: Whether to wrap the workspace in the framework's
            `ReadOnlyWorkspace`, refusing commands and file changes.
        env: Environment variables for every command.
    """

    base_dir: str | Path | None = None
    """The staged workspace directory; chosen under the temp dir when omitted."""

    _: KW_ONLY

    receipts_dir: str | Path | None = None
    """Directory that receives one JSON file per receipt, named by receipt id."""

    timeout: float = 300
    """Default per-command timeout in seconds."""

    read_only: bool = False
    """Whether to wrap the workspace in a `ReadOnlyWorkspace`. """

    env: Mapping[str, str] | None = None
    """Environment variables for every command."""

    id: str | None = "runseal_workspace"
    """Fixed, so a later `RunsealWorkspace` replaces an earlier one whole."""

    _root: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if self.base_dir is not None:
            self._root = os.path.abspath(
                os.path.expanduser(os.fspath(self.base_dir))
            )
        else:
            self._root = os.path.join(
                tempfile.gettempdir(), "runseal-pydantic-ai", uuid.uuid4().hex
            )

    def get_workspace(
        self, ctx: RunContext[AgentDepsT], *, ref: WorkspaceRef | None
    ) -> WorkspaceBackend | None:
        if ref is not None and ref.provider != PROVIDER:
            # A ref from another provider never lands on this backend.
            return None
        backend = RunsealWorkspaceBackend(
            self._root,
            ref=ref,
            receipts_dir=self.receipts_dir,
            timeout=self.timeout,
            env=self.env,
        )
        if self.read_only:
            return ReadOnlyWorkspace(Workspace(backend))
        return backend
