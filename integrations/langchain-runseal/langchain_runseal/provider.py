"""Runseal sandbox lifecycle provider for Deep Agents Code.

Installing langchain-runseal registers the `runseal` provider
under the `deepagents_code.sandbox_providers` entry point group,
so `dcode --sandbox runseal` works with no config. Runseal
sandboxes are local staged workspaces: there is no account, no API
key and no sandbox lifetime to manage. Creating is making the
workspace, deleting is removing it, and reattaching by id reopens
the workspace with its files intact.
"""
from __future__ import annotations

import os
import shutil
from typing import NoReturn

from deepagents_code.integrations.sandbox_provider import (
    SandboxInstallHint,
    SandboxNotFoundError,
    SandboxProvider,
    SandboxProviderMetadata,
)

from .sandbox import (
    DEFAULT_TIMEOUT,
    DEFAULT_WORKDIR,
    RunsealSandbox,
    sandbox_base_dir,
    sandbox_exists,
)


def _raise_unsupported_kwargs(kwargs: dict[str, object]) -> NoReturn:
    names = ", ".join(sorted(kwargs))
    msg = f"Received unsupported arguments: {names}"
    raise TypeError(msg)


class RunsealProvider(SandboxProvider):
    """Manage Runseal sandboxes for Deep Agents Code."""

    _metadata = SandboxProviderMetadata(
        name="runseal",
        working_dir=DEFAULT_WORKDIR,
        install=SandboxInstallHint(kind="package", name="langchain-runseal"),
        supports_sandbox_id=True,
        supports_snapshot_name=False,
        backend_module="langchain_runseal",
    )

    @property
    def metadata(self) -> SandboxProviderMetadata:
        """Return metadata used by Deep Agents Code provider discovery."""
        return self._metadata

    def get_or_create(
        self,
        *,
        sandbox_id: str | None = None,
        timeout: int | str | None = None,
        workdir: str = DEFAULT_WORKDIR,
        command_timeout: int | str | None = None,
        **kwargs: object,
    ) -> RunsealSandbox:
        """Get or create a Runseal sandbox backend.

        Args:
            sandbox_id: Existing sandbox id to reattach to, or None
                to create a new sandbox. Reattaching reopens the
                staged workspace with its files intact.
            timeout: Accepted for interface compatibility and
                ignored: a local workspace has no lifetime.
            workdir: Working directory used by command execution.
            command_timeout: Default command timeout in seconds.
            **kwargs: Unsupported provider options.

        Returns:
            Runseal sandbox backend.

        Raises:
            SandboxNotFoundError: If `sandbox_id` does not exist.
            TypeError: If unsupported provider options are passed.
        """
        if kwargs:
            _raise_unsupported_kwargs(kwargs)
        if sandbox_id is not None and not sandbox_exists(sandbox_id):
            raise SandboxNotFoundError(sandbox_id)
        resolved_timeout = (
            int(command_timeout) if command_timeout is not None else DEFAULT_TIMEOUT
        )
        return RunsealSandbox(
            sandbox_id=sandbox_id,
            workdir=workdir,
            timeout=resolved_timeout,
        )

    def delete(self, *, sandbox_id: str, **kwargs: object) -> None:
        """Remove a Runseal sandbox workspace and its receipts.

        Raises:
            SandboxNotFoundError: If `sandbox_id` does not exist.
            TypeError: If unsupported provider options are passed.
        """
        if kwargs:
            _raise_unsupported_kwargs(kwargs)
        if not sandbox_exists(sandbox_id):
            raise SandboxNotFoundError(sandbox_id)
        shutil.rmtree(os.path.join(sandbox_base_dir(), sandbox_id))
