"""Inspect AI sandbox provider for Runseal.

Installing this package registers the sandbox type `runseal` with
Inspect. A task that names it gets, per sample, a staged workspace
in which every tool command executes as a sealed Runseal run: the
command and the workspace state going in are bound into a
verifiable AER-1 receipt, the command runs in the Runseal guest
(PID, mount and network namespaces, egress deny-all), and the files
it produces are synced back to the workspace and bound into the
same receipt.

    from inspect_ai import Task, task
    from inspect_ai.dataset import Sample
    from inspect_ai.solver import use_tools
    from inspect_ai.tool import bash

    @task
    def my_eval():
        return Task(
            dataset=[Sample(input="...")],
            solver=use_tools(bash()),
            sandbox="runseal",
        )

Configuration is a RunsealSandboxConfig (or a JSON file with the
same fields):

    sandbox=("runseal", "runseal.json")

    from inspect_ai.util import SandboxEnvironmentSpec
    from inspect_runseal import RunsealSandboxConfig
    sandbox = SandboxEnvironmentSpec(
        "runseal", RunsealSandboxConfig(timeout=600, receipts_dir="receipts")
    )

Limitations, stated plainly: the sandbox filesystem is the staged
workspace (absolute paths resolve against its root); file reads
and writes update the staged workspace and are bound into the next
command's receipt rather than producing receipts of their own; and
there is one execution user, so an explicit `user` argument raises
SandboxUserUnsupportedError instead of being silently ignored.
"""
import os
import shlex
import shutil
import tempfile
from typing import Any, Union

import anyio
from inspect_ai.util import ExecResult, SandboxEnvironment
from inspect_ai.util._sandbox.environment import (
    SandboxEnvironmentConfigType,
    SandboxUserUnsupportedError,
)
from inspect_ai.util._sandbox.registry import sandboxenv
from pydantic import BaseModel, ConfigDict

from ._workspace import SealedWorkspace


class RunsealSandboxConfig(BaseModel):
    """Configuration for the Runseal sandbox provider."""

    model_config = ConfigDict(frozen=True)

    timeout: int = 300
    """Default timeout, in seconds, for each command execution."""

    receipts_dir: str | None = None
    """Directory that receives one JSON file per receipt, named by
    receipt id. Kept after the eval. When unset, receipts are
    written next to the sample workspace and removed with it."""

    cleanup: bool = True
    """Remove the sample workspace at sample cleanup. Receipts in
    an explicit receipts_dir are never removed."""


def _coerce_config(
    config: SandboxEnvironmentConfigType | None,
) -> RunsealSandboxConfig:
    if config is None:
        return RunsealSandboxConfig()
    if isinstance(config, RunsealSandboxConfig):
        return config
    if isinstance(config, dict):
        return RunsealSandboxConfig(**config)
    if isinstance(config, str):
        import json

        with open(config) as f:
            return RunsealSandboxConfig(**json.load(f))
    return RunsealSandboxConfig()


@sandboxenv(name="runseal")
class RunsealSandboxEnvironment(SandboxEnvironment):
    """Sandbox environment whose commands are sealed Runseal runs."""

    def __init__(self, config: RunsealSandboxConfig | None = None) -> None:
        super().__init__()
        self._config = config or RunsealSandboxConfig()
        self._base = tempfile.mkdtemp(prefix="inspect-runseal-")
        receipts_dir = self._config.receipts_dir or os.path.join(
            self._base, "receipts"
        )
        self._workspace = SealedWorkspace(
            os.path.join(self._base, "workspace"), receipts_dir=receipts_dir
        )

    @property
    def receipts(self) -> list:
        """The receipts of every command this sample has run."""
        return self._workspace.receipts

    @property
    def workspace_root(self) -> str:
        return self._workspace.root

    @classmethod
    async def sample_init(
        cls,
        task_name: str,
        config: SandboxEnvironmentConfigType | None,
        metadata: dict[str, str],
    ) -> dict[str, SandboxEnvironment]:
        return {"default": RunsealSandboxEnvironment(_coerce_config(config))}

    @classmethod
    async def sample_cleanup(
        cls,
        task_name: str,
        config: SandboxEnvironmentConfigType | None,
        environments: dict[str, SandboxEnvironment],
        interrupted: bool,
    ) -> None:
        coerced = _coerce_config(config)
        for environment in environments.values():
            env = environment.as_type(RunsealSandboxEnvironment)
            if coerced.cleanup:
                shutil.rmtree(env._base, ignore_errors=True)

    @classmethod
    def config_deserialize(cls, config: dict[str, Any]) -> BaseModel:
        return RunsealSandboxConfig(**config)

    async def exec(
        self,
        cmd: list[str],
        input: str | bytes | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        timeout: int | None = None,
        timeout_retry: bool = True,
        concurrency: bool = True,
    ) -> ExecResult[str]:
        if user is not None:
            raise SandboxUserUnsupportedError("runseal", "exec")
        if isinstance(input, str):
            stdin = input.encode()
        else:
            stdin = input
        result = await anyio.to_thread.run_sync(
            lambda: self._workspace.run(
                shlex.join(cmd),
                cwd=cwd or ".",
                env=env,
                stdin=stdin,
                timeout=timeout or self._config.timeout,
            )
        )
        return ExecResult(
            success=result["exit_code"] == 0,
            returncode=result["exit_code"],
            stdout=result["stdout"],
            stderr=result["stderr"],
        )

    async def write_file(
        self, file: str, contents: Union[str, bytes], *, user: str | None = None
    ) -> None:
        if user is not None:
            raise SandboxUserUnsupportedError("runseal", "write_file")
        data = contents.encode() if isinstance(contents, str) else contents
        await anyio.to_thread.run_sync(lambda: self._workspace.write(file, data))

    async def read_file(
        self, file: str, text: bool = True, *, user: str | None = None
    ) -> Union[str, bytes]:
        if user is not None:
            raise SandboxUserUnsupportedError("runseal", "read_file")
        data = await anyio.to_thread.run_sync(lambda: self._workspace.read(file))
        return data.decode() if text else data
