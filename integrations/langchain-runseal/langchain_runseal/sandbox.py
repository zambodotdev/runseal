"""Runseal sandbox backend for LangChain Deep Agents.

A RunsealSandbox is a staged workspace on the host. Every execute()
is one sealed Runseal run: the command and the workspace state
going in are bound into a verifiable AER-1 receipt, the command
runs in the Runseal guest (PID, mount and network namespaces,
egress deny-all), and the files it produces are synced back to the
workspace and bound into the same receipt. File uploads and
downloads move files in and out of the staged workspace; they are
bound into the next command's receipt rather than producing
receipts of their own.

The receipts are the evidence. `sandbox.receipts` holds every
receipt the sandbox has produced; each verifies offline with
`runseal verify` or `runseal.verify_receipt`, and each is also
written as JSON under the sandbox's receipts directory.
"""
from __future__ import annotations

import os
import shutil
import tempfile
import uuid

from deepagents.backends.protocol import (
    ExecuteResponse,
    FileDownloadResponse,
    FileUploadResponse,
)
from deepagents.backends.sandbox import BaseSandbox

from ._workspace import SealedWorkspace

DEFAULT_WORKDIR = "/work"
DEFAULT_TIMEOUT = 300


def sandbox_base_dir(base_dir: str | None = None) -> str:
    """Root directory holding every Runseal sandbox workspace."""
    return base_dir or os.path.join(tempfile.gettempdir(), "langchain-runseal")


def sandbox_exists(sandbox_id: str, base_dir: str | None = None) -> bool:
    return os.path.isdir(os.path.join(sandbox_base_dir(base_dir), sandbox_id))


def _combine_output(stdout: str | None, stderr: str | None) -> str:
    output = stdout or ""
    if stderr:
        output += "\n" + stderr if output else stderr
    return output


class RunsealSandbox(BaseSandbox):
    """Deep Agents sandbox backend whose commands are sealed runs."""

    def __init__(
        self,
        *,
        sandbox_id: str | None = None,
        workdir: str = DEFAULT_WORKDIR,
        timeout: int = DEFAULT_TIMEOUT,
        base_dir: str | None = None,
    ) -> None:
        """Create or reattach to a Runseal sandbox workspace.

        Args:
            sandbox_id: Existing sandbox id to reattach to, or None
                to create a new one. Reattaching reopens the staged
                workspace, so files from earlier commands are still
                there.
            workdir: Working directory inside the sandbox for
                execute(). The staged workspace root IS this
                directory: files addressed under it ("/work/a.txt")
                are staged at the workspace root, which is where
                the guest sees them, and paths outside it are
                refused.
            timeout: Default command timeout in seconds.
            base_dir: Directory holding sandbox workspaces. Defaults
                to a "langchain-runseal" directory under the system
                temp dir.
        """
        self._id = sandbox_id or ("runseal-" + uuid.uuid4().hex[:12])
        self._base = os.path.join(sandbox_base_dir(base_dir), self._id)
        self._workspace = SealedWorkspace(
            os.path.join(self._base, "workspace"),
            receipts_dir=os.path.join(self._base, "receipts"),
            strip_prefix=workdir,
        )
        self._workdir = workdir
        self._timeout = timeout
        os.makedirs(self._workspace.resolve(workdir), exist_ok=True)

    @property
    def id(self) -> str:
        return self._id

    @property
    def receipts(self) -> list:
        """The receipts of every command this sandbox has run."""
        return self._workspace.receipts

    @property
    def receipts_dir(self) -> str:
        return os.path.join(self._base, "receipts")

    def execute(
        self, command: str, *, timeout: int | None = None
    ) -> ExecuteResponse:
        result = self._workspace.run(
            command,
            cwd=".",
            timeout=timeout or self._timeout,
        )
        return ExecuteResponse(
            output=_combine_output(result["stdout"], result["stderr"]),
            exit_code=result["exit_code"],
            truncated=result["truncated"],
        )

    def upload_files(
        self, files: list[tuple[str, bytes]]
    ) -> list[FileUploadResponse]:
        responses = []
        for path, content in files:
            try:
                self._workspace.write(path, content)
                responses.append(FileUploadResponse(path=path, error=None))
            except IsADirectoryError:
                responses.append(FileUploadResponse(path=path, error="is_directory"))
            except ValueError:
                responses.append(FileUploadResponse(path=path, error="invalid_path"))
            except PermissionError:
                responses.append(
                    FileUploadResponse(path=path, error="permission_denied")
                )
        return responses

    def download_files(self, paths: list[str]) -> list[FileDownloadResponse]:
        responses = []
        for path in paths:
            try:
                data = self._workspace.read(path)
                responses.append(
                    FileDownloadResponse(path=path, content=data, error=None)
                )
            except FileNotFoundError:
                responses.append(
                    FileDownloadResponse(path=path, content=None, error="file_not_found")
                )
            except IsADirectoryError:
                responses.append(
                    FileDownloadResponse(path=path, content=None, error="is_directory")
                )
            except ValueError:
                responses.append(
                    FileDownloadResponse(path=path, content=None, error="invalid_path")
                )
            except PermissionError:
                responses.append(
                    FileDownloadResponse(path=path, content=None, error="permission_denied")
                )
        return responses

    def close(self) -> None:
        """Remove the sandbox workspace and its receipts."""
        shutil.rmtree(self._base, ignore_errors=True)
