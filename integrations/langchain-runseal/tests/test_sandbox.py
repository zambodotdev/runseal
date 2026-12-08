"""Tests for the Runseal Deep Agents sandbox backend and the
Deep Agents Code lifecycle provider.

Every execute() in these tests is a real sealed Runseal run on this
machine, and the receipts are checked with Runseal's own offline
verifier.
"""
import pytest

from langchain_runseal import RunsealSandbox
from runseal import verify_receipt


def test_execute_is_a_sealed_run_with_a_verifiable_receipt(tmp_path):
    sbx = RunsealSandbox(base_dir=str(tmp_path))
    result = sbx.execute("echo hello && echo $((6 * 7))")
    assert result.exit_code == 0
    assert "hello" in result.output
    assert "42" in result.output
    assert len(sbx.receipts) == 1
    ok, reasons = verify_receipt(sbx.receipts[0])
    assert ok, reasons


def test_workspace_state_and_file_round_trip(tmp_path):
    sbx = RunsealSandbox(base_dir=str(tmp_path))

    up = sbx.upload_files([("/work/data.txt", b"sealed data\n")])
    assert up[0].error is None

    result = sbx.execute("cat data.txt && echo more >> data.txt")
    assert result.exit_code == 0
    assert "sealed data" in result.output

    down = sbx.download_files(["/work/data.txt"])
    assert down[0].error is None
    assert down[0].content == b"sealed data\nmore\n"

    missing = sbx.download_files(["/work/nope.txt"])
    assert missing[0].error == "file_not_found"

    # The BaseSandbox helpers (ls, read, write) ride on execute()
    # and upload/download, so they work against the sealed
    # workspace too.
    written = sbx.write("/work/notes.txt", "line one\nline two\n")
    assert written.error is None
    read = sbx.read("/work/notes.txt")
    assert read.error is None
    # BaseSandbox.read rejoins lines, dropping the trailing newline;
    # that normalization is the framework's, not the backend's.
    assert read.file_data["content"] == "line one\nline two"
    listing = sbx.ls("/work")
    assert listing.error is None
    names = {entry["path"] for entry in listing.entries}
    assert any(name.endswith("data.txt") for name in names)
    assert any(name.endswith("notes.txt") for name in names)

    assert len(sbx.receipts) >= 3
    for receipt in sbx.receipts:
        ok, reasons = verify_receipt(receipt)
        assert ok, reasons


def test_provider_lifecycle(tmp_path, monkeypatch):
    pytest.importorskip("deepagents_code")
    import tempfile

    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))

    from importlib.metadata import entry_points

    from deepagents_code.integrations.sandbox_provider import SandboxNotFoundError
    from langchain_runseal.provider import RunsealProvider

    eps = entry_points(group="deepagents_code.sandbox_providers")
    assert "runseal" in {ep.name for ep in eps}

    provider = RunsealProvider()
    assert provider.metadata.name == "runseal"
    assert provider.metadata.working_dir == "/work"
    assert provider.metadata.supports_sandbox_id is True
    assert provider.metadata.supports_snapshot_name is False

    sbx = provider.get_or_create()
    sbx.execute("echo persisted > kept.txt")
    sandbox_id = sbx.id

    reattached = provider.get_or_create(sandbox_id=sandbox_id)
    result = reattached.execute("cat kept.txt")
    assert "persisted" in result.output

    with pytest.raises(SandboxNotFoundError):
        provider.get_or_create(sandbox_id="runseal-does-not-exist")

    provider.delete(sandbox_id=sandbox_id)
    with pytest.raises(SandboxNotFoundError):
        provider.delete(sandbox_id=sandbox_id)
