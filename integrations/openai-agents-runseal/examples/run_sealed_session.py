"""Run one Agents SDK sandbox session through the Runseal provider
without any model: create a session, exec through the SDK's public
session API, and verify the evidence pack the session leaves behind.

    pip install openai-agents-runseal
    python run_sealed_session.py [receipts-dir]

No OpenAI API key is needed: this drives the sandbox session
directly. For the full Runner path with a model, pass the same
client through SandboxRunConfig as the README shows.
"""
import asyncio
import io
import json
import sys

from runseal import verify_evidence_pack, verify_receipt

from openai_agents_runseal import RunsealSandboxClient


async def main() -> int:
    receipts_dir = sys.argv[1] if len(sys.argv) > 1 else None
    client = RunsealSandboxClient(receipts_dir=receipts_dir)
    session = await client.create()
    async with session:
        result = await session.exec(
            "echo sealed-by-openai-agents-runseal > /workspace/proof.txt "
            "&& cat /workspace/proof.txt"
        )
        print("exec ok:", result.ok(), "stdout:", result.stdout)
        data = (await session.read("/workspace/proof.txt")).read()
        print("read back:", data)
        await session.write("/workspace/second.txt", io.BytesIO(b"via the SDK"))
        result = await session.exec("cat /workspace/second.txt")
        print("second exec stdout:", result.stdout)
    inner = session._inner
    for receipt in inner.receipts:
        ok, reasons = verify_receipt(receipt)
        print("receipt", receipt["id"], "verify:", ok, reasons or "")
    pack_path = inner.receipts_dir + "/session-evidence-pack.json"
    with open(pack_path) as f:
        pack = json.load(f)
    ok, reasons = verify_evidence_pack(pack)
    print("evidence pack verify:", ok, reasons or "")
    print("latest receipt id:", inner.latest_receipt_id)
    print("artifacts in:", inner.receipts_dir)
    await client.delete(session)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
