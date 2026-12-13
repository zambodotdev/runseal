"""Runseal: the receipt native sandbox for AI agents.

Every run returns a verifiable receipt: an AER-1 receipt
(draft-zambo-aer1-26), committed from the code, inputs, environment
and outputs by a host side recorder, signed with Ed25519 under the
AER-1 signature profile, and anchored in a hash chained
transparency log.
"""
from ._version import __version__
from .aer1 import verify_aer1_core
from .license import Refusal
from .runner import Sandbox, Execution, OutputFile, InfraFailure, execute
from .verify import verify_receipt, replay_receipt
from .regrade import regrade_receipt
from .publish import publish_document, publish_receipt
from .evidence import build_evidence_pack, pack_tally, verify_evidence_pack
from .manifest import build_manifest, anchor_manifest
__all__ = [
    "Sandbox",
    "Execution",
    "OutputFile",
    "InfraFailure",
    "Refusal",
    "execute",
    "verify_receipt",
    "verify_aer1_core",
    "replay_receipt",
    "regrade_receipt",
    "publish_receipt",
    "publish_document",
    "build_evidence_pack",
    "verify_evidence_pack",
    "pack_tally",
    "build_manifest",
    "anchor_manifest",
    "__version__",
]
