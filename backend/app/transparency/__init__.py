"""V7 Milestones 3-4: Cryptographic Merkle transparency log & external witness verification."""

from app.transparency.checkpoint_verifier import CheckpointVerifier
from app.transparency.consistency_proof import generate_consistency_proof, verify_consistency_proof
from app.transparency.inclusion_proof import generate_inclusion_proof, verify_inclusion_proof
from app.transparency.merkle_tree import EMPTY_TREE_HASH, compute_merkle_root, hash_leaf, hash_node
from app.transparency.signed_checkpoint import TransparencyKeyStore, build_checkpoint_payload, sign_tree_head, verify_tree_head
from app.transparency.transparency_service import TransparencyService
from app.transparency.witness_client import (
    LocalDevWitnessAdapter,
    RemoteWitnessClient,
    SeparateFileWitnessAdapter,
    WitnessObservation,
    verify_gossip_split_view,
)

__all__ = [
    "EMPTY_TREE_HASH",
    "hash_leaf",
    "hash_node",
    "compute_merkle_root",
    "generate_inclusion_proof",
    "verify_inclusion_proof",
    "generate_consistency_proof",
    "verify_consistency_proof",
    "TransparencyKeyStore",
    "build_checkpoint_payload",
    "sign_tree_head",
    "verify_tree_head",
    "LocalDevWitnessAdapter",
    "SeparateFileWitnessAdapter",
    "RemoteWitnessClient",
    "WitnessObservation",
    "verify_gossip_split_view",
    "CheckpointVerifier",
    "TransparencyService",
]
