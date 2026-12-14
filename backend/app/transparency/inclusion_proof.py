"""RFC 6962 / RFC 9162 Merkle inclusion (audit) proof generation and verification."""

from __future__ import annotations

from typing import Sequence

from app.transparency.merkle_tree import compute_merkle_root, hash_node, largest_power_of_two_less_than


def generate_inclusion_proof(leaf_hashes: Sequence[str], leaf_index: int) -> list[str]:
    """Generate PATH(leaf_index, D[0:n]) per RFC 6962 Section 2.1.1."""
    n = len(leaf_hashes)
    if n <= 0:
        raise ValueError("Cannot generate inclusion proof for an empty tree")
    if leaf_index < 0 or leaf_index >= n:
        raise ValueError(f"leaf_index {leaf_index} out of bounds for tree_size {n}")
    if n == 1:
        return []
    k = largest_power_of_two_less_than(n)
    if leaf_index < k:
        return generate_inclusion_proof(leaf_hashes[:k], leaf_index) + [compute_merkle_root(leaf_hashes[k:])]
    return generate_inclusion_proof(leaf_hashes[k:], leaf_index - k) + [compute_merkle_root(leaf_hashes[:k])]


def verify_inclusion_proof(
    *,
    leaf_hash: str,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[str],
    expected_root: str,
) -> bool:
    """Verify an RFC 6962 inclusion proof deterministically and fail-closed on malformed inputs."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    try:
        if len(bytes.fromhex(leaf_hash)) != 32 or len(bytes.fromhex(expected_root)) != 32:
            return False
        for item in proof:
            if len(bytes.fromhex(item)) != 32:
                return False
    except ValueError:
        return False

    if tree_size == 1:
        return len(proof) == 0 and leaf_hash == expected_root

    # RFC 6962 / Certificate Transparency index bit-walk verifier:
    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash
    idx = 0

    for sibling in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_node(sibling, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_node(r, sibling)
        fn >>= 1
        sn >>= 1
        idx += 1

    return idx == len(proof) and sn == 0 and r == expected_root
