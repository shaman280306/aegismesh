"""RFC 6962 / RFC 9162 Merkle consistency proof generation and verification."""

from __future__ import annotations

from typing import Sequence

from app.transparency.merkle_tree import compute_merkle_root, hash_node, largest_power_of_two_less_than


def _subproof(m: int, leaves: Sequence[str], b: bool) -> list[str]:
    """RFC 6962 Section 2.1.2 SUBPROOF(m, D[0:n], b)."""
    n = len(leaves)
    if m == n:
        if b:
            return []
        return [compute_merkle_root(leaves)]
    k = largest_power_of_two_less_than(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [compute_merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [compute_merkle_root(leaves[:k])]


def generate_consistency_proof(leaf_hashes: Sequence[str], first_size: int, second_size: int | None = None) -> list[str]:
    """Generate PROOF(first_size, D[0:second_size]) proving first tree is a strict prefix of second tree."""
    n = len(leaf_hashes) if second_size is None else second_size
    if n > len(leaf_hashes):
        raise ValueError("second_size exceeds available leaves")
    if first_size < 0 or n < 0 or first_size > n:
        raise ValueError(f"Invalid tree sizes first={first_size}, second={n}")
    if first_size == 0 or first_size == n:
        return []
    return _subproof(first_size, leaf_hashes[:n], True)


def verify_consistency_proof(
    *,
    first_size: int,
    second_size: int,
    first_root: str,
    second_root: str,
    proof: Sequence[str],
) -> bool:
    """Verify RFC 6962 consistency proof between first_size and second_size (fail-closed)."""
    if first_size < 0 or second_size < 0 or first_size > second_size:
        return False
    try:
        if len(bytes.fromhex(first_root)) != 32 or len(bytes.fromhex(second_root)) != 32:
            return False
        for item in proof:
            if len(bytes.fromhex(item)) != 32:
                return False
    except ValueError:
        return False

    if first_size == 0:
        return len(proof) == 0
    if first_size == second_size:
        return len(proof) == 0 and first_root == second_root
    if not proof:
        return False

    # RFC 6962 Section 2.1.4.2 consistency proof verification algorithm:
    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    proof_iter = iter(proof)
    if fn != 0:
        try:
            first_hash = next(proof_iter)
        except StopIteration:
            return False
        second_hash = first_hash
    else:
        first_hash = first_root
        second_hash = first_root

    for sibling in proof_iter:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            first_hash = hash_node(sibling, first_hash)
            second_hash = hash_node(sibling, second_hash)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            second_hash = hash_node(second_hash, sibling)
        fn >>= 1
        sn >>= 1

    return sn == 0 and first_hash == first_root and second_hash == second_root
