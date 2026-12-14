"""RFC 6962 / RFC 9162-inspired domain-separated SHA-256 Merkle Tree primitives.

Domain separation follows RFC 6962 Section 2.1:
- Empty tree hash: SHA-256(b"")
- Leaf hash:       SHA-256(b"\\x00" || canonical_bytes)
- Internal node:   SHA-256(b"\\x01" || left_digest_bytes || right_digest_bytes)

Deviations from RFC 9162 explicitly documented:
1. Canonical JSON records (sorted keys, UTF-8) serve as leaf inputs instead of TLS-serialized SCTs.
2. Binary Merkle tree uses recursive largest-power-of-2 split: k = 2^floor(log2(n-1)) for n > 1.
"""

from __future__ import annotations

import hashlib
from typing import Any, Sequence

from app.core.security import canonical_json

EMPTY_TREE_HASH: str = hashlib.sha256(b"").hexdigest()


def largest_power_of_two_less_than(n: int) -> int:
    """Return the largest power of 2 strictly less than n (requires n > 1)."""
    if n <= 1:
        raise ValueError(f"n must be > 1, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


def _to_canonical_bytes(record: bytes | str | dict[str, Any] | list[Any]) -> bytes:
    if isinstance(record, bytes):
        return record
    if isinstance(record, str):
        return record.encode("utf-8")
    return canonical_json(record).encode("utf-8")


def hash_leaf(record: bytes | str | dict[str, Any] | list[Any]) -> str:
    """Compute domain-separated leaf hash SHA-256(0x00 || canonical_bytes)."""
    payload = _to_canonical_bytes(record)
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def hash_node(left_hex: str, right_hex: str) -> str:
    """Compute domain-separated internal node hash SHA-256(0x01 || left || right)."""
    left_bytes = bytes.fromhex(left_hex)
    right_bytes = bytes.fromhex(right_hex)
    if len(left_bytes) != 32 or len(right_bytes) != 32:
        raise ValueError("Node hashes must be 32-byte SHA-256 hex digests")
    return hashlib.sha256(b"\x01" + left_bytes + right_bytes).hexdigest()


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute MTH(D[0:n]) per RFC 6962 Section 2.1."""
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_TREE_HASH
    if n == 1:
        # Validate leaf digest format
        if len(bytes.fromhex(leaf_hashes[0])) != 32:
            raise ValueError("Leaf hash must be 32-byte hex digest")
        return leaf_hashes[0]
    k = largest_power_of_two_less_than(n)
    left = compute_merkle_root(leaf_hashes[:k])
    right = compute_merkle_root(leaf_hashes[k:])
    return hash_node(left, right)
