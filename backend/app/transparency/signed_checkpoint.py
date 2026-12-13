"""Dedicated Ed25519 Signed Tree Head (STH) signing & key isolation.

Security requirement: Transparency checkpoint signatures MUST use a dedicated signing
identity completely separate from agent capability/message Ed25519 private keys.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from app.core.security import canonical_json, generate_ed25519_keypair, sha256_hex, sign_ed25519, verify_ed25519

DEFAULT_KEYSTORE_DIR = Path(__file__).resolve().parents[2] / ".transparency_keys"


def _resolve_keystore_dir(explicit: Path | str | None = None) -> Path:
    if explicit is not None:
        return Path(explicit)
    if os.environ.get("AEGIS_TRANSPARENCY_DIR"):
        return Path(os.environ["AEGIS_TRANSPARENCY_DIR"])
    if os.environ.get("AEGIS_KEY_DIR"):
        return Path(os.environ["AEGIS_KEY_DIR"]) / "transparency"
    return DEFAULT_KEYSTORE_DIR


class TransparencyKeyStore:
    """Manages dedicated Ed25519 signing identities for Merkle transparency logs."""

    def __init__(self, key_dir: Path | str | None = None) -> None:
        self._explicit_dir = Path(key_dir) if key_dir else None

    @property
    def key_dir(self) -> Path:
        d = _resolve_keystore_dir(self._explicit_dir)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def get_or_create_log_key(self, log_id: str) -> dict[str, str]:
        safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in log_id)
        path = self.key_dir / f"{safe_name}.json"
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if "private_key_pem" in data and "public_key_pem" in data and "signing_key_id" in data:
                return data
        priv_pem, pub_pem = generate_ed25519_keypair()
        key_id = f"sth-{sha256_hex(pub_pem)[:16]}"
        record = {
            "log_id": log_id,
            "signing_key_id": key_id,
            "signature_algorithm": "Ed25519",
            "public_key_pem": pub_pem,
            "private_key_pem": priv_pem,
        }
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return record


def build_checkpoint_payload(
    *,
    log_id: str,
    tree_size: int,
    root_hash: str,
    checkpoint_timestamp_iso: str,
    previous_root_hash: str | None,
    signing_key_id: str,
    signature_algorithm: str = "Ed25519",
) -> dict[str, Any]:
    return {
        "checkpoint_timestamp": checkpoint_timestamp_iso,
        "log_id": log_id,
        "previous_root_hash": previous_root_hash or "",
        "root_hash": root_hash,
        "signature_algorithm": signature_algorithm,
        "signing_key_id": signing_key_id,
        "tree_size": int(tree_size),
    }


def sign_tree_head(payload: dict[str, Any], private_key_pem: str) -> str:
    return sign_ed25519(private_key_pem, canonical_json(payload))


def verify_tree_head(payload: dict[str, Any], public_key_pem: str, signature_b64: str) -> bool:
    if not signature_b64 or not public_key_pem:
        return False
    return verify_ed25519(public_key_pem, canonical_json(payload), signature_b64)
