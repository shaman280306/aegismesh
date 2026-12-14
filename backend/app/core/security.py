"""Cryptographic primitives: Ed25519 signing/verification, SHA-256 canonical hashing, and auth tokens."""

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.config import get_settings


def _normalize_for_json(obj: Any) -> Any:
    if isinstance(obj, datetime):
        if obj.tzinfo is None:
            obj = obj.replace(tzinfo=timezone.utc)
        return obj.astimezone(timezone.utc).isoformat()
    if isinstance(obj, set):
        return sorted(_normalize_for_json(x) for x in obj)
    if isinstance(obj, dict):
        return {str(k): _normalize_for_json(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (list, tuple)):
        return [_normalize_for_json(x) for x in obj]
    return obj


def canonical_json(data: Any) -> str:
    """Produce deterministic canonical JSON representation for hashing and signing."""
    normalized = _normalize_for_json(data)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: Any) -> str:
    """Compute SHA-256 hex digest over bytes, str, or canonical JSON structure."""
    if isinstance(data, bytes):
        raw = data
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = canonical_json(data).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate an Ed25519 keypair and return (private_pem, public_pem)."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return private_pem, public_pem


def _payload_bytes(payload: Any) -> bytes:
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return canonical_json(payload).encode("utf-8")


def sign_ed25519(private_key_pem: str, payload: Any) -> str:
    """Sign a payload with an Ed25519 private key and return base64 signature."""
    private_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Provided key is not an Ed25519 private key")
    sig = private_key.sign(_payload_bytes(payload))
    return base64.b64encode(sig).decode("ascii")


def verify_ed25519(public_key_pem: str, payload: Any, signature_b64: str) -> bool:
    """Fail-closed Ed25519 signature verification."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(public_key, Ed25519PublicKey):
            return False
        sig = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        public_key.verify(sig, _payload_bytes(payload))
        return True
    except (InvalidSignature, ValueError, TypeError, Exception):
        return False


def hash_password(password: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 (600k iterations) and a random 16-byte salt."""
    salt = secrets.token_hex(16)
    iterations = 600_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against stored PBKDF2-HMAC-SHA256 hash."""
    try:
        scheme, iter_str, salt, digest_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iter_str))
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


def create_access_token(subject: str, organization_id: str, expires_minutes: int = 720) -> str:
    """Issue a signed JWT for local control-plane API authentication."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "org": organization_id,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.aegis_secret_key, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate an access token."""
    settings = get_settings()
    return jwt.decode(token, settings.aegis_secret_key, algorithms=["HS256"])
