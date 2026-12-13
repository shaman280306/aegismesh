"""AES-256-GCM Envelope Encryption KMS backed by HKDF-SHA256 root key derivation."""

import base64
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import get_settings


class EnvelopeKmsService:
    """Wraps per-agent Ed25519 private keys with fresh 256-bit DEKs encrypted under HKDF-derived KEK."""

    @staticmethod
    def _derive_kek() -> bytes:
        settings = get_settings()
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"aegismesh-v5-kms-salt",
            info=b"aegismesh-envelope-kek-v1",
        )
        return hkdf.derive(settings.aegis_secret_key.encode("utf-8"))

    @classmethod
    def encrypt_private_key(cls, private_pem: str, aad: str) -> str:
        kek = cls._derive_kek()
        dek = os.urandom(32)
        aad_bytes = aad.encode("utf-8")

        data_nonce = os.urandom(12)
        ciphertext = AESGCM(dek).encrypt(data_nonce, private_pem.encode("utf-8"), aad_bytes)

        kek_nonce = os.urandom(12)
        wrapped_dek = AESGCM(kek).encrypt(kek_nonce, dek, aad_bytes)

        envelope = {
            "alg": "AES-256-GCM+HKDF-SHA256",
            "kek_nonce_b64": base64.b64encode(kek_nonce).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
            "data_nonce_b64": base64.b64encode(data_nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        }
        return base64.b64encode(json.dumps(envelope, sort_keys=True).encode("utf-8")).decode("ascii")

    @classmethod
    def decrypt_private_key(cls, envelope_b64: str, aad: str) -> str:
        kek = cls._derive_kek()
        aad_bytes = aad.encode("utf-8")
        envelope = json.loads(base64.b64decode(envelope_b64.encode("ascii")).decode("utf-8"))

        kek_nonce = base64.b64decode(envelope["kek_nonce_b64"].encode("ascii"))
        wrapped_dek = base64.b64decode(envelope["wrapped_dek_b64"].encode("ascii"))
        dek = AESGCM(kek).decrypt(kek_nonce, wrapped_dek, aad_bytes)

        data_nonce = base64.b64decode(envelope["data_nonce_b64"].encode("ascii"))
        ciphertext = base64.b64decode(envelope["ciphertext_b64"].encode("ascii"))
        plaintext = AESGCM(dek).decrypt(data_nonce, ciphertext, aad_bytes)
        return plaintext.decode("utf-8")
