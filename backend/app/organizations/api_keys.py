"""Scoped Service API Key management (SHA-256 hashed secrets, prefix display, expiration & revocation)."""

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any

from sqlalchemy.orm import Session

from app.capabilities.service import normalize_utc
from app.core.exceptions import AegisMeshError, ResourceNotFoundError, TenantIsolationError
from app.core.security import sha256_hex
from app.database.base import utc_now
from app.database.models import ServiceApiKey

VALID_API_KEY_SCOPES = {
    "agents:write",
    "authorize:eval",
    "mcp:rpc",
    "rag:query",
    "experiments:run",
    "a2a:send",
    "memory:write",
    "*",
}


class ApiKeyService:
    @staticmethod
    def create_api_key(
        db: Session,
        organization_id: str,
        created_by_user_id: str,
        name: str,
        scopes: list[str] | None = None,
        ttl_days: int | None = None,
    ) -> tuple[ServiceApiKey, str]:
        requested_scopes = scopes or ["authorize:eval", "rag:query", "mcp:rpc"]
        invalid = [s for s in requested_scopes if s not in VALID_API_KEY_SCOPES]
        if invalid:
            raise AegisMeshError(f"Unsupported API key scopes: {invalid}", code="INVALID_SCOPES", status_code=400)

        raw_key = f"am_live_{secrets.token_urlsafe(24)}"
        prefix = raw_key[:16]
        key_hash = sha256_hex(raw_key)
        expires_at = (datetime.now(timezone.utc) + timedelta(days=ttl_days)) if ttl_days else None

        row = ServiceApiKey(
            organization_id=organization_id,
            created_by_user_id=created_by_user_id,
            name=name,
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=sorted(set(requested_scopes)),
            is_active=True,
            expires_at=expires_at,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row, raw_key

    @staticmethod
    def list_api_keys(db: Session, organization_id: str) -> list[dict[str, Any]]:
        rows = (
            db.query(ServiceApiKey)
            .filter(ServiceApiKey.organization_id == organization_id)
            .order_by(ServiceApiKey.created_at.desc())
            .all()
        )
        return [
            {
                "id": r.id,
                "organization_id": r.organization_id,
                "name": r.name,
                "key_prefix": r.key_prefix,
                "scopes": r.scopes,
                "is_active": r.is_active,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "last_used_at": r.last_used_at.isoformat() if r.last_used_at else None,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]

    @staticmethod
    def revoke_api_key(db: Session, organization_id: str, key_id: str) -> ServiceApiKey:
        row = db.query(ServiceApiKey).filter(ServiceApiKey.id == key_id).first()
        if not row:
            raise ResourceNotFoundError(f"ServiceApiKey {key_id} not found")
        if row.organization_id != organization_id:
            raise TenantIsolationError("Cross-tenant API key revocation denied")
        row.is_active = False
        db.commit()
        db.refresh(row)
        return row

    @staticmethod
    def verify_api_key(db: Session, raw_key: str) -> ServiceApiKey:
        if not raw_key or not raw_key.startswith("am_live_"):
            raise AegisMeshError("Malformed API key", code="INVALID_API_KEY", status_code=401)
        digest = sha256_hex(raw_key)
        row = db.query(ServiceApiKey).filter(ServiceApiKey.key_hash == digest).first()
        if not row:
            raise AegisMeshError("Unknown API key", code="INVALID_API_KEY", status_code=401)
        if not row.is_active:
            raise AegisMeshError("API key has been revoked", code="API_KEY_REVOKED", status_code=401)
        if row.expires_at and datetime.now(timezone.utc) >= normalize_utc(row.expires_at):
            raise AegisMeshError("API key has expired", code="API_KEY_EXPIRED", status_code=401)
        row.last_used_at = utc_now()
        db.commit()
        return row
