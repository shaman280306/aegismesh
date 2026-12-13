"""Agent identity registration, AES-256-GCM KMS key wrapping, rotation, and containment."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AegisMeshError, ResourceNotFoundError, TenantIsolationError
from app.core.kms import EnvelopeKmsService
from app.core.security import generate_ed25519_keypair
from app.database.models import Agent, AgentKeyVersion, Capability, SecurityAlert
from app.database.session import get_session_factory


def _kms_aad(organization_id: str, agent_id: str, version: int) -> str:
    return f"{organization_id}:{agent_id}:v{version}"


class IdentityService:
    @staticmethod
    def validate_ed25519_public_key(public_key_pem: str) -> None:
        try:
            key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            if not isinstance(key, Ed25519PublicKey):
                raise AegisMeshError("Public key must be Ed25519", code="INVALID_KEY_ALGORITHM", status_code=400)
        except AegisMeshError:
            raise
        except Exception as exc:
            raise AegisMeshError(f"Invalid Ed25519 public key PEM: {exc}", code="INVALID_PUBLIC_KEY", status_code=400) from exc

    @classmethod
    def register_agent(
        cls,
        db: Session,
        organization_id: str,
        name: str,
        role_type: str,
        identity_uri: str,
        public_key_pem: str | None = None,
        metadata_json: dict[str, Any] | None = None,
    ) -> tuple[Agent, str | None]:
        existing = (
            db.query(Agent)
            .filter(Agent.organization_id == organization_id, Agent.identity_uri == identity_uri)
            .first()
        )
        if existing:
            raise AegisMeshError(
                f"Agent with identity_uri '{identity_uri}' already exists in organization",
                code="AGENT_ALREADY_EXISTS",
                status_code=409,
            )

        generated_private_pem: str | None = None
        if not public_key_pem:
            generated_private_pem, public_key_pem = generate_ed25519_keypair()
        else:
            cls.validate_ed25519_public_key(public_key_pem)

        agent = Agent(
            organization_id=organization_id,
            name=name,
            role_type=role_type.upper(),
            identity_uri=identity_uri,
            public_key_pem=public_key_pem,
            key_algorithm="Ed25519",
            status="ACTIVE",
            metadata_json=metadata_json or {},
        )
        db.add(agent)
        db.flush()

        encrypted_priv: str | None = None
        if generated_private_pem:
            encrypted_priv = EnvelopeKmsService.encrypt_private_key(
                generated_private_pem, aad=_kms_aad(organization_id, agent.id, 1)
            )

        db.add(
            AgentKeyVersion(
                agent_id=agent.id,
                organization_id=organization_id,
                version=1,
                public_key_pem=public_key_pem,
                encrypted_private_key_b64=encrypted_priv,
                status="ACTIVE",
            )
        )
        db.commit()
        db.refresh(agent)
        return agent, generated_private_pem

    @staticmethod
    def get_agent(db: Session, organization_id: str, agent_id: str) -> Agent:
        agent = db.query(Agent).filter(Agent.id == agent_id).first()
        if not agent:
            raise ResourceNotFoundError(f"Agent {agent_id} not found")
        if agent.organization_id != organization_id:
            raise TenantIsolationError("Cross-tenant access to agent denied")
        return agent

    @staticmethod
    def list_agents(db: Session, organization_id: str) -> list[Agent]:
        return (
            db.query(Agent)
            .filter(Agent.organization_id == organization_id)
            .order_by(Agent.created_at.asc())
            .all()
        )

    @staticmethod
    def list_key_versions(db: Session, organization_id: str, agent_id: str) -> list[dict[str, Any]]:
        rows = (
            db.query(AgentKeyVersion)
            .filter(AgentKeyVersion.organization_id == organization_id, AgentKeyVersion.agent_id == agent_id)
            .order_by(AgentKeyVersion.version.desc())
            .all()
        )
        return [
            {
                "id": r.id,
                "version": r.version,
                "status": r.status,
                "public_key_pem": r.public_key_pem,
                "kms_encrypted": bool(r.encrypted_private_key_b64),
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]

    @staticmethod
    def get_local_private_key(organization_id: str, agent_id: str, db: Session | None = None) -> str | None:
        own_session = db is None
        session = db or get_session_factory()()
        try:
            kv = (
                session.query(AgentKeyVersion)
                .filter(
                    AgentKeyVersion.organization_id == organization_id,
                    AgentKeyVersion.agent_id == agent_id,
                    AgentKeyVersion.status == "ACTIVE",
                )
                .order_by(AgentKeyVersion.version.desc())
                .first()
            )
            if kv and kv.encrypted_private_key_b64:
                return EnvelopeKmsService.decrypt_private_key(
                    kv.encrypted_private_key_b64, aad=_kms_aad(organization_id, agent_id, kv.version)
                )

            # Seamless legacy V1-V4 disk PEM migration into AES-256-GCM KMS
            legacy_pem_path = Path(get_settings().aegis_key_dir) / organization_id / f"{agent_id}.pem"
            if legacy_pem_path.exists():
                pem = legacy_pem_path.read_text(encoding="utf-8")
                agent = session.query(Agent).filter(Agent.id == agent_id).first()
                if agent and not kv:
                    session.add(
                        AgentKeyVersion(
                            agent_id=agent_id,
                            organization_id=organization_id,
                            version=1,
                            public_key_pem=agent.public_key_pem,
                            encrypted_private_key_b64=EnvelopeKmsService.encrypt_private_key(
                                pem, aad=_kms_aad(organization_id, agent_id, 1)
                            ),
                            status="ACTIVE",
                        )
                    )
                    session.commit()
                return pem
            return None
        finally:
            if own_session:
                session.close()

    @classmethod
    def rotate_agent_key(
        cls,
        db: Session,
        organization_id: str,
        agent_id: str,
        grace_hours: int = 24,
        revoke_previous: bool = False,
    ) -> dict[str, Any]:
        agent = cls.get_agent(db, organization_id, agent_id)
        if agent.status == "REVOKED":
            raise AegisMeshError("Cannot rotate keys for a permanently REVOKED agent", code="AGENT_REVOKED", status_code=400)

        now = datetime.now(timezone.utc)
        existing_versions = (
            db.query(AgentKeyVersion)
            .filter(AgentKeyVersion.organization_id == organization_id, AgentKeyVersion.agent_id == agent.id)
            .order_by(AgentKeyVersion.version.desc())
            .all()
        )
        next_version = (existing_versions[0].version + 1) if existing_versions else 1

        for kv in existing_versions:
            if kv.status == "ACTIVE":
                if revoke_previous or grace_hours <= 0:
                    kv.status = "REVOKED"
                    kv.expires_at = now
                else:
                    kv.status = "ROTATING_GRACE"
                    kv.expires_at = now + timedelta(hours=grace_hours)

        new_priv, new_pub = generate_ed25519_keypair()
        encrypted_priv = EnvelopeKmsService.encrypt_private_key(
            new_priv, aad=_kms_aad(organization_id, agent.id, next_version)
        )
        new_kv = AgentKeyVersion(
            agent_id=agent.id,
            organization_id=organization_id,
            version=next_version,
            public_key_pem=new_pub,
            encrypted_private_key_b64=encrypted_priv,
            status="ACTIVE",
        )
        db.add(new_kv)
        agent.public_key_pem = new_pub
        db.commit()
        db.refresh(new_kv)

        return {
            "agent_id": agent.id,
            "new_version": new_kv.version,
            "status": new_kv.status,
            "previous_mode": "REVOKED" if revoke_previous else f"ROTATING_GRACE ({grace_hours}h)",
            "public_key_pem": new_kv.public_key_pem,
            "kms_algorithm": "AES-256-GCM+HKDF-SHA256",
        }

    @classmethod
    def revoke_key_version(cls, db: Session, organization_id: str, agent_id: str, version: int) -> AgentKeyVersion:
        cls.get_agent(db, organization_id, agent_id)
        kv = (
            db.query(AgentKeyVersion)
            .filter(
                AgentKeyVersion.organization_id == organization_id,
                AgentKeyVersion.agent_id == agent_id,
                AgentKeyVersion.version == version,
            )
            .first()
        )
        if not kv:
            raise ResourceNotFoundError(f"Key version v{version} not found for agent {agent_id}")
        kv.status = "REVOKED"
        kv.expires_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(kv)
        return kv

    @classmethod
    def revoke_agent(
        cls,
        db: Session,
        organization_id: str,
        agent_id: str,
        reason: str = "Administrative containment revocation",
    ) -> Agent:
        agent = cls.get_agent(db, organization_id, agent_id)
        agent.status = "REVOKED"

        caps = (
            db.query(Capability)
            .filter(
                Capability.organization_id == organization_id,
                (Capability.subject_agent_id == agent_id) | (Capability.issuer_agent_id == agent_id),
            )
            .all()
        )
        for cap in caps:
            cap.is_revoked = True

        for kv in (
            db.query(AgentKeyVersion)
            .filter(AgentKeyVersion.organization_id == organization_id, AgentKeyVersion.agent_id == agent_id)
            .all()
        ):
            kv.status = "REVOKED"

        alert = SecurityAlert(
            organization_id=organization_id,
            severity="HIGH",
            classification="PRIVILEGE_ESCALATION",
            description=f"Agent '{agent.name}' ({agent.identity_uri}) revoked: {reason}",
            status="CONTAINED",
        )
        db.add(alert)
        db.commit()
        db.refresh(agent)
        return agent

    @classmethod
    def quarantine_agent(
        cls,
        db: Session,
        organization_id: str,
        agent_id: str,
        reason: str = "SOC operator quarantine containment",
    ) -> Agent:
        agent = cls.get_agent(db, organization_id, agent_id)
        agent.status = "QUARANTINED"
        alert = SecurityAlert(
            organization_id=organization_id,
            severity="HIGH",
            classification="ANOMALOUS_BEHAVIOR",
            description=f"Agent '{agent.name}' ({agent.identity_uri}) quarantined: {reason}",
            status="CONTAINED",
        )
        db.add(alert)
        db.commit()
        db.refresh(agent)
        return agent

    @classmethod
    def restore_agent(
        cls,
        db: Session,
        organization_id: str,
        agent_id: str,
    ) -> Agent:
        agent = cls.get_agent(db, organization_id, agent_id)
        if agent.status == "REVOKED":
            raise AegisMeshError("Permanently revoked agents cannot be restored; re-register a new keypair", code="AGENT_REVOKED", status_code=400)
        agent.status = "ACTIVE"
        db.commit()
        db.refresh(agent)
        return agent
