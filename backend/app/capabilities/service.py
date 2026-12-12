"""Capability token payload canonicalization, signing, and scope subset algebra."""

from datetime import datetime, timezone
from typing import Any

from app.core.security import sign_ed25519, verify_ed25519
from app.database.models import Agent, Capability


def normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_action_subset(child_actions: list[str], parent_actions: list[str]) -> bool:
    if not child_actions:
        return False
    return set(child_actions).issubset(set(parent_actions))


def resource_pattern_covers(parent_pattern: str, child_or_target: str) -> bool:
    """Return True if parent_pattern covers child_or_target without path traversal."""
    if not parent_pattern or not child_or_target:
        return False
    if ".." in child_or_target.split("/"):
        return False
    if parent_pattern == "*" or parent_pattern == child_or_target:
        return True
    if parent_pattern.endswith("/*"):
        prefix = parent_pattern[:-1]  # retains trailing '/'
        return child_or_target.startswith(prefix)
    return False


def is_resource_subset(child_resources: list[str], parent_resources: list[str]) -> bool:
    if not child_resources:
        return False
    return all(
        any(resource_pattern_covers(parent_pat, child_pat) for parent_pat in parent_resources)
        for child_pat in child_resources
    )


def build_capability_signing_payload(
    cap_id: str,
    task_id: str,
    issuer_agent_id: str,
    subject_agent_id: str,
    allowed_actions: list[str],
    allowed_resources: list[str],
    max_uses: int,
    nonce: str,
    expires_at: datetime,
) -> dict[str, Any]:
    return {
        "cap_id": cap_id,
        "task_id": task_id,
        "issuer_agent_id": issuer_agent_id,
        "subject_agent_id": subject_agent_id,
        "allowed_actions": sorted(set(allowed_actions)),
        "allowed_resources": sorted(set(allowed_resources)),
        "max_uses": int(max_uses),
        "nonce": nonce,
        "expires_at": normalize_utc(expires_at).isoformat(),
    }


def sign_capability(private_key_pem: str, **fields: Any) -> str:
    payload = build_capability_signing_payload(**fields)
    return sign_ed25519(private_key_pem, payload)


def verify_capability_signature(capability: Capability, issuer_agent: Agent) -> bool:
    payload = build_capability_signing_payload(
        cap_id=capability.id,
        task_id=capability.task_id,
        issuer_agent_id=capability.issuer_agent_id,
        subject_agent_id=capability.subject_agent_id,
        allowed_actions=capability.allowed_actions,
        allowed_resources=capability.allowed_resources,
        max_uses=capability.max_uses,
        nonce=capability.nonce,
        expires_at=capability.expires_at,
    )
    return verify_ed25519(issuer_agent.public_key_pem, payload, capability.signature_b64)
