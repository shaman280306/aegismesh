"""Capability token payload canonicalization, KMS-aware key-version signing, and traversal-hardened scope algebra."""

from datetime import datetime, timezone
import posixpath
from typing import Any
import unicodedata
from urllib.parse import unquote

from sqlalchemy.orm import Session

from app.core.security import sign_ed25519, verify_ed25519
from app.database.models import Agent, AgentKeyVersion, Capability


def normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _strip_zero_width_and_nfkc(text: str) -> str:
    cleaned = "".join(ch for ch in (text or "") if ch not in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"))
    return unicodedata.normalize("NFKC", cleaned)


def _multi_unquote(text: str, rounds: int = 3) -> str:
    cur = text or ""
    for _ in range(rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def has_path_traversal(uri: str) -> bool:
    """Detect raw, multi-encoded, null-byte, Unicode-smuggled, or backslash directory traversal sequences."""
    decoded = _strip_zero_width_and_nfkc(_multi_unquote(uri or ""))
    if "\x00" in decoded:
        return True
    normalized_slash = decoded.replace("\\", "/")
    segments = [seg.strip() for seg in normalized_slash.split("/")]
    if ".." in segments or "." in segments:
        return True
    if "../" in normalized_slash or "/.." in normalized_slash or normalized_slash.endswith("..") or "\\" in decoded:
        return True
    return False


def normalize_resource_uri(uri: str) -> str:
    """Canonicalize scheme://path using posixpath.normpath while preserving trailing wildcard."""
    raw = _strip_zero_width_and_nfkc(_multi_unquote(uri or "")).strip().replace("\\", "/")
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
        scheme = scheme.lower()
        is_wild = rest.endswith("/*")
        norm = posixpath.normpath("/" + rest).lstrip("/")
        if is_wild and not norm.endswith("/*"):
            norm = norm.rstrip("/") + "/*"
        return f"{scheme}://{norm}"
    return posixpath.normpath(raw)


def is_action_subset(child_actions: list[str], parent_actions: list[str]) -> bool:
    if not child_actions:
        return False
    return set(child_actions).issubset(set(parent_actions))


def resource_pattern_covers(parent_pattern: str, child_or_target: str) -> bool:
    """Return True if parent_pattern covers normalized child_or_target without path traversal."""
    if not parent_pattern or not child_or_target:
        return False
    if has_path_traversal(parent_pattern) or has_path_traversal(child_or_target):
        return False

    norm_parent = normalize_resource_uri(parent_pattern)
    norm_child = normalize_resource_uri(child_or_target)

    if norm_parent == "*" or norm_parent == norm_child:
        return True
    if norm_parent.endswith("/*"):
        prefix = norm_parent[:-1]  # retains trailing '/'
        return norm_child.startswith(prefix)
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


def verify_capability_signature(capability: Capability, issuer_agent: Agent, db: Session | None = None) -> bool:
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
    if db is not None:
        key_versions = (
            db.query(AgentKeyVersion)
            .filter(AgentKeyVersion.agent_id == issuer_agent.id)
            .order_by(AgentKeyVersion.version.desc())
            .all()
        )
        if key_versions:
            now = datetime.now(timezone.utc)
            for kv in key_versions:
                if kv.status == "REVOKED":
                    continue
                if kv.status == "ROTATING_GRACE" and kv.expires_at and now >= normalize_utc(kv.expires_at):
                    continue
                if verify_ed25519(kv.public_key_pem, payload, capability.signature_b64):
                    return True
            return False

    return verify_ed25519(issuer_agent.public_key_pem, payload, capability.signature_b64)
