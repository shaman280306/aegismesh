"""Canonical compositional event schema, validation, and tamper-evident hashing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.capabilities.service import has_path_traversal, normalize_resource_uri, normalize_utc
from app.core.security import sha256_hex

VALID_POLICY_DECISIONS = {"ALLOW", "DENY", "REQUIRE_APPROVAL", "PENDING"}
VALID_PROVENANCE_LABELS = {
    "TRUSTED_PRINCIPAL",
    "VERIFIED_INTERNAL",
    "UNTRUSTED_EXTERNAL",
    "TAINTED_INJECTION",
    "HUMAN_APPROVED",
    "EXTERNAL_UNVERIFIED",
    "POISON_QUARANTINED",
    "UNSPECIFIED",
}


class CompositionalEventValidationError(ValueError):
    """Raised fail-closed when an incoming compositional event is malformed or out-of-order."""

    def __init__(self, message: str, reason_code: str = "DENY_MALFORMED_EVENT"):
        super().__init__(message)
        self.reason_code = reason_code


class CanonicalCompositionalEvent(BaseModel):
    event_id: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    task_id: str
    organization_id: str
    agent_id: str
    parent_agent_id: str | None = None
    action: str
    resource: str
    provenance_label: str = "UNSPECIFIED"
    capability_id: str | None = None
    policy_decision: str = "PENDING"
    effect_reference: str | None = None
    correlation_id: str | None = None
    delegation_depth: int = 0
    estimated_tokens: int = 0
    resource_units: int = 1
    seq_index: int | None = None
    metadata_json: dict[str, Any] = Field(default_factory=dict)

    @field_validator("task_id", "organization_id", "agent_id", "action", "resource")
    @classmethod
    def _non_empty(cls, v: str) -> str:
        if not isinstance(v, str) or not v.strip():
            raise ValueError("Required identifier/action/resource field must be non-empty")
        return v.strip()

    @field_validator("delegation_depth", "estimated_tokens")
    @classmethod
    def _non_negative(cls, v: int) -> int:
        if int(v) < 0:
            raise ValueError("Counters cannot be negative")
        return int(v)

    @field_validator("resource_units")
    @classmethod
    def _positive_units(cls, v: int) -> int:
        if int(v) < 0:
            raise ValueError("resource_units cannot be negative")
        return int(v)


def validate_and_normalize_event(
    raw: CanonicalCompositionalEvent | dict[str, Any],
    *,
    existing_count: int = 0,
    latest_timestamp: datetime | None = None,
    strict_ordering: bool = True,
    max_future_skew_seconds: int = 300,
) -> CanonicalCompositionalEvent:
    """Validate completeness, canonical URI safety, clock skew, and monotonic ordering fail-closed."""
    try:
        ev = raw if isinstance(raw, CanonicalCompositionalEvent) else CanonicalCompositionalEvent(**raw)
    except Exception as exc:
        raise CompositionalEventValidationError(f"Malformed compositional event: {exc}", "DENY_MALFORMED_EVENT") from exc

    ev.action = ev.action.lower()
    if has_path_traversal(ev.resource):
        raise CompositionalEventValidationError(
            f"Path traversal blocked in compositional resource URI '{ev.resource}'",
            "DENY_PATH_TRAVERSAL",
        )
    ev.resource = normalize_resource_uri(ev.resource)

    ev.provenance_label = ev.provenance_label.upper()
    if ev.provenance_label not in VALID_PROVENANCE_LABELS:
        raise CompositionalEventValidationError(
            f"Unsupported provenance_label '{ev.provenance_label}'",
            "DENY_MALFORMED_EVENT",
        )

    ev.policy_decision = ev.policy_decision.upper()
    if ev.policy_decision not in VALID_POLICY_DECISIONS:
        raise CompositionalEventValidationError(
            f"Unsupported policy_decision '{ev.policy_decision}'",
            "DENY_MALFORMED_EVENT",
        )

    ts = normalize_utc(ev.timestamp)
    ev.timestamp = ts
    now = datetime.now(timezone.utc)
    if ts > now + timedelta(seconds=max_future_skew_seconds):
        raise CompositionalEventValidationError(
            f"Event timestamp {ts.isoformat()} exceeds future clock-skew limit ({max_future_skew_seconds}s)",
            "DENY_OUT_OF_ORDER_EVENT",
        )

    if strict_ordering:
        if ev.seq_index is not None and ev.seq_index != existing_count:
            raise CompositionalEventValidationError(
                f"Out-of-order seq_index={ev.seq_index}; expected {existing_count}",
                "DENY_OUT_OF_ORDER_EVENT",
            )
        if latest_timestamp is not None and ts < normalize_utc(latest_timestamp) - timedelta(milliseconds=5):
            raise CompositionalEventValidationError(
                f"Out-of-order timestamp {ts.isoformat()} predates latest event {normalize_utc(latest_timestamp).isoformat()}",
                "DENY_OUT_OF_ORDER_EVENT",
            )

    if ev.seq_index is None:
        ev.seq_index = existing_count
    if not ev.correlation_id:
        ev.correlation_id = f"corr-{ev.task_id[:12]}-{ev.seq_index}"

    return ev


def compute_compositional_event_hash(ev: CanonicalCompositionalEvent) -> str:
    return sha256_hex(
        {
            "organization_id": ev.organization_id,
            "task_id": ev.task_id,
            "agent_id": ev.agent_id,
            "parent_agent_id": ev.parent_agent_id,
            "seq_index": ev.seq_index,
            "timestamp": ev.timestamp,
            "action": ev.action,
            "resource": ev.resource,
            "provenance_label": ev.provenance_label,
            "capability_id": ev.capability_id,
            "policy_decision": ev.policy_decision,
            "effect_reference": ev.effect_reference,
            "correlation_id": ev.correlation_id,
            "delegation_depth": ev.delegation_depth,
            "estimated_tokens": ev.estimated_tokens,
            "resource_units": ev.resource_units,
        }
    )
