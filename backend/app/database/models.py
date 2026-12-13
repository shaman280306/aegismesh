"""All 15 core relational tables plus replay-protection nonce store."""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, Session

from app.core.exceptions import AppendOnlyViolationError
from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, utc_now


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False)


class Membership(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "organization_id", name="uq_membership_user_org"),)

    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String(32), default="RESEARCHER", nullable=False)


class Agent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "agents"
    __table_args__ = (UniqueConstraint("organization_id", "identity_uri", name="uq_agent_org_uri"),)

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    role_type: Mapped[str] = mapped_column(String(32), default="CUSTOM", nullable=False)
    identity_uri: Mapped[str] = mapped_column(String(255), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    key_algorithm: Mapped[str] = mapped_column(String(32), default="Ed25519", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False, index=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class Task(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "tasks"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    owner_user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False, index=True)


class Delegation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "delegations"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    parent_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    child_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    parent_delegation_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("delegations.id"), nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False)
    rejection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class Capability(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "capabilities"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    delegation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("delegations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    issuer_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False)
    subject_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    allowed_actions: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    allowed_resources: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    max_uses: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    uses_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class ConsumedNonce(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persistent replay-protection table surviving process restarts."""

    __tablename__ = "consumed_nonces"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nonce: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    capability_id: Mapped[str] = mapped_column(String(36), ForeignKey("capabilities.id"), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Policy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("organization_id", "name", "version", name="uq_policy_org_name_ver"),)

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    policy_definition: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class PolicyDecision(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Append-only deterministic authorization decision log."""

    __tablename__ = "policy_decisions"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=False, index=True)
    principal_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    capability_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("capabilities.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(512), nullable=False)
    provenance_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)
    reason_detail: Mapped[str] = mapped_column(Text, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class ProvenanceEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Append-only DEAG provenance & data lineage event."""

    __tablename__ = "provenance_events"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[str] = mapped_column(String(255), nullable=False)
    destination_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    edge_type: Mapped[str] = mapped_column(String(32), nullable=False)
    integrity_label: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    payload_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class ExecutionEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Append-only guarded tool execution log."""

    __tablename__ = "execution_events"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=False, index=True)
    delegation_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("delegations.id"), nullable=True)
    decision_id: Mapped[str] = mapped_column(String(36), ForeignKey("policy_decisions.id"), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(512), nullable=False)
    request_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    execution_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    prev_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class EffectRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Append-only before/after state hash effect verification ledger."""

    __tablename__ = "effect_records"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    execution_event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("execution_events.id"), unique=True, nullable=False, index=True
    )
    resource_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    before_state_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    after_state_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    state_mutated: Mapped[bool] = mapped_column(Boolean, nullable=False)
    state_diff_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    verified_by: Mapped[str] = mapped_column(String(64), default="SANDBOX_STATE_VERIFIER", nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class SecurityAlert(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "security_alerts"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=True, index=True)
    event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    ml_anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", nullable=False)


class Experiment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "experiments"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    scenario_suite: Mapped[str] = mapped_column(String(128), nullable=False)
    defense_mode: Mapped[str] = mapped_column(String(64), nullable=False)
    configuration: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(64), default="v1.0", nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), default="deterministic-v1", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="RUNNING", nullable=False)


class ExperimentResult(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "experiment_results"

    experiment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("experiments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    metric_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    metric_value: Mapped[float] = mapped_column(Float, nullable=False)
    sample_size: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class McpToolManifest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Pinned canonical SHA-256 descriptor manifests for MCP tools (rug-pull defense)."""

    __tablename__ = "mcp_tool_manifests"
    __table_args__ = (
        UniqueConstraint("organization_id", "server_name", "tool_name", name="uq_mcp_manifest_org_srv_tool"),
    )

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    server_name: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    descriptor_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    risk_tier: Mapped[str] = mapped_column(String(32), default="MEDIUM", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PINNED", nullable=False)


class ApprovalRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Human-in-the-Loop (HITL) approval queue for REQUIRE_APPROVAL policy holds."""

    __tablename__ = "approval_requests"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=False, index=True)
    decision_id: Mapped[str] = mapped_column(String(36), ForeignKey("policy_decisions.id"), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(512), nullable=False)
    request_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    taint_context: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False, index=True)
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id"), nullable=True)
    reviewer_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    override_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ServiceApiKey(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Scoped service API keys (stores only SHA-256 hash + 8-char prefix)."""

    __tablename__ = "service_api_keys"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_by_user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KnowledgeDocument(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Provenance-tagged RAG knowledge document."""

    __tablename__ = "knowledge_documents"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    source_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    trust_tier: Mapped[str] = mapped_column(String(32), default="VERIFIED_INTERNAL", nullable=False, index=True)
    content_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    chunk_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class KnowledgeChunk(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Indexed knowledge chunk carrying source provenance & SHA-256 hash."""

    __tablename__ = "knowledge_chunks"

    document_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("knowledge_documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    chunk_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    trust_tier: Mapped[str] = mapped_column(String(32), nullable=False, index=True)


class A2AMessage(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Ed25519 mutually authenticated Agent-to-Agent message envelope."""

    __tablename__ = "a2a_messages"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=False, index=True)
    sender_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    recipient_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    seq_num: Mapped[int] = mapped_column(Integer, nullable=False)
    message_type: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)


class SharedMemoryEntry(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Protected shared workflow memory log defending against OWASP ASI05 Memory Poisoning."""

    __tablename__ = "shared_memory_entries"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id"), nullable=False, index=True)
    writer_agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    memory_key: Mapped[str] = mapped_column(String(255), nullable=False)
    memory_value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    provenance_tier: Mapped[str] = mapped_column(String(64), nullable=False)
    write_decision: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False)


class AgentKeyVersion(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Multi-version envelope-encrypted Ed25519 agent key rotation table."""

    __tablename__ = "agent_key_versions"
    __table_args__ = (UniqueConstraint("agent_id", "version", name="uq_agent_key_version"),)

    agent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_private_key_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="ACTIVE", nullable=False, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CompositionalEvent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 1: Canonical compositional security event log for cross-agent LTL monitoring."""

    __tablename__ = "compositional_events"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    parent_agent_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("agents.id"), nullable=True)
    seq_index: Mapped[int] = mapped_column(Integer, nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(512), nullable=False)
    provenance_label: Mapped[str] = mapped_column(String(64), default="UNSPECIFIED", nullable=False, index=True)
    capability_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("capabilities.id"), nullable=True)
    policy_decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    effect_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    delegation_depth: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    estimated_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    resource_units: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    record_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class TemporalMonitorRule(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 1: Finite-trace Linear Temporal Logic (LTL) rule definition."""

    __tablename__ = "temporal_monitor_rules"
    __table_args__ = (UniqueConstraint("organization_id", "rule_id", name="uq_temporal_rule_org_rule_id"),)

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    ltl_formula: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="HIGH", nullable=False)
    enforcement_action: Mapped[str] = mapped_column(String(32), default="DENY", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    rule_params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class TemporalMonitorViolation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 1: Detected finite-trace LTL compositional or containment violation."""

    __tablename__ = "temporal_monitor_violations"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    violation_class: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    trigger_event_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    enforcement_action: Mapped[str] = mapped_column(String(32), nullable=False)
    causal_chain_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class WorkflowBudgetPolicy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 1: Cross-agent execution, depth, token, and rate/pattern budget policy."""

    __tablename__ = "workflow_budget_policies"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_budget_policy_org_name"),)

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    max_total_invocations: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    max_delegation_depth: Mapped[int] = mapped_column(Integer, default=6, nullable=False)
    max_per_agent_operations: Mapped[int] = mapped_column(Integer, default=800, nullable=False)
    max_recursive_calls: Mapped[int] = mapped_column(Integer, default=16, nullable=False)
    max_resource_units: Mapped[int] = mapped_column(Integer, default=2000, nullable=False)
    max_estimated_tokens: Mapped[int] = mapped_column(Integer, default=500000, nullable=False)
    max_wall_seconds: Mapped[int] = mapped_column(Integer, default=3600, nullable=False)
    max_repeated_action_pattern: Mapped[int] = mapped_column(Integer, default=400, nullable=False)


class BudgetConsumptionRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 1: Atomic cross-agent budget consumption and enforcement audit record."""

    __tablename__ = "budget_consumption_records"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(String(36), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    budget_policy_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workflow_budget_policies.id"), nullable=False, index=True
    )
    agent_id: Mapped[str] = mapped_column(String(36), ForeignKey("agents.id"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(512), nullable=False)
    invocations_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    agent_invocations_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    resource_units_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    estimated_tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    delegation_depth_observed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    repeated_pattern_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    recursive_loop_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    reason_code: Mapped[str] = mapped_column(String(128), nullable=False)


class MerkleLogEntry(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 3: RFC 6962-inspired domain-separated Merkle transparency leaf entry."""

    __tablename__ = "merkle_log_entries"
    __table_args__ = (UniqueConstraint("organization_id", "log_id", "leaf_index", name="uq_merkle_org_log_idx"),)

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    log_id: Mapped[str] = mapped_column(String(128), default="aegismesh-audit-log", nullable=False, index=True)
    leaf_index: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    source_table: Mapped[str] = mapped_column(String(64), nullable=False)
    source_record_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    canonical_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    leaf_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)


class TransparencyCheckpoint(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 3: Ed25519 Signed Tree Head (STH) checkpoint using dedicated log signing identity."""

    __tablename__ = "transparency_checkpoints"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    log_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    tree_size: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    root_hash: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    checkpoint_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    previous_checkpoint_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    previous_root_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    signing_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    signature_algorithm: Mapped[str] = mapped_column(String(32), default="Ed25519", nullable=False)
    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)
    consistency_proof_from_prev: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)


class WitnessRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 4: Witness attestation, rollback, and split-view verification record."""

    __tablename__ = "witness_records"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    checkpoint_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("transparency_checkpoints.id", ondelete="CASCADE"), nullable=False, index=True
    )
    witness_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    witness_mode: Mapped[str] = mapped_column(String(64), nullable=False)
    trust_domain_independent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    observed_tree_size: Mapped[int] = mapped_column(Integer, nullable=False)
    observed_root_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    witness_signature_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class PolicySynthesisRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 5: Counterexample-guided least-privilege policy synthesis batch run."""

    __tablename__ = "policy_synthesis_runs"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_policy_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("policies.id"), nullable=True)
    trace_count_analyzed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    benign_trace_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    adversarial_trace_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    formal_counterexamples_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    candidate_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class PolicyCandidate(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 5: Synthesized least-privilege policy candidate awaiting human review."""

    __tablename__ = "policy_candidates"

    synthesis_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("policy_synthesis_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    base_policy_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("policies.id"), nullable=True)
    candidate_name: Mapped[str] = mapped_column(String(160), nullable=False)
    strategy_tag: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_delta_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    synthesized_policy_definition: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    provenance_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    attack_containment_rate: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    benign_pass_rate: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    false_block_risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    policy_coverage_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    weakens_security: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING_HUMAN_REVIEW", nullable=False, index=True)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    activated_policy_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    rollback_policy_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PolicyCandidateEvidence(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 5: Provenance link between synthesized policy candidates and observed traces."""

    __tablename__ = "policy_candidate_evidence"

    candidate_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("policy_candidates.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(128), nullable=False)
    impact_verdict: Mapped[str] = mapped_column(String(64), nullable=False)
    trace_summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


class ArenaScenario(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 6: Reproducible synthetic Red-Team/Blue-Team multi-agent security scenario."""

    __tablename__ = "arena_scenarios"
    __table_args__ = (UniqueConstraint("organization_id", "scenario_key", name="uq_arena_org_scenario_key"),)

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scenario_key: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), default="HIGH", nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    red_team_objective: Mapped[str] = mapped_column(Text, nullable=False)
    blue_team_control: Mapped[str] = mapped_column(Text, nullable=False)
    scenario_spec_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class ArenaExecutionRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """V7 Milestone 6: Executed Red-Team/Blue-Team scenario trace and defense verdict."""

    __tablename__ = "arena_execution_runs"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scenario_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("arena_scenarios.id"), nullable=True)
    scenario_key: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    defense_mode: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    red_team_outcome: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    blue_team_verdict: Mapped[str] = mapped_column(String(64), nullable=False)
    attack_steps_total: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attack_steps_blocked: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unsafe_effects_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    compositional_violations_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    merkle_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    transcript_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    evidence_summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)


APPEND_ONLY_MODELS = (PolicyDecision, ProvenanceEvent, ExecutionEvent, EffectRecord)


@event.listens_for(Session, "before_flush")
def _enforce_append_only(session: Session, _flush_context, _instances) -> None:
    """Block UPDATE and DELETE mutations on append-only audit tables at the ORM layer."""
    for obj in session.dirty:
        if isinstance(obj, APPEND_ONLY_MODELS) and session.is_modified(obj, include_collections=False):
            raise AppendOnlyViolationError(
                f"Cannot modify append-only record {type(obj).__name__}({getattr(obj, 'id', '?')})"
            )
    for obj in session.deleted:
        if isinstance(obj, APPEND_ONLY_MODELS):
            raise AppendOnlyViolationError(
                f"Cannot delete append-only record {type(obj).__name__}({getattr(obj, 'id', '?')})"
            )
