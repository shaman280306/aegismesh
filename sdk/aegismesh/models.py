"""Typed SDK models mirroring AegisMesh Control Plane schemas."""

from typing import Any
from pydantic import BaseModel, Field


class AuthorizationDecision(BaseModel):
    decision_id: str | None = None
    decision: str
    reason_code: str
    reason_detail: str
    violated_rules: list[str] = Field(default_factory=list)
    capability_id: str | None = None
    delegation_id: str | None = None
    latency_ms: float = 0.0
    record_hash: str | None = None


class EffectVerification(BaseModel):
    id: str | None = None
    resource_uri: str
    before_state_hash: str
    after_state_hash: str
    state_mutated: bool
    verified_by: str = "SANDBOX_STATE_VERIFIER"


class ExecutionResult(BaseModel):
    execution: dict[str, Any] | None = None
    decision: dict[str, Any]
    effect: dict[str, Any]
    tool_output: Any = None
