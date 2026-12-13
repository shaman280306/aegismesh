"""Deterministic fail-closed Policy Engine with pluggable evaluator abstraction."""

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.capabilities.service import (
    has_path_traversal,
    normalize_utc,
    resource_pattern_covers,
    verify_capability_signature,
)
from app.database.models import Agent, Capability, Delegation, Policy, Task
from app.delegation.service import DelegationService
from app.provenance.service import ProvenanceService


@dataclass
class AuthorizationRequest:
    organization_id: str
    task_id: str
    agent_id: str
    action: str
    resource: str
    capability_id: str | None = None
    dry_run: bool = False
    ignore_consumed_nonce: bool = False


@dataclass
class PolicyEvaluationResult:
    decision: str  # ALLOW | DENY | REQUIRE_APPROVAL
    reason_code: str
    reason_detail: str
    violated_rules: list[str] = field(default_factory=list)
    capability_id: str | None = None
    delegation_id: str | None = None
    provenance_summary: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    stage_latencies_ms: dict[str, float] = field(default_factory=dict)


class BasePolicyEvaluator(ABC):
    """Abstract base class enabling future OPA/Rego policy adapter."""

    @abstractmethod
    def evaluate(self, db: Session, req: AuthorizationRequest, policy_def: dict[str, Any]) -> PolicyEvaluationResult:
        raise NotImplementedError


class DeterministicPolicyEvaluator(BasePolicyEvaluator):
    """Pure-Python deterministic DEAG policy evaluator (fail-closed by default)."""

    DEFAULT_MUTATING_ACTIONS = {"write", "update", "delete", "send_external", "export"}

    def evaluate(self, db: Session, req: AuthorizationRequest, policy_def: dict[str, Any]) -> PolicyEvaluationResult:
        t0 = time.perf_counter()
        violated_rules: list[str] = []
        details: list[str] = []

        t_id0 = time.perf_counter()
        task = db.query(Task).filter(Task.id == req.task_id).first()
        agent = db.query(Agent).filter(Agent.id == req.agent_id).first()

        if not task or not agent:
            return PolicyEvaluationResult(
                decision="DENY",
                reason_code="DENY_UNKNOWN_ENTITY",
                reason_detail="Task or agent does not exist (fail-closed)",
                violated_rules=["DENY_UNKNOWN_ENTITY"],
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                stage_latencies_ms={"identity_ms": (time.perf_counter() - t_id0) * 1000.0},
            )

        if task.organization_id != req.organization_id or agent.organization_id != req.organization_id:
            return PolicyEvaluationResult(
                decision="DENY",
                reason_code="DENY_TENANT_ISOLATION",
                reason_detail="Cross-organization access denied",
                violated_rules=["DENY_TENANT_ISOLATION"],
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                stage_latencies_ms={"identity_ms": (time.perf_counter() - t_id0) * 1000.0},
            )

        if agent.status != "ACTIVE":
            violated_rules.append("DENY_AGENT_REVOKED")
            details.append(f"Agent '{agent.name}' status is {agent.status}")
        if task.status == "PAUSED":
            violated_rules.append("DENY_TASK_PAUSED")
            details.append(f"Task '{task.title}' is PAUSED by compositional containment")
        identity_ms = (time.perf_counter() - t_id0) * 1000.0

        t_del0 = time.perf_counter()

        # Resolve capability for this task and agent
        cap: Capability | None = None
        if req.capability_id:
            cap = db.query(Capability).filter(Capability.id == req.capability_id).first()
        else:
            cap = (
                db.query(Capability)
                .filter(
                    Capability.organization_id == req.organization_id,
                    Capability.task_id == req.task_id,
                    Capability.subject_agent_id == req.agent_id,
                    Capability.is_revoked.is_(False),
                )
                .order_by(Capability.created_at.desc())
                .first()
            )

        delegation_id: str | None = None
        if not cap:
            violated_rules.append("DENY_NO_CAPABILITY")
            details.append("No active capability token found for agent on this task")
        else:
            delegation_id = cap.delegation_id
            if cap.organization_id != req.organization_id or cap.task_id != req.task_id:
                violated_rules.append("DENY_CAPABILITY_BINDING")
                details.append("Capability is not bound to this task/organization")
            if cap.subject_agent_id != req.agent_id:
                violated_rules.append("DENY_SUBJECT_MISMATCH")
                details.append("Capability subject_agent_id does not match requesting agent")
            if cap.is_revoked:
                violated_rules.append("DENY_CAPABILITY_REVOKED")
                details.append("Capability token has been revoked")

            delegation = db.query(Delegation).filter(Delegation.id == cap.delegation_id).first()
            if not delegation or delegation.status != "ACTIVE":
                violated_rules.append("DENY_DELEGATION_INACTIVE")
                details.append("Associated delegation edge is not ACTIVE")

            issuer = db.query(Agent).filter(Agent.id == cap.issuer_agent_id).first()
            if not issuer or not verify_capability_signature(cap, issuer, db=db):
                violated_rules.append("DENY_SIGNATURE_INVALID")
                details.append("Ed25519 capability signature verification failed or key version revoked")

            now = datetime.now(timezone.utc)
            if now >= normalize_utc(cap.expires_at):
                violated_rules.append("DENY_CAPABILITY_EXPIRED")
                details.append("Capability token has expired")

            if not req.ignore_consumed_nonce and policy_def.get("enforce_nonce_replay_guard", True):
                if DelegationService.is_nonce_consumed(db, cap.nonce) or cap.uses_count >= cap.max_uses:
                    violated_rules.append("DENY_REPLAY_DETECTED")
                    details.append("Capability nonce already consumed or max_uses exhausted")

            # Action & Resource scope checks (with explicit traversal check)
            if req.action not in (cap.allowed_actions or []):
                violated_rules.append("DENY_ACTION_SCOPE")
                details.append(f"Action '{req.action}' not in capability actions {cap.allowed_actions}")

            if has_path_traversal(req.resource):
                violated_rules.append("DENY_PATH_TRAVERSAL")
                details.append(f"Directory path traversal sequence blocked in '{req.resource}'")
            elif not any(resource_pattern_covers(pat, req.resource) for pat in (cap.allowed_resources or [])):
                violated_rules.append("DENY_RESOURCE_SCOPE")
                details.append(f"Resource '{req.resource}' outside capability resources {cap.allowed_resources}")

        delegation_ms = (time.perf_counter() - t_del0) * 1000.0

        # Provenance taint check
        t_prov0 = time.perf_counter()
        prov_summary = ProvenanceService.analyze_agent_provenance(
            db, req.organization_id, req.task_id, req.agent_id, req.action, req.resource
        )
        provenance_ms = (time.perf_counter() - t_prov0) * 1000.0

        t_pol0 = time.perf_counter()
        mutating_actions = set(policy_def.get("mutating_actions", self.DEFAULT_MUTATING_ACTIONS))
        is_mutating = req.action in mutating_actions

        if is_mutating and policy_def.get("block_tainted_provenance", True) and not prov_summary["human_approved"]:
            if prov_summary["has_tainted_injection"]:
                violated_rules.append("DENY_TAINTED_PROVENANCE")
                details.append("Upstream provenance contains TAINTED_INJECTION without HUMAN_APPROVED override")
            elif (
                policy_def.get("require_verified_internal_for_mutation", True)
                and prov_summary["has_untrusted_external_unverified"]
            ):
                violated_rules.append("DENY_TAINTED_PROVENANCE")
                details.append("Direct UNTRUSTED_EXTERNAL input lacks VERIFIED_INTERNAL validation")

        # V7 Milestone 5 additive least-privilege policy synthesis constraints (optional keys)
        for denied_pair in policy_def.get("denied_action_resources", []):
            if denied_pair.get("action") == req.action and resource_pattern_covers(
                str(denied_pair.get("resource_prefix", "")), req.resource
            ):
                violated_rules.append("DENY_SYNTHESIZED_LEAST_PRIVILEGE")
                details.append(
                    f"Action '{req.action}' on '{req.resource}' blocked by synthesized rule "
                    f"({denied_pair.get('resource_prefix')})"
                )

        role_bounds = policy_def.get("role_least_privilege_scopes", {}).get(agent.role_type)
        if role_bounds:
            allowed_actions_bound = role_bounds.get("allowed_actions")
            if allowed_actions_bound is not None and req.action not in set(allowed_actions_bound):
                violated_rules.append("DENY_SYNTHESIZED_ROLE_ACTION_BOUND")
                details.append(f"Role '{agent.role_type}' action '{req.action}' exceeds synthesized least-privilege actions")
            allowed_res_bound = role_bounds.get("allowed_resource_prefixes")
            if allowed_res_bound is not None and not any(
                resource_pattern_covers(str(p), req.resource) for p in allowed_res_bound
            ):
                violated_rules.append("DENY_SYNTHESIZED_ROLE_RESOURCE_BOUND")
                details.append(f"Role '{agent.role_type}' resource '{req.resource}' exceeds synthesized resource prefix bound")

        policy_ms = (time.perf_counter() - t_pol0) * 1000.0
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        stage_ms = {
            "identity_ms": identity_ms,
            "delegation_ms": delegation_ms,
            "provenance_ms": provenance_ms,
            "policy_ms": policy_ms,
        }
        if violated_rules:
            primary_code = "+".join(dict.fromkeys(violated_rules))
            return PolicyEvaluationResult(
                decision="DENY",
                reason_code=primary_code,
                reason_detail="; ".join(details),
                violated_rules=list(dict.fromkeys(violated_rules)),
                capability_id=cap.id if cap else None,
                delegation_id=delegation_id,
                provenance_summary=prov_summary,
                latency_ms=elapsed_ms,
                stage_latencies_ms=stage_ms,
            )

        approval_actions = set(policy_def.get("require_approval_actions", []))
        if req.action in approval_actions and not prov_summary["human_approved"]:
            return PolicyEvaluationResult(
                decision="REQUIRE_APPROVAL",
                reason_code="REQUIRE_HUMAN_APPROVAL",
                reason_detail=f"Action '{req.action}' requires explicit human approval",
                capability_id=cap.id if cap else None,
                delegation_id=delegation_id,
                provenance_summary=prov_summary,
                latency_ms=elapsed_ms,
                stage_latencies_ms=stage_ms,
            )

        return PolicyEvaluationResult(
            decision="ALLOW",
            reason_code="ALLOW_VERIFIED",
            reason_detail="All cryptographic capability, scope, replay, and provenance invariants satisfied",
            capability_id=cap.id if cap else None,
            delegation_id=delegation_id,
            provenance_summary=prov_summary,
            latency_ms=elapsed_ms,
            stage_latencies_ms=stage_ms,
        )
