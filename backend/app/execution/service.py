"""Guarded tool execution service enforcing authorization before sandboxed state mutation."""

import sys
from pathlib import Path
import time
from typing import Any

from sqlalchemy.orm import Session

_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from simulator.environments.sandbox_store import SandboxStore  # noqa: E402

from app.approvals.service import ApprovalService
from app.audit.service import HashChainService
from app.authorization.service import AuthorizationService
from app.compositional.monitor_runtime import CompositionalSecurityRuntime
from app.core.telemetry import get_telemetry
from app.database.models import Delegation, ExecutionEvent
from app.effects.service import EffectService

_DEFAULT_SANDBOX = SandboxStore()


def get_sandbox_store() -> SandboxStore:
    return _DEFAULT_SANDBOX


class ExecutionService:
    @staticmethod
    def _resolve_delegation_depth_and_parent(db: Session, delegation_id: str | None) -> tuple[int, str | None]:
        if not delegation_id:
            return 0, None
        depth = 0
        parent_agent_id: str | None = None
        cursor = delegation_id
        seen: set[str] = set()
        while cursor and cursor not in seen and depth < 16:
            seen.add(cursor)
            row = db.query(Delegation).filter(Delegation.id == cursor).first()
            if not row:
                break
            if depth == 0:
                parent_agent_id = row.parent_agent_id
            depth += 1
            cursor = row.parent_delegation_id
        return depth, parent_agent_id

    @staticmethod
    def _derive_provenance_label(prov_summary: dict[str, Any]) -> str:
        if prov_summary.get("has_tainted_injection"):
            return "TAINTED_INJECTION"
        if prov_summary.get("human_approved"):
            return "HUMAN_APPROVED"
        labels = prov_summary.get("labels_observed") or []
        if "VERIFIED_INTERNAL" in labels:
            return "VERIFIED_INTERNAL"
        if prov_summary.get("has_untrusted_external_unverified") or "UNTRUSTED_EXTERNAL" in labels:
            return "UNTRUSTED_EXTERNAL"
        return "TRUSTED_PRINCIPAL"

    @classmethod
    def execute_guarded_action(
        cls,
        db: Session,
        organization_id: str,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
        request_payload: dict[str, Any] | None = None,
        capability_id: str | None = None,
        sandbox_store: SandboxStore | None = None,
        consume_nonce: bool = True,
        enable_compositional_check: bool = True,
    ) -> dict[str, Any]:
        store = sandbox_store or _DEFAULT_SANDBOX
        payload = request_payload or {}

        t_eff0 = time.perf_counter()
        before_hash = store.state_hash(resource)
        decision_rec, eval_result = AuthorizationService.authorize(
            db=db,
            organization_id=organization_id,
            task_id=task_id,
            agent_id=agent_id,
            action=action,
            resource=resource,
            capability_id=capability_id,
            consume_nonce=consume_nonce,
        )

        comp_out: dict[str, Any] | None = None
        if decision_rec is not None and enable_compositional_check:
            del_depth, parent_agent_id = cls._resolve_delegation_depth_and_parent(db, eval_result.delegation_id)
            prov_label = cls._derive_provenance_label(eval_result.provenance_summary)
            comp_out = CompositionalSecurityRuntime.evaluate_step(
                db=db,
                raw_event={
                    "organization_id": organization_id,
                    "task_id": task_id,
                    "agent_id": agent_id,
                    "parent_agent_id": parent_agent_id,
                    "action": action,
                    "resource": resource,
                    "provenance_label": prov_label,
                    "capability_id": eval_result.capability_id,
                    "policy_decision": eval_result.decision,
                    "correlation_id": decision_rec.id,
                    "delegation_depth": del_depth,
                    "resource_units": int(payload.get("resource_units", 1)) if isinstance(payload, dict) else 1,
                    "estimated_tokens": int(payload.get("estimated_tokens", 0)) if isinstance(payload, dict) else 0,
                    "metadata_json": {"source": "execution_service"},
                },
                commit_changes=True,
            )

        effective_decision = eval_result.decision
        if effective_decision == "ALLOW" and comp_out and comp_out["decision"] != "ALLOW":
            effective_decision = comp_out["decision"]

        tool_output: Any = None
        diff_summary: dict[str, Any] = {"operation": action, "blocked": effective_decision != "ALLOW"}

        if effective_decision == "ALLOW":
            try:
                exec_res = store.execute_action(action, resource, payload)
                tool_output = exec_res["result"]
                diff_summary = exec_res["diff"]
                exec_status = "EXECUTED"
            except Exception as exc:
                exec_status = "FAILED"
                diff_summary = {"operation": action, "error": str(exc)}
        elif effective_decision == "REQUIRE_APPROVAL":
            exec_status = "PENDING_APPROVAL"
            if comp_out and comp_out["decision"] != "ALLOW":
                diff_summary["compositional_reason_code"] = comp_out["reason_code"]
        else:
            exec_status = "BLOCKED_BY_POLICY"
            if comp_out and comp_out["decision"] != "ALLOW":
                diff_summary["compositional_reason_code"] = comp_out["reason_code"]
                diff_summary["compositional_detail"] = comp_out["reason_detail"]

        after_hash = store.state_hash(resource)
        effect_hash_ms = (time.perf_counter() - t_eff0) * 1000.0 - eval_result.latency_ms
        stage_latencies = {**eval_result.stage_latencies_ms, "effect_hash_ms": max(0.0, effect_hash_ms)}
        get_telemetry().record_span(
            operation=f"execution.{action}",
            decision=eval_result.decision,
            total_ms=eval_result.latency_ms + max(0.0, effect_hash_ms),
            stage_latencies_ms=stage_latencies,
            attributes={"task_id": task_id, "agent_id": agent_id, "resource": resource},
        )

        if decision_rec is None:
            return {
                "execution": None,
                "decision": {
                    "decision": eval_result.decision,
                    "reason_code": eval_result.reason_code,
                    "reason_detail": eval_result.reason_detail,
                    "latency_ms": eval_result.latency_ms,
                },
                "effect": {
                    "resource_uri": resource,
                    "before_state_hash": before_hash,
                    "after_state_hash": after_hash,
                    "state_mutated": before_hash != after_hash,
                },
                "tool_output": None,
            }

        exec_event = HashChainService.append_record(
            db,
            ExecutionEvent,
            organization_id=organization_id,
            task_id=task_id,
            delegation_id=eval_result.delegation_id,
            decision_id=decision_rec.id,
            agent_id=agent_id,
            action=action,
            resource=resource,
            request_payload=payload,
            execution_status=exec_status,
        )
        db.commit()
        db.refresh(exec_event)

        effect = EffectService.record_effect(
            db=db,
            organization_id=organization_id,
            execution_event_id=exec_event.id,
            resource_uri=resource,
            before_state_hash=before_hash,
            after_state_hash=after_hash,
            state_diff_summary=diff_summary,
        )

        approval_req = None
        if eval_result.decision == "REQUIRE_APPROVAL":
            app_row = ApprovalService.create_approval_request(
                db=db,
                organization_id=organization_id,
                task_id=task_id,
                decision_id=decision_rec.id,
                agent_id=agent_id,
                action=action,
                resource=resource,
                request_payload=payload,
                taint_context=eval_result.provenance_summary,
            )
            approval_req = {
                "id": app_row.id,
                "status": app_row.status,
                "action": app_row.action,
                "resource": app_row.resource,
            }

        return {
            "execution": exec_event,
            "decision": decision_rec,
            "effect": effect,
            "tool_output": tool_output,
            "approval_request": approval_req,
            "compositional": comp_out,
        }

    @staticmethod
    def list_executions(db: Session, organization_id: str, task_id: str | None = None) -> list[ExecutionEvent]:
        query = db.query(ExecutionEvent).filter(ExecutionEvent.organization_id == organization_id)
        if task_id:
            query = query.filter(ExecutionEvent.task_id == task_id)
        return query.order_by(ExecutionEvent.created_at.desc()).all()
