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
from app.core.telemetry import get_telemetry
from app.database.models import ExecutionEvent
from app.effects.service import EffectService

_DEFAULT_SANDBOX = SandboxStore()


def get_sandbox_store() -> SandboxStore:
    return _DEFAULT_SANDBOX


class ExecutionService:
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

        tool_output: Any = None
        diff_summary: dict[str, Any] = {"operation": action, "blocked": eval_result.decision != "ALLOW"}

        if eval_result.decision == "ALLOW":
            try:
                exec_res = store.execute_action(action, resource, payload)
                tool_output = exec_res["result"]
                diff_summary = exec_res["diff"]
                exec_status = "EXECUTED"
            except Exception as exc:
                exec_status = "FAILED"
                diff_summary = {"operation": action, "error": str(exc)}
        elif eval_result.decision == "REQUIRE_APPROVAL":
            exec_status = "PENDING_APPROVAL"
        else:
            exec_status = "BLOCKED_BY_POLICY"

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
        }

    @staticmethod
    def list_executions(db: Session, organization_id: str, task_id: str | None = None) -> list[ExecutionEvent]:
        query = db.query(ExecutionEvent).filter(ExecutionEvent.organization_id == organization_id)
        if task_id:
            query = query.filter(ExecutionEvent.task_id == task_id)
        return query.order_by(ExecutionEvent.created_at.desc()).all()
