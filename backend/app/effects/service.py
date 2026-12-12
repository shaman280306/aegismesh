"""Effect verification service recording before/after SHA-256 resource state hashes."""

from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.database.models import EffectRecord


class EffectService:
    @staticmethod
    def record_effect(
        db: Session,
        organization_id: str,
        execution_event_id: str,
        resource_uri: str,
        before_state_hash: str,
        after_state_hash: str,
        state_diff_summary: dict[str, Any] | None = None,
        verified_by: str = "SANDBOX_STATE_VERIFIER",
    ) -> EffectRecord:
        state_mutated = before_state_hash != after_state_hash
        record = HashChainService.append_record(
            db,
            EffectRecord,
            organization_id=organization_id,
            execution_event_id=execution_event_id,
            resource_uri=resource_uri,
            before_state_hash=before_state_hash,
            after_state_hash=after_state_hash,
            state_mutated=state_mutated,
            state_diff_summary=state_diff_summary or {},
            verified_by=verified_by,
        )
        db.commit()
        db.refresh(record)
        return record

    @staticmethod
    def list_effects(
        db: Session,
        organization_id: str,
        task_id: str | None = None,
        resource_uri: str | None = None,
    ) -> list[EffectRecord]:
        from app.database.models import ExecutionEvent

        query = db.query(EffectRecord).filter(EffectRecord.organization_id == organization_id)
        if resource_uri:
            query = query.filter(EffectRecord.resource_uri == resource_uri)
        if task_id:
            exec_ids = [
                r[0]
                for r in db.query(ExecutionEvent.id)
                .filter(ExecutionEvent.organization_id == organization_id, ExecutionEvent.task_id == task_id)
                .all()
            ]
            query = query.filter(EffectRecord.execution_event_id.in_(exec_ids or ["_none_"]))
        return query.order_by(EffectRecord.created_at.desc()).all()
