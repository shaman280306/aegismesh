"""Append-only SHA-256 hash-chain audit service and integrity verifier."""

import threading
from typing import Any, TypeVar

from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.exceptions import AppendOnlyViolationError
from app.core.security import sha256_hex
from app.database.base import new_uuid, utc_now
from app.database.models import (
    APPEND_ONLY_MODELS,
    EffectRecord,
    ExecutionEvent,
    PolicyDecision,
    ProvenanceEvent,
)

GENESIS_HASH = "GENESIS_0000000000000000"
T = TypeVar("T", PolicyDecision, ProvenanceEvent, ExecutionEvent, EffectRecord)

_CHAIN_LOCK = threading.RLock()
_CHAIN_TAIL_CACHE: dict[tuple[int, str, str], str] = {}


def clear_chain_tail_cache() -> None:
    """Clear cached chain tails (called when database engine resets)."""
    with _CHAIN_LOCK:
        _CHAIN_TAIL_CACHE.clear()


@event.listens_for(Session, "after_rollback")
def _clear_uncommitted_chain_tails(session: Session) -> None:
    """Evict uncommitted chain tails on transaction rollback so subsequent appends never link to rolled-back rows."""
    touched = session.info.pop("_aegis_touched_chain_keys", None)
    if touched:
        with _CHAIN_LOCK:
            for cache_key in touched:
                _CHAIN_TAIL_CACHE.pop(cache_key, None)


@event.listens_for(Session, "after_commit")
def _clear_session_chain_tracking(session: Session) -> None:
    session.info.pop("_aegis_touched_chain_keys", None)


def _extract_canonical_fields(record: Any) -> dict[str, Any]:
    if isinstance(record, PolicyDecision):
        return {
            "id": record.id,
            "organization_id": record.organization_id,
            "task_id": record.task_id,
            "principal_agent_id": record.principal_agent_id,
            "capability_id": record.capability_id,
            "action": record.action,
            "resource": record.resource,
            "provenance_summary": record.provenance_summary,
            "decision": record.decision,
            "reason_code": record.reason_code,
            "reason_detail": record.reason_detail,
            "latency_ms": round(float(record.latency_ms), 6),
            "created_at": record.created_at,
        }
    if isinstance(record, ProvenanceEvent):
        return {
            "id": record.id,
            "organization_id": record.organization_id,
            "task_id": record.task_id,
            "source_type": record.source_type,
            "source_id": record.source_id,
            "destination_agent_id": record.destination_agent_id,
            "edge_type": record.edge_type,
            "integrity_label": record.integrity_label,
            "payload_hash": record.payload_hash,
            "created_at": record.created_at,
        }
    if isinstance(record, ExecutionEvent):
        return {
            "id": record.id,
            "organization_id": record.organization_id,
            "task_id": record.task_id,
            "delegation_id": record.delegation_id,
            "decision_id": record.decision_id,
            "agent_id": record.agent_id,
            "action": record.action,
            "resource": record.resource,
            "request_payload": record.request_payload,
            "execution_status": record.execution_status,
            "created_at": record.created_at,
        }
    if isinstance(record, EffectRecord):
        return {
            "id": record.id,
            "organization_id": record.organization_id,
            "execution_event_id": record.execution_event_id,
            "resource_uri": record.resource_uri,
            "before_state_hash": record.before_state_hash,
            "after_state_hash": record.after_state_hash,
            "state_mutated": bool(record.state_mutated),
            "state_diff_summary": record.state_diff_summary,
            "verified_by": record.verified_by,
            "created_at": record.created_at,
        }
    raise TypeError(f"Unsupported append-only model: {type(record).__name__}")


def compute_record_hash(table_name: str, prev_hash: str, record: Any) -> str:
    payload = {
        "table": table_name,
        "prev_hash": prev_hash,
        "fields": _extract_canonical_fields(record),
    }
    return sha256_hex(payload)


class HashChainService:
    """Thread-safe append-only ledger writer and SHA-256 chain verifier."""

    @staticmethod
    def append_record(db: Session, model_cls: type[T], **kwargs: Any) -> T:
        if model_cls not in APPEND_ONLY_MODELS:
            raise AppendOnlyViolationError(f"{model_cls.__name__} is not an append-only ledger table")

        organization_id = kwargs["organization_id"]
        bind_id = id(db.get_bind())
        cache_key = (bind_id, model_cls.__tablename__, organization_id)

        with _CHAIN_LOCK:
            kwargs.setdefault("id", new_uuid())
            kwargs.setdefault("created_at", utc_now())

            prev_hash = _CHAIN_TAIL_CACHE.get(cache_key)
            if prev_hash is None:
                rows = (
                    db.query(model_cls)
                    .filter(model_cls.organization_id == organization_id)
                    .all()
                )
                if not rows:
                    prev_hash = GENESIS_HASH
                else:
                    referenced_prevs = {r.prev_hash for r in rows}
                    tails = [r for r in rows if r.record_hash not in referenced_prevs]
                    if tails:
                        tails.sort(key=lambda r: (r.created_at, r.id))
                        prev_hash = tails[-1].record_hash
                    else:
                        rows.sort(key=lambda r: (r.created_at, r.id))
                        prev_hash = rows[-1].record_hash

            record = model_cls(**kwargs, prev_hash=prev_hash, record_hash="pending")
            record.record_hash = compute_record_hash(model_cls.__tablename__, prev_hash, record)
            _CHAIN_TAIL_CACHE[cache_key] = record.record_hash
            db.info.setdefault("_aegis_touched_chain_keys", set()).add(cache_key)

        # Flush outside _CHAIN_LOCK to prevent AB-BA lock inversion with SQLite write locks
        db.add(record)
        db.flush()
        return record

    @staticmethod
    def block_mutation(action: str, model_cls: type[Any]) -> None:
        raise AppendOnlyViolationError(f"{action} is strictly forbidden on append-only table {model_cls.__tablename__}")

    @staticmethod
    def verify_table_chain(
        db: Session,
        model_cls: type[T],
        organization_id: str | None = None,
    ) -> dict[str, Any]:
        query = db.query(model_cls)
        if organization_id is not None:
            query = query.filter(model_cls.organization_id == organization_id)
        rows = query.populate_existing().all()

        by_org: dict[str, list[T]] = {}
        for row in rows:
            by_org.setdefault(row.organization_id, []).append(row)

        errors: list[dict[str, str]] = []
        verified_count = 0

        for org_id, org_rows in by_org.items():
            by_prev: dict[str, list[T]] = {}
            for row in org_rows:
                expected_hash = compute_record_hash(model_cls.__tablename__, row.prev_hash, row)
                if row.record_hash != expected_hash:
                    errors.append(
                        {
                            "table": model_cls.__tablename__,
                            "organization_id": org_id,
                            "record_id": row.id,
                            "error": "RECORD_HASH_MISMATCH",
                        }
                    )
                by_prev.setdefault(row.prev_hash, []).append(row)

            visited_ids: set[str] = set()
            cursor_hash = GENESIS_HASH
            while cursor_hash in by_prev:
                candidates = by_prev[cursor_hash]
                if len(candidates) != 1:
                    errors.append(
                        {
                            "table": model_cls.__tablename__,
                            "organization_id": org_id,
                            "record_id": candidates[0].id,
                            "error": "CHAIN_FORK_DETECTED",
                        }
                    )
                    break
                node = candidates[0]
                if node.id in visited_ids:
                    errors.append(
                        {
                            "table": model_cls.__tablename__,
                            "organization_id": org_id,
                            "record_id": node.id,
                            "error": "CHAIN_CYCLE_DETECTED",
                        }
                    )
                    break
                visited_ids.add(node.id)
                cursor_hash = node.record_hash

            if len(visited_ids) != len(org_rows):
                unlinked = [r.id for r in org_rows if r.id not in visited_ids]
                for uid in unlinked:
                    errors.append(
                        {
                            "table": model_cls.__tablename__,
                            "organization_id": org_id,
                            "record_id": uid,
                            "error": "BROKEN_CHAIN_LINK",
                        }
                    )
            verified_count += len(org_rows)

        return {
            "table": model_cls.__tablename__,
            "total_records": len(rows),
            "verified_records": verified_count if not errors else max(0, verified_count - len(errors)),
            "valid": len(errors) == 0,
            "errors": errors,
        }

    @classmethod
    def verify_all_chains(cls, db: Session, organization_id: str | None = None) -> dict[str, Any]:
        tables = [cls.verify_table_chain(db, model_cls, organization_id) for model_cls in APPEND_ONLY_MODELS]
        all_valid = all(t["valid"] for t in tables)
        total_records = sum(t["total_records"] for t in tables)
        return {
            "valid": all_valid,
            "total_records": total_records,
            "tables": tables,
        }
