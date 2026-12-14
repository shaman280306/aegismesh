"""API v1 endpoints for V7 Merkle Transparency Log & External Witness verification."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, require_role
from app.database.session import get_db
from app.transparency.transparency_service import TransparencyService

router = APIRouter(prefix="/transparency", tags=["transparency"])
_svc = TransparencyService()


class AppendLeafRequest(BaseModel):
    organization_id: str | None = None
    log_id: str = Field(default="aegismesh-audit-log", max_length=128)
    source_table: str = Field(default="custom_audit_event", max_length=64)
    source_record_id: str = Field(..., min_length=1, max_length=64)
    canonical_payload: dict[str, Any] = Field(default_factory=dict)


class CreateCheckpointRequest(BaseModel):
    organization_id: str | None = None
    log_id: str = Field(default="aegismesh-audit-log", max_length=128)
    sync_audit_records: bool = True


@router.post("/sync")
def sync_audit_leaves(
    organization_id: str | None = Query(default=None),
    log_id: str = Query(default="aegismesh-audit-log"),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    return _svc.sync_from_audit_tables(db, organization_id=org_id, log_id=log_id)


@router.post("/leaves")
def append_merkle_leaf(
    req: AppendLeafRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, req.organization_id)
    entry = _svc.append_record(
        db,
        organization_id=org_id,
        source_table=req.source_table,
        source_record_id=req.source_record_id,
        canonical_payload=req.canonical_payload,
        log_id=req.log_id,
    )
    return {
        "id": entry.id,
        "log_id": entry.log_id,
        "leaf_index": entry.leaf_index,
        "source_table": entry.source_table,
        "source_record_id": entry.source_record_id,
        "leaf_hash": entry.leaf_hash,
        "created_at": entry.created_at.isoformat(),
    }


@router.get("/leaves")
def list_merkle_leaves(
    organization_id: str | None = Query(default=None),
    log_id: str = Query(default="aegismesh-audit-log"),
    limit: int = Query(default=100, ge=1, le=500),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    rows = _svc.list_entries(db, organization_id=org_id, log_id=log_id, limit=limit)
    return [
        {
            "id": r.id,
            "log_id": r.log_id,
            "leaf_index": r.leaf_index,
            "source_table": r.source_table,
            "source_record_id": r.source_record_id,
            "canonical_payload": r.canonical_payload,
            "leaf_hash": r.leaf_hash,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/checkpoints")
def create_signed_checkpoint(
    req: CreateCheckpointRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, req.organization_id)
    return _svc.create_checkpoint(
        db,
        organization_id=org_id,
        log_id=req.log_id,
        sync_audit_records=req.sync_audit_records,
    )


@router.get("/checkpoints")
def list_signed_checkpoints(
    organization_id: str | None = Query(default=None),
    log_id: str = Query(default="aegismesh-audit-log"),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    return _svc.list_checkpoints(db, organization_id=org_id, log_id=log_id)


@router.get("/witnesses")
def list_witness_records(
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    return _svc.list_witness_records(db, organization_id=org_id)


@router.get("/inclusion-proof/{leaf_index}")
def get_inclusion_proof(
    leaf_index: int,
    organization_id: str | None = Query(default=None),
    log_id: str = Query(default="aegismesh-audit-log"),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    try:
        return _svc.get_inclusion_proof(db, organization_id=org_id, leaf_index=leaf_index, log_id=log_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/consistency-proof")
def get_consistency_proof(
    first_size: int = Query(..., ge=0),
    second_size: int = Query(..., ge=0),
    organization_id: str | None = Query(default=None),
    log_id: str = Query(default="aegismesh-audit-log"),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    try:
        return _svc.get_consistency_proof(
            db,
            organization_id=org_id,
            first_size=first_size,
            second_size=second_size,
            log_id=log_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/verify")
def verify_transparency_integrity(
    organization_id: str | None = Query(default=None),
    log_id: str = Query(default="aegismesh-audit-log"),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    return _svc.verify_integrity(db, organization_id=org_id, log_id=log_id)


@router.post("/simulate-split-view")
def simulate_split_view_check(
    log_id: str = Query(default="aegismesh-audit-log"),
    _actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
) -> dict[str, Any]:
    return _svc.simulate_gossip_split_view_demo(log_id=log_id)
