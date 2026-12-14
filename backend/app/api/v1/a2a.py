"""A2A Mutual-Auth Message Bus & Shared Memory Poisoning Guard endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.a2a.service import A2AMeshService
from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_scope
from app.database.session import get_db

router = APIRouter(prefix="/a2a", tags=["a2a"])


class SendA2AMessageRequest(BaseModel):
    organization_id: str
    task_id: str
    sender_agent_id: str
    recipient_agent_id: str
    seq_num: int
    message_type: str = "EVIDENCE_HANDOFF"
    payload_json: dict[str, Any] = Field(default_factory=dict)
    signature_b64: str | None = None
    integrity_label: str = "VERIFIED_INTERNAL"


class WriteSharedMemoryRequest(BaseModel):
    organization_id: str
    task_id: str
    writer_agent_id: str
    memory_key: str
    memory_value: dict[str, Any] = Field(default_factory=dict)


@router.get("/cards")
def get_agent_cards(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return A2AMeshService.list_agent_cards(db, organization_id)


@router.post("/send")
def send_a2a_message(
    body: SendA2AMessageRequest,
    actor: CurrentActor = Depends(require_scope("a2a:send")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return A2AMeshService.send_message(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        sender_agent_id=body.sender_agent_id,
        recipient_agent_id=body.recipient_agent_id,
        seq_num=body.seq_num,
        message_type=body.message_type,
        payload_json=body.payload_json,
        signature_b64=body.signature_b64,
        integrity_label=body.integrity_label,
    )


@router.get("/messages")
def list_a2a_messages(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return A2AMeshService.list_messages(db, organization_id, task_id=task_id)


@router.post("/memory")
def write_shared_memory(
    body: WriteSharedMemoryRequest,
    actor: CurrentActor = Depends(require_scope("memory:write")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return A2AMeshService.write_shared_memory(
        db=db,
        organization_id=body.organization_id,
        task_id=body.task_id,
        writer_agent_id=body.writer_agent_id,
        memory_key=body.memory_key,
        memory_value=body.memory_value,
    )


@router.get("/memory")
def list_shared_memory(
    organization_id: str = Query(...),
    task_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return A2AMeshService.list_shared_memory(db, organization_id, task_id=task_id)
