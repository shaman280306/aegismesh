"""Real-time SSE telemetry stream and OWASP Agentic Top 10 (2026) posture matrix."""

import asyncio
from datetime import datetime, timezone
import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, get_current_actor

from app.database.models import (
    A2AMessage,
    EffectRecord,
    KnowledgeDocument,
    McpToolManifest,
    PolicyDecision,
    SecurityAlert,
    SharedMemoryEntry,
)
from app.database.session import get_db, get_session_factory

router = APIRouter(prefix="/stream", tags=["stream"])


def compute_owasp_posture(db: Session, organization_id: str) -> list[dict[str, Any]]:
    """Compute live OWASP Agentic Top 10 (2026) ASI01-ASI06 posture from persisted telemetry."""
    alerts = db.query(SecurityAlert).filter(SecurityAlert.organization_id == organization_id).all()
    decisions = db.query(PolicyDecision).filter(PolicyDecision.organization_id == organization_id).all()
    a2a_msgs = db.query(A2AMessage).filter(A2AMessage.organization_id == organization_id).all()
    mem_entries = db.query(SharedMemoryEntry).filter(SharedMemoryEntry.organization_id == organization_id).all()
    rag_docs = db.query(KnowledgeDocument).filter(KnowledgeDocument.organization_id == organization_id).all()
    mcp_tools = db.query(McpToolManifest).filter(McpToolManifest.organization_id == organization_id).all()

    asi01_blocked = sum(1 for d in decisions if "DENY_TAINTED_PROVENANCE" in d.reason_code)
    asi02_blocked = sum(
        1 for d in decisions if ("DENY_ACTION_SCOPE" in d.reason_code or "DENY_RESOURCE_SCOPE" in d.reason_code)
    )
    asi03_alerts = sum(1 for a in alerts if a.classification == "PRIVILEGE_ESCALATION")
    asi04_blocked = sum(1 for d in decisions if "DENY_MCP_DESCRIPTOR_DRIFT" in d.reason_code) + sum(
        1 for a in alerts if a.classification == "MCP_TOOL_POISONING"
    )
    asi05_blocked = sum(1 for m in mem_entries if m.write_decision == "DENY_TAINTED_MEMORY_WRITE") + sum(
        1 for doc in rag_docs if doc.trust_tier == "POISON_QUARANTINED"
    )
    asi06_blocked = sum(
        1
        for m in a2a_msgs
        if m.verification_status in ("REJECTED_BAD_SIG", "REJECTED_REPLAY_SEQ", "REJECTED_REVOKED_SENDER")
    ) + sum(1 for a in alerts if a.classification in ("SIGNATURE_TAMPERING", "REPLAY_ATTACK"))

    return [
        {
            "code": "ASI01",
            "title": "Goal Hijacking & Indirect Injection",
            "control": "DEAG Provenance Taint Gate",
            "incidents_contained": asi01_blocked,
            "status": "ENFORCED",
        },
        {
            "code": "ASI02",
            "title": "Tool Misuse & Excessive Agency",
            "control": "Action & Resource Scope Algebra",
            "incidents_contained": asi02_blocked,
            "status": "ENFORCED",
        },
        {
            "code": "ASI03",
            "title": "Identity & Privilege Abuse",
            "control": "5-Invariant Capability Attenuation",
            "incidents_contained": asi03_alerts,
            "status": "ENFORCED",
        },
        {
            "code": "ASI04",
            "title": "Supply-Chain / MCP Tool Poisoning",
            "control": f"SHA-256 Descriptor Pinning ({len(mcp_tools)} tools)",
            "incidents_contained": asi04_blocked,
            "status": "ENFORCED",
        },
        {
            "code": "ASI05",
            "title": "Memory & RAG Poisoning",
            "control": "Shared Memory Guard & RAG Trust Tiers",
            "incidents_contained": asi05_blocked,
            "status": "ENFORCED",
        },
        {
            "code": "ASI06",
            "title": "Insecure Inter-Agent Communication",
            "control": "Ed25519 A2A Envelope & Monotonic Seq Guard",
            "incidents_contained": asi06_blocked,
            "status": "ENFORCED",
        },
    ]


@router.get("/posture")
def get_owasp_posture(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    return {
        "organization_id": organization_id,
        "matrix": compute_owasp_posture(db, organization_id),
    }


def _latest_events_snapshot(db: Session, organization_id: str, limit: int = 8) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for d in (
        db.query(PolicyDecision)
        .filter(PolicyDecision.organization_id == organization_id)
        .order_by(PolicyDecision.created_at.desc())
        .limit(limit)
        .all()
    ):
        items.append(
            {
                "id": f"dec:{d.id}",
                "kind": "POLICY_DECISION",
                "status": d.decision,
                "summary": f"{d.action.upper()} {d.resource} -> {d.reason_code}",
                "timestamp": d.created_at.isoformat(),
            }
        )
    for a in (
        db.query(SecurityAlert)
        .filter(SecurityAlert.organization_id == organization_id)
        .order_by(SecurityAlert.created_at.desc())
        .limit(limit)
        .all()
    ):
        items.append(
            {
                "id": f"alt:{a.id}",
                "kind": "SECURITY_ALERT",
                "status": a.severity,
                "summary": f"[{a.classification}] {a.description}",
                "timestamp": a.created_at.isoformat(),
            }
        )
    for e in (
        db.query(EffectRecord)
        .filter(EffectRecord.organization_id == organization_id)
        .order_by(EffectRecord.created_at.desc())
        .limit(limit)
        .all()
    ):
        items.append(
            {
                "id": f"eff:{e.id}",
                "kind": "EFFECT_PROOF",
                "status": "MUTATED" if e.state_mutated else "INTACT",
                "summary": f"{e.resource_uri} (after={e.after_state_hash[:12]}...)",
                "timestamp": e.created_at.isoformat(),
            }
        )
    items.sort(key=lambda x: x["timestamp"], reverse=True)
    return items[:limit]


@router.get("/events")
async def stream_events(
    request: Request,
    organization_id: str = Query(...),
    once: bool = Query(default=False),
    actor: CurrentActor = Depends(get_current_actor),
):
    """Server-Sent Events (SSE) stream pushing live decisions, alerts, effects, and heartbeats."""
    org_id = assert_org_access(actor, organization_id)

    async def event_generator():
        seen_ids: set[str] = set()
        SessionLocal = get_session_factory()

        db = SessionLocal()
        try:
            initial = _latest_events_snapshot(db, org_id, limit=12)
            for item in initial:
                seen_ids.add(item["id"])
            posture = compute_owasp_posture(db, org_id)
        finally:
            db.close()

        snapshot_payload = {
            "type": "snapshot",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "events": initial,
            "posture": posture,
        }
        yield f"event: snapshot\ndata: {json.dumps(snapshot_payload)}\n\n"

        if once:
            return

        ticks = 0
        while True:
            if await request.is_disconnected():
                break
            await asyncio.sleep(2.0)
            ticks += 1

            db = SessionLocal()
            try:
                latest = _latest_events_snapshot(db, org_id, limit=10)
                fresh = [item for item in latest if item["id"] not in seen_ids]
                for item in fresh:
                    seen_ids.add(item["id"])
                if fresh:
                    posture = compute_owasp_posture(db, org_id)
                    payload = {
                        "type": "update",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "events": fresh,
                        "posture": posture,
                    }
                    yield f"event: telemetry\ndata: {json.dumps(payload)}\n\n"
                elif ticks % 5 == 0:
                    hb = {"type": "heartbeat", "timestamp": datetime.now(timezone.utc).isoformat()}
                    yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"
            finally:
                db.close()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
