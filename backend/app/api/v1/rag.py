"""Secure RAG & Knowledge Provenance Firewall API endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, require_role, require_scope
from app.core.exceptions import TenantIsolationError
from app.database.session import get_db
from app.rag.service import SecureRagService

router = APIRouter(prefix="/rag", tags=["rag"])


class IngestDocumentRequest(BaseModel):
    organization_id: str
    title: str
    source_uri: str
    content: str
    trust_tier: str = "VERIFIED_INTERNAL"


class BootstrapCorpusRequest(BaseModel):
    organization_id: str


class QueryKnowledgeRequest(BaseModel):
    organization_id: str
    query: str
    top_k: int = 3
    task_id: str | None = None
    agent_id: str | None = None
    include_quarantined: bool = False


@router.post("/documents")
def ingest_document(
    body: IngestDocumentRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant document ingestion denied")
    doc = SecureRagService.ingest_document(
        db=db,
        organization_id=body.organization_id,
        title=body.title,
        source_uri=body.source_uri,
        content=body.content,
        trust_tier=body.trust_tier,
    )
    return {
        "id": doc.id,
        "organization_id": doc.organization_id,
        "title": doc.title,
        "source_uri": doc.source_uri,
        "trust_tier": doc.trust_tier,
        "content_hash": doc.content_hash,
        "chunk_count": doc.chunk_count,
        "created_at": doc.created_at.isoformat(),
    }


@router.post("/documents/bootstrap")
def bootstrap_corpus(body: BootstrapCorpusRequest, db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return SecureRagService.bootstrap_default_corpus(db, body.organization_id)


@router.get("/documents")
def list_documents(organization_id: str = Query(...), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return SecureRagService.list_documents(db, organization_id)


@router.post("/documents/{document_id}/quarantine")
def quarantine_document(
    document_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.authenticated_via_jwt and actor.organization_id != organization_id:
        raise TenantIsolationError("Cross-tenant quarantine denied")
    doc = SecureRagService.quarantine_document(db, organization_id, document_id)
    return {
        "id": doc.id,
        "title": doc.title,
        "trust_tier": doc.trust_tier,
    }


@router.post("/query")
def query_knowledge(
    body: QueryKnowledgeRequest,
    actor: CurrentActor = Depends(require_scope("rag:query")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if actor.auth_type == "api_key" and actor.organization_id != body.organization_id:
        raise TenantIsolationError("Cross-tenant RAG query denied")
    return SecureRagService.query_knowledge(
        db=db,
        organization_id=body.organization_id,
        query_text=body.query,
        top_k=body.top_k,
        task_id=body.task_id,
        agent_id=body.agent_id,
        include_quarantined=body.include_quarantined,
    )
