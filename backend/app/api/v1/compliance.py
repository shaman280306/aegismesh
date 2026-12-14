"""Cryptographically signed Compliance & Audit Attestation Evidence Pack endpoint."""

from datetime import datetime, timezone
import hashlib
import hmac
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.core.authz import CurrentActor, assert_org_access, get_current_actor
from app.core.config import get_settings
from app.core.security import canonical_json, sha256_hex
from app.database.models import (
    A2AMessage,
    Agent,
    AgentKeyVersion,
    ApprovalRequest,
    EffectRecord,
    KnowledgeDocument,
    McpToolManifest,
    Policy,
    PolicyDecision,
    SecurityAlert,
    ServiceApiKey,
    SharedMemoryEntry,
)
from app.database.session import get_db
from app.organizations.service import OrganizationService

router = APIRouter(prefix="/compliance", tags=["compliance"])


@router.get("/evidence-pack")
def generate_compliance_evidence_pack(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    org = OrganizationService.get_organization(db, organization_id)
    integrity = HashChainService.verify_all_chains(db, organization_id=organization_id)

    agents_cnt = db.query(Agent).filter(Agent.organization_id == organization_id).count()
    kms_keys_cnt = db.query(AgentKeyVersion).filter(AgentKeyVersion.organization_id == organization_id).count()
    api_keys_cnt = db.query(ServiceApiKey).filter(ServiceApiKey.organization_id == organization_id, ServiceApiKey.is_active.is_(True)).count()
    policies_cnt = db.query(Policy).filter(Policy.organization_id == organization_id).count()
    decisions_cnt = db.query(PolicyDecision).filter(PolicyDecision.organization_id == organization_id).count()
    denied_cnt = db.query(PolicyDecision).filter(PolicyDecision.organization_id == organization_id, PolicyDecision.decision == "DENY").count()
    effects_cnt = db.query(EffectRecord).filter(EffectRecord.organization_id == organization_id).count()
    approvals_cnt = db.query(ApprovalRequest).filter(ApprovalRequest.organization_id == organization_id).count()
    mcp_cnt = db.query(McpToolManifest).filter(McpToolManifest.organization_id == organization_id).count()
    rag_cnt = db.query(KnowledgeDocument).filter(KnowledgeDocument.organization_id == organization_id).count()
    a2a_cnt = db.query(A2AMessage).filter(A2AMessage.organization_id == organization_id).count()
    mem_blocked_cnt = db.query(SharedMemoryEntry).filter(
        SharedMemoryEntry.organization_id == organization_id,
        SharedMemoryEntry.write_decision == "DENY_TAINTED_MEMORY_WRITE",
    ).count()
    alerts_cnt = db.query(SecurityAlert).filter(SecurityAlert.organization_id == organization_id).count()

    frameworks = {
        "OWASP_AGENTIC_TOP_10_2026": [
            {
                "control": "ASI01 Goal Hijacking",
                "status": "ATTESTED" if denied_cnt > 0 else "NOT_TESTED",
                "evidence": f"{denied_cnt} policy blocks enforced via DEAG provenance taint gates",
            },
            {
                "control": "ASI02 Tool Misuse",
                "status": "ATTESTED" if decisions_cnt > 0 else "NOT_TESTED",
                "evidence": f"{decisions_cnt} fail-closed capability evaluations; {approvals_cnt} HITL approval holds",
            },
            {
                "control": "ASI03 Identity & Privilege Abuse",
                "status": "ATTESTED" if (agents_cnt > 0 and kms_keys_cnt > 0) else "NOT_TESTED",
                "evidence": f"{agents_cnt} Ed25519 agents; {kms_keys_cnt} KMS-wrapped key versions; {api_keys_cnt} scoped API keys",
            },
            {
                "control": "ASI04 Supply-Chain / MCP Poisoning",
                "status": "ATTESTED" if mcp_cnt > 0 else "NOT_TESTED",
                "evidence": f"{mcp_cnt} SHA-256 pinned MCP tool manifests",
            },
            {
                "control": "ASI05 Memory & RAG Poisoning",
                "status": "ATTESTED" if (rag_cnt > 0 or mem_blocked_cnt > 0) else "NOT_TESTED",
                "evidence": f"{rag_cnt} provenance-tagged RAG docs; {mem_blocked_cnt} tainted memory writes blocked",
            },
            {
                "control": "ASI06 Inter-Agent Communication",
                "status": "ATTESTED" if a2a_cnt > 0 else "NOT_TESTED",
                "evidence": f"{a2a_cnt} Ed25519 signed A2A envelopes with monotonic sequence protection",
            },
        ],
        "NIST_AI_RMF_1_0": [
            {"function": "GOVERN", "status": "ATTESTED" if policies_cnt > 0 else "NOT_TESTED", "evidence": f"{policies_cnt} versioned deterministic policies + RBAC enforcement"},
            {"function": "MAP", "status": "ATTESTED" if decisions_cnt > 0 else "NOT_TESTED", "evidence": "DEAG graph tracks full Principal -> Task -> Delegation -> Resource lineage"},
            {"function": "MEASURE", "status": "ATTESTED" if effects_cnt > 0 else "NOT_TESTED", "evidence": f"{effects_cnt} SHA-256 before/after resource state effect proofs"},
            {"function": "MANAGE", "status": "ATTESTED" if (alerts_cnt > 0 or kms_keys_cnt > 0) else "NOT_TESTED", "evidence": f"{alerts_cnt} security alerts + one-click quarantine/key rotation"},
        ],
        "SOC_2_TYPE_II": [
            {"trust_criterion": "CC6.1 Logical Access Controls", "status": "ATTESTED" if (agents_cnt > 0 and kms_keys_cnt > 0) else "NOT_TESTED", "evidence": "JWT RBAC + scoped SHA-256 API keys + Ed25519 agent KMS"},
            {"trust_criterion": "CC6.3 Least Privilege & Attenuation", "status": "ATTESTED" if decisions_cnt > 0 else "NOT_TESTED", "evidence": "Strict 5-invariant capability subset narrowing (C_child <= C_parent)"},
            {"trust_criterion": "CC7.2 Security Anomaly Monitoring", "status": "ATTESTED" if decisions_cnt > 0 else "NOT_TESTED", "evidence": "Real-time SSE telemetry + Isolation Forest advisory anomaly scoring"},
            {"trust_criterion": "CC8.1 Audit Integrity Verification", "status": ("ATTESTED" if integrity["total_records"] > 0 else "NOT_TESTED") if integrity["valid"] else "NON_COMPLIANT", "evidence": f"SHA-256 hash chain valid={integrity['valid']} across {integrity['total_records']} append-only records"},
        ],
    }

    pack_body = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "organization": {"id": org.id, "name": org.name, "slug": org.slug},
        "audit_integrity": integrity,
        "telemetry_counts": {
            "agents": agents_cnt,
            "kms_key_versions": kms_keys_cnt,
            "active_service_api_keys": api_keys_cnt,
            "policies": policies_cnt,
            "policy_decisions": decisions_cnt,
            "blocked_actions": denied_cnt,
            "effect_records": effects_cnt,
            "hitl_approvals": approvals_cnt,
            "mcp_manifests": mcp_cnt,
            "rag_documents": rag_cnt,
            "a2a_messages": a2a_cnt,
            "security_alerts": alerts_cnt,
        },
        "frameworks": frameworks,
    }
    bundle_hash = sha256_hex(pack_body)
    settings = get_settings()
    attestation_sig = hmac.new(
        settings.aegis_secret_key.encode("utf-8"),
        canonical_json({"bundle_hash": bundle_hash, "org_id": org.id}).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return {
        **pack_body,
        "bundle_hash": bundle_hash,
        "attestation_signature_hmac_sha256": attestation_sig,
    }
