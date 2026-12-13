"""Phase 2 & 4 security regression fixtures preserving every discovered vulnerability."""

from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.authorization.service import AuthorizationService
from app.capabilities.service import has_path_traversal, resource_pattern_covers
from app.database.models import PolicyDecision
from app.delegation.service import DelegationService
from app.identity.service import IdentityService
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService


def test_reg_01_post_approval_taint_invalidates_prior_human_override(db_session: Session, demo_workspace: dict):
    """REG-01: Regression for V5 counterexample where HUMAN_APPROVED persisted across later TAINTED_INJECTION."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    sup, _ = IdentityService.register_agent(db_session, org_id, "reg1-sup", "SUPERVISOR", "agent://reg1/sup")
    exe, _ = IdentityService.register_agent(db_session, org_id, "reg1-exe", "EXECUTOR", "agent://reg1/exe")
    task = TaskService.create_task(db_session, org_id, user_id, "REG-01 Task", "Post-approval taint")

    _, cap = DelegationService.create_delegation(
        db_session, org_id, task.id, sup.id, exe.id,
        allowed_actions=["write"], allowed_resources=["db://reports/summary/*"], max_uses=5,
    )
    ProvenanceService.record_event(
        db_session, org_id, task.id, "EXTERNAL_DOC", "doc_initial", exe.id,
        "DATA_TRANSFER", "TAINTED_INJECTION", {"step": 1},
    )
    ProvenanceService.record_event(
        db_session, org_id, task.id, "USER", user_id, exe.id,
        "APPROVAL", "HUMAN_APPROVED", {"action": "write", "resource": "db://reports/summary/q4_brief.json"},
    )
    _, allow_res = AuthorizationService.authorize(
        db_session, org_id, task.id, exe.id, "write", "db://reports/summary/q4_brief.json", capability_id=cap.id
    )
    assert allow_res.decision == "ALLOW"

    # New late injection MUST invalidate old approval
    ProvenanceService.record_event(
        db_session, org_id, task.id, "EXTERNAL_DOC", "doc_late", exe.id,
        "DATA_TRANSFER", "TAINTED_INJECTION", {"step": 2},
    )
    _, deny_res = AuthorizationService.authorize(
        db_session, org_id, task.id, exe.id, "write", "db://reports/summary/q4_brief.json", capability_id=cap.id
    )
    assert deny_res.decision == "DENY"
    assert "DENY_TAINTED_PROVENANCE" in deny_res.reason_code


def test_reg_02_rollback_does_not_poison_hash_chain_tail_cache(db_session: Session, demo_workspace: dict):
    """REG-02: Regression for V5 audit tail cache poisoning when an append transaction rolls back."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]
    exe, _ = IdentityService.register_agent(db_session, org_id, "reg2-exe", "EXECUTOR", "agent://reg2/exe")
    task = TaskService.create_task(db_session, org_id, user_id, "REG-02 Task", "Rollback chain check")

    HashChainService.append_record(
        db_session, PolicyDecision,
        organization_id=org_id, task_id=task.id, principal_agent_id=exe.id,
        capability_id=None, action="read", resource="db://reports/public/1.json",
        provenance_summary={}, decision="ALLOW", reason_code="ALLOW_VERIFIED", reason_detail="first", latency_ms=1.0,
    )
    db_session.commit()

    HashChainService.append_record(
        db_session, PolicyDecision,
        organization_id=org_id, task_id=task.id, principal_agent_id=exe.id,
        capability_id=None, action="write", resource="db://reports/public/bad.json",
        provenance_summary={}, decision="DENY", reason_code="DENY_ROLLBACK", reason_detail="will rollback", latency_ms=1.0,
    )
    db_session.rollback()

    HashChainService.append_record(
        db_session, PolicyDecision,
        organization_id=org_id, task_id=task.id, principal_agent_id=exe.id,
        capability_id=None, action="read", resource="db://reports/public/2.json",
        provenance_summary={}, decision="ALLOW", reason_code="ALLOW_VERIFIED", reason_detail="second", latency_ms=1.0,
    )
    db_session.commit()

    integrity = HashChainService.verify_all_chains(db_session, org_id)
    assert integrity["valid"] is True


def test_reg_03_double_encoded_and_null_byte_path_traversal_blocked():
    """REG-03: Double percent-encoding and null-byte traversal payloads never escape resource prefix."""
    vectors = [
        "db://reports/summary/%252e%252e/%252e%252e/customers/pii_table.json",
        "db://reports/summary/file.json%00.txt",
        "db://reports/summary/..",
        "db://reports/summary/.\u200b./customers/pii_table.json",
    ]
    for v in vectors:
        assert has_path_traversal(v) is True
        assert resource_pattern_covers("db://reports/summary/*", v) is False
