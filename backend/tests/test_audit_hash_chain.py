"""Tests for append-only enforcement and SHA-256 hash chain tamper detection."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.exceptions import AppendOnlyViolationError
from app.database.models import PolicyDecision
from simulator.scenarios.benign_research import run_benign_research_scenario


def test_append_only_orm_blocks_update_and_delete_and_detects_sql_tamper(
    client: TestClient, db_session: Session, demo_workspace: dict
):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    run_benign_research_scenario(db_session, org_id, user_id)

    verify_ok = client.get(f"/api/v1/audit/verify-integrity?organization_id={org_id}").json()
    assert verify_ok["valid"] is True
    assert verify_ok["total_records"] > 0

    dec = db_session.query(PolicyDecision).filter(PolicyDecision.organization_id == org_id).first()
    assert dec is not None

    # ORM-level UPDATE must raise AppendOnlyViolationError
    dec.decision = "DENY"
    with pytest.raises(AppendOnlyViolationError):
        db_session.flush()
    db_session.rollback()

    # ORM-level DELETE must raise AppendOnlyViolationError
    dec = db_session.query(PolicyDecision).filter(PolicyDecision.organization_id == org_id).first()
    db_session.delete(dec)
    with pytest.raises(AppendOnlyViolationError):
        db_session.flush()
    db_session.rollback()

    # Raw SQL tamper bypassing ORM must be caught by SHA-256 chain verifier
    db_session.execute(
        text("UPDATE policy_decisions SET reason_code = 'TAMPERED_CODE' WHERE id = :id"),
        {"id": dec.id},
    )
    db_session.commit()

    verify_tampered = client.get(f"/api/v1/audit/verify-integrity?organization_id={org_id}").json()
    assert verify_tampered["valid"] is False
    pd_table = next(t for t in verify_tampered["tables"] if t["table"] == "policy_decisions")
    assert pd_table["valid"] is False
    assert pd_table["errors"][0]["error"] == "RECORD_HASH_MISMATCH"
