"""V7 Milestone 1 tests for cross-agent workflow resource/depth/token/pattern budgets & concurrency safety."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.compositional.budget_engine import WorkflowBudgetEngine
from app.compositional.monitor_runtime import CompositionalSecurityRuntime
from app.database.base import Base
from app.database.models import Membership, Organization, User, WorkflowBudgetPolicy
from app.identity.service import IdentityService
from app.tasks.service import TaskService


def test_cross_agent_budget_total_depth_tokens_and_pattern_enforcement(client: TestClient, db_session: Session, demo_workspace: dict):
    """Verify total workflow invocations, delegation depth, estimated tokens, and repeated patterns fail closed."""
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    pol_resp = client.post(
        "/api/v1/compositional/budgets",
        json={
            "organization_id": org_id,
            "name": "strict-m1-budget",
            "max_total_invocations": 5,
            "max_delegation_depth": 2,
            "max_per_agent_operations": 4,
            "max_recursive_calls": 3,
            "max_resource_units": 10,
            "max_estimated_tokens": 500,
            "max_wall_seconds": 3600,
            "max_repeated_action_pattern": 2,
            "activate": True,
        },
    )
    assert pol_resp.status_code == 200
    pol_id = pol_resp.json()["id"]

    ag1, _ = IdentityService.register_agent(db_session, org_id, "bdg-1", "RESEARCHER", "agent://bdg/1")
    ag2, _ = IdentityService.register_agent(db_session, org_id, "bdg-2", "EXECUTOR", "agent://bdg/2")

    # 1. Repeated action pattern limit (max_repeated_action_pattern=2)
    t_pat = TaskService.create_task(db_session, org_id, user_id, "Pattern Limit", "Repeat check")
    for i in range(2):
        ok = CompositionalSecurityRuntime.evaluate_step(
            db_session,
            {"organization_id": org_id, "task_id": t_pat.id, "agent_id": ag1.id, "action": "read", "resource": "db://reports/p.json", "provenance_label": "VERIFIED_INTERNAL"},
            budget_policy_id=pol_id,
        )
        assert ok["decision"] == "ALLOW"
    rep_deny = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_pat.id, "agent_id": ag1.id, "action": "read", "resource": "db://reports/p.json", "provenance_label": "VERIFIED_INTERNAL"},
        budget_policy_id=pol_id,
    )
    assert rep_deny["decision"] == "DENY"
    assert "DENY_BUDGET_REPEATED_PATTERN" in rep_deny["reason_code"]

    # 2. Delegation depth & estimated tokens limits
    t_lim = TaskService.create_task(db_session, org_id, user_id, "Depth & Tokens", "Limits")
    depth_deny = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_lim.id, "agent_id": ag1.id, "action": "read", "resource": "db://reports/1.json", "delegation_depth": 3, "provenance_label": "VERIFIED_INTERNAL"},
        budget_policy_id=pol_id,
    )
    assert depth_deny["decision"] == "DENY"
    assert "DENY_BUDGET_DELEGATION_DEPTH" in depth_deny["reason_code"]

    tok_deny = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_lim.id, "agent_id": ag2.id, "action": "read", "resource": "db://reports/2.json", "estimated_tokens": 600, "provenance_label": "VERIFIED_INTERNAL"},
        budget_policy_id=pol_id,
    )
    assert tok_deny["decision"] == "DENY"
    assert "DENY_BUDGET_TOKEN_LIMIT" in tok_deny["reason_code"]

    # 3. Cross-agent aggregate invocation limit (ag1 + ag2 share max_total_invocations=5)
    t_agg = TaskService.create_task(db_session, org_id, user_id, "Aggregate Share", "Cross-agent shared budget")
    for i in range(5):
        actor = ag1 if i % 2 == 0 else ag2
        r = CompositionalSecurityRuntime.evaluate_step(
            db_session,
            {"organization_id": org_id, "task_id": t_agg.id, "agent_id": actor.id, "action": "read", "resource": f"db://reports/doc_{i}.json", "provenance_label": "VERIFIED_INTERNAL"},
            budget_policy_id=pol_id,
        )
        assert r["decision"] == "ALLOW"

    r_6 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_agg.id, "agent_id": ag2.id, "action": "read", "resource": "db://reports/doc_5.json", "provenance_label": "VERIFIED_INTERNAL"},
        budget_policy_id=pol_id,
    )
    assert r_6["decision"] == "DENY"
    assert "DENY_BUDGET_TOTAL_INVOCATIONS" in r_6["reason_code"]

    # 4. Subsequent execution after exhaustion triggers COMP-LTL-03 (PAUSE_TASK)
    r_7 = CompositionalSecurityRuntime.evaluate_step(
        db_session,
        {"organization_id": org_id, "task_id": t_agg.id, "agent_id": ag1.id, "action": "read", "resource": "db://reports/doc_6.json", "provenance_label": "VERIFIED_INTERNAL"},
        budget_policy_id=pol_id,
    )
    assert r_7["decision"] == "DENY"
    assert "COMP-LTL-03" in r_7["reason_code"]

    # Verify corrupt negative/zero policy fails closed
    bad_pol = WorkflowBudgetPolicy(
        organization_id=org_id,
        name="corrupt-zero",
        is_active=False,
        max_total_invocations=0,
        max_delegation_depth=1,
        max_per_agent_operations=1,
        max_recursive_calls=1,
        max_resource_units=1,
        max_estimated_tokens=1,
        max_wall_seconds=1,
        max_repeated_action_pattern=1,
    )
    db_session.add(bad_pol)
    db_session.commit()
    res_corrupt = WorkflowBudgetEngine.check_and_consume(
        db_session, org_id, t_lim.id, ag1.id, "read", "db://reports/1.json", budget_policy_id=bad_pol.id
    )
    assert res_corrupt.decision == "DENY_BUDGET_INTEGRITY_ERROR"

    b_get = client.get(f"/api/v1/compositional/budgets?organization_id={org_id}&task_id={t_agg.id}")
    assert b_get.status_code == 200
    assert len(b_get.json()["recent_consumption"]) >= 6


def test_concurrent_shared_budget_atomic_ceiling():
    """6 concurrent worker threads sharing max_total_invocations=3 never allow >3 steps."""
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    engine = create_engine(
        f"sqlite:///{tmp.name}",
        connect_args={"check_same_thread": False, "timeout": 15.0},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)

    db = SessionLocal()
    try:
        org = Organization(name="Concurrent Org", slug="conc-bdg-org")
        db.add(org)
        db.flush()
        user = User(email="conc@aegismesh.local", full_name="Conc User", password_hash="x")
        db.add(user)
        db.flush()
        db.add(Membership(user_id=user.id, organization_id=org.id, role="OWNER"))
        db.commit()
        pol = WorkflowBudgetEngine.upsert_policy(
            db, org.id, "conc-3", max_total_invocations=3, max_per_agent_operations=10, max_repeated_action_pattern=10
        )
        ag, _ = IdentityService.register_agent(db, org.id, "conc-ag", "EXECUTOR", "agent://conc/ag")
        task = TaskService.create_task(db, org.id, user.id, "Concurrent Budget", "Atomic 3/6")
        org_id, task_id, ag_id, pol_id = org.id, task.id, ag.id, pol.id
    finally:
        db.close()

    def _worker(idx: int) -> str:
        s = SessionLocal()
        try:
            res = CompositionalSecurityRuntime.evaluate_step(
                s,
                {
                    "organization_id": org_id,
                    "task_id": task_id,
                    "agent_id": ag_id,
                    "action": "read",
                    "resource": f"db://reports/item_{idx}.json",
                    "provenance_label": "VERIFIED_INTERNAL",
                },
                strict_ordering=False,
                budget_policy_id=pol_id,
                commit_changes=True,
            )
            return res["decision"]
        finally:
            s.close()

    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            decisions = list(pool.map(_worker, range(6)))
        assert decisions.count("ALLOW") == 3
        assert decisions.count("DENY") == 3
    finally:
        engine.dispose()
        Path(tmp.name).unlink(missing_ok=True)
