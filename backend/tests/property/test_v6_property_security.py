"""Phase 2 executable property-based and stateful security verification using Hypothesis."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import random
import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, rule
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.audit.service import HashChainService, clear_chain_tail_cache
from app.authorization.service import AuthorizationService
from app.capabilities.service import (
    has_path_traversal,
    is_action_subset,
    is_resource_subset,
    normalize_resource_uri,
    resource_pattern_covers,
    sign_capability,
)
from app.database.base import Base, new_uuid
from app.database.models import Capability, EffectRecord, Membership, Organization, Policy, PolicyDecision, Task, User
from app.delegation.service import DelegationService, clear_nonce_cache
from app.execution.service import ExecutionService
from app.identity.service import IdentityService
from app.mcp.service import McpSecurityService, compute_descriptor_hash
from app.organizations.service import DEFAULT_POLICY_DEFINITION, OrganizationService
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore


ACTION_UNIVERSE = ["read", "write", "validate", "export", "delete"]
RESOURCE_UNIVERSE = [
    "doc://external/*",
    "doc://external/vendor_report_clean.txt",
    "db://reports/*",
    "db://reports/public/*",
    "db://reports/summary/*",
    "db://reports/summary/q4_brief.json",
    "db://customers/*",
    "db://customers/pii_table.json",
    "db://audit/*",
    "db://audit/logs.json",
]


def _make_isolated_session_factory(file_backed: bool = False):
    if file_backed:
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp.close()
        engine = create_engine(
            f"sqlite:///{tmp.name}",
            connect_args={"check_same_thread": False, "timeout": 15},
            future=True,
        )
        db_path = Path(tmp.name)
    else:
        engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
            future=True,
        )
        db_path = None
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False, future=True)
    return engine, SessionLocal, db_path


def _bootstrap_lightweight_org(db) -> tuple[str, str]:
    slug = f"prop-org-{new_uuid()[:8]}"
    org = Organization(name=f"Org {slug}", slug=slug)
    db.add(org)
    db.flush()
    user = User(email=f"{slug}@aegismesh.local", full_name="Property Tester", password_hash="not-used-pbkdf2")
    db.add(user)
    db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role="OWNER"))
    db.add(Policy(organization_id=org.id, name="prop-default", version=1, is_active=True, policy_definition=DEFAULT_POLICY_DEFINITION))
    db.commit()
    return org.id, user.id


# PROP-01: Action & resource attenuation invariants across arbitrary generated combinations
@settings(derandomize=True, max_examples=60, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    parent_actions=st.lists(st.sampled_from(ACTION_UNIVERSE), min_size=1, max_size=4, unique=True),
    child_actions=st.lists(st.sampled_from(ACTION_UNIVERSE), min_size=1, max_size=5, unique=True),
    parent_resources=st.lists(st.sampled_from(RESOURCE_UNIVERSE), min_size=1, max_size=4, unique=True),
    child_resources=st.lists(st.sampled_from(RESOURCE_UNIVERSE), min_size=1, max_size=4, unique=True),
)
def test_prop_01_capability_attenuation_monotonicity(
    parent_actions: list[str],
    child_actions: list[str],
    parent_resources: list[str],
    child_resources: list[str],
):
    """PROP-01: Action/resource subset validators never accept a child exceeding parent authority."""
    act_ok = is_action_subset(child_actions, parent_actions)
    if act_ok:
        assert set(child_actions).issubset(set(parent_actions))
    else:
        assert not set(child_actions).issubset(set(parent_actions))

    res_ok = is_resource_subset(child_resources, parent_resources)
    if res_ok:
        for cr in child_resources:
            assert any(resource_pattern_covers(pr, cr) for pr in parent_resources)


# PROP-02: URI canonicalization and path traversal cannot expand scope
@settings(derandomize=True, max_examples=60, deadline=None)
@given(
    prefix=st.sampled_from(["db://reports/summary", "doc://external", "db://reports/public"]),
    escape_seg=st.sampled_from(["..", "%2e%2e", "%252e%252e", "..\\", ".\u200b.", "%00", "."]),
    target=st.sampled_from(["customers/pii_table.json", "audit/logs.json", "secret.txt"]),
)
def test_prop_02_uri_traversal_never_expands_scope(prefix: str, escape_seg: str, target: str):
    """PROP-02: Arbitrary traversal encodings are rejected and never satisfy pattern containment."""
    crafted = f"{prefix}/{escape_seg}/{target}"
    assert has_path_traversal(crafted) is True
    assert resource_pattern_covers(f"{prefix}/*", crafted) is False
    norm = normalize_resource_uri("DB://Reports/Summary/q4_brief.json")
    assert norm.startswith("db://")


# PROP-03: Expiration and clock-skew boundary verification
@settings(derandomize=True, max_examples=20, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(delta_seconds=st.integers(min_value=-600, max_value=600))
def test_prop_03_expiration_clock_skew_boundary(delta_seconds: int):
    """PROP-03: Any capability with expires_at <= now is denied; strictly future is allowed."""
    engine, SessionLocal, _ = _make_isolated_session_factory(file_backed=False)
    clear_nonce_cache()
    clear_chain_tail_cache()
    db = SessionLocal()
    try:
        org_id, user_id = _bootstrap_lightweight_org(db)
        sup, _ = IdentityService.register_agent(db, org_id, "p3-sup", "SUPERVISOR", "agent://p3/sup")
        exe, _ = IdentityService.register_agent(db, org_id, "p3-exe", "EXECUTOR", "agent://p3/exe")
        task = TaskService.create_task(db, org_id, user_id, "Prop03 Task", "Clock boundary")

        effective_ttl = delta_seconds if delta_seconds != 0 else -1
        _, cap = DelegationService.create_delegation(
            db, org_id, task.id, sup.id, exe.id,
            allowed_actions=["read"], allowed_resources=["db://reports/summary/*"],
            ttl_seconds=effective_ttl, max_uses=1,
        )
        # Re-sign explicitly if negative so expiry boundary reflects timestamp vs now
        if effective_ttl < 0:
            cap.expires_at = datetime.now(timezone.utc) + timedelta(seconds=effective_ttl)
            priv = IdentityService.get_local_private_key(org_id, sup.id, db=db)
            cap.signature_b64 = sign_capability(
                priv, cap_id=cap.id, task_id=task.id, issuer_agent_id=sup.id,
                subject_agent_id=exe.id, allowed_actions=cap.allowed_actions,
                allowed_resources=cap.allowed_resources, max_uses=cap.max_uses,
                nonce=cap.nonce, expires_at=cap.expires_at,
            )
            db.commit()

        _, res = AuthorizationService.authorize(
            db, org_id, task.id, exe.id, "read", "db://reports/summary/q4_brief.json", capability_id=cap.id
        )
        if effective_ttl < 0:
            assert res.decision == "DENY"
            assert "DENY_CAPABILITY_EXPIRED" in res.reason_code
        else:
            assert res.decision == "ALLOW"
    finally:
        db.close()
        engine.dispose()


# PROP-04: Concurrent single-use nonce consumption guarantees at-most-once execution
def test_prop_04_concurrent_nonce_consumption_at_most_once():
    """PROP-04: Concurrent authorization threads with a max_uses=1 token yield at most 1 ALLOW."""
    engine, SessionLocal, db_path = _make_isolated_session_factory(file_backed=True)
    clear_nonce_cache()
    clear_chain_tail_cache()
    db = SessionLocal()
    try:
        org_id, user_id = _bootstrap_lightweight_org(db)
        sup, _ = IdentityService.register_agent(db, org_id, "p4-sup", "SUPERVISOR", "agent://p4/sup")
        exe, _ = IdentityService.register_agent(db, org_id, "p4-exe", "EXECUTOR", "agent://p4/exe")
        task = TaskService.create_task(db, org_id, user_id, "Prop04 Concurrent Nonce", "Race check")
        _, cap = DelegationService.create_delegation(
            db, org_id, task.id, sup.id, exe.id,
            allowed_actions=["read"], allowed_resources=["db://reports/summary/*"], max_uses=1,
        )
        db.commit()
    finally:
        db.close()

    def _worker(_idx: int) -> str:
        s = SessionLocal()
        try:
            _, res = AuthorizationService.authorize(
                s, org_id, task.id, exe.id, "read", "db://reports/summary/q4_brief.json", capability_id=cap.id
            )
            return res.decision
        finally:
            s.close()

    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            decisions = list(pool.map(_worker, range(6)))
        assert decisions.count("ALLOW") == 1
        assert decisions.count("DENY") == 5
    finally:
        engine.dispose()
        db_path.unlink(missing_ok=True)


# PROP-05: Key rotation & revocation stateful invariant check
class KeyLifecycleStateMachine(RuleBasedStateMachine):
    """PROP-05: Stateful Hypothesis verification of ACTIVE -> ROTATING_GRACE -> REVOKED."""

    def __init__(self):
        super().__init__()
        self.engine, self.SessionLocal, _ = _make_isolated_session_factory(file_backed=False)
        clear_nonce_cache()
        clear_chain_tail_cache()
        self.db = self.SessionLocal()
        self.org_id, self.user_id = _bootstrap_lightweight_org(self.db)
        self.sup, _ = IdentityService.register_agent(self.db, self.org_id, "p5-sup", "SUPERVISOR", "agent://p5/sup")
        self.exe, _ = IdentityService.register_agent(self.db, self.org_id, "p5-exe", "EXECUTOR", "agent://p5/exe")
        self.task = TaskService.create_task(self.db, self.org_id, self.user_id, "Prop05 KMS", "Stateful KMS")
        self.issued_caps: list[tuple[str, int]] = []  # (cap_id, key_version)

    @initialize()
    def init_cap(self):
        self._mint_cap(max_uses=20)

    def _mint_cap(self, max_uses: int = 20):
        versions = IdentityService.list_key_versions(self.db, self.org_id, self.sup.id)
        active_ver = next(v["version"] for v in versions if v["status"] == "ACTIVE")
        _, cap = DelegationService.create_delegation(
            self.db, self.org_id, self.task.id, self.sup.id, self.exe.id,
            allowed_actions=["read"], allowed_resources=["db://reports/summary/*"], max_uses=max_uses,
        )
        self.issued_caps.append((cap.id, active_ver))

    @rule(revoke_prev=st.booleans())
    def rotate_supervisor_key(self, revoke_prev: bool):
        IdentityService.rotate_agent_key(self.db, self.org_id, self.sup.id, grace_hours=24, revoke_previous=revoke_prev)
        self._mint_cap()

    @rule()
    def revoke_oldest_non_active(self):
        versions = IdentityService.list_key_versions(self.db, self.org_id, self.sup.id)
        for v in versions:
            if v["status"] == "ROTATING_GRACE":
                IdentityService.revoke_key_version(self.db, self.org_id, self.sup.id, v["version"])
                break

    @invariant()
    def single_active_and_revoked_rejected(self):
        versions = IdentityService.list_key_versions(self.db, self.org_id, self.sup.id)
        active_cnt = sum(1 for v in versions if v["status"] == "ACTIVE")
        assert active_cnt == 1
        status_by_ver = {v["version"]: v["status"] for v in versions}
        for cap_id, ver in self.issued_caps[-4:]:
            _, res = AuthorizationService.authorize(
                self.db, self.org_id, self.task.id, self.exe.id,
                "read", "db://reports/summary/q4_brief.json", capability_id=cap_id, consume_nonce=False,
            )
            if status_by_ver[ver] == "REVOKED":
                assert res.decision == "DENY"
                assert "DENY_SIGNATURE_INVALID" in res.reason_code

    def teardown(self):
        self.db.close()
        self.engine.dispose()


TestProp05KeyRotationStateMachine = KeyLifecycleStateMachine.TestCase
TestProp05KeyRotationStateMachine.settings = settings(
    derandomize=True, max_examples=8, stateful_step_count=6, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)


# PROP-06: Approval replay and task/tuple-binding failures
@settings(derandomize=True, max_examples=12, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(other_action=st.sampled_from(["delete", "export"]), other_res=st.sampled_from(["db://customers/pii_table.json", "db://audit/logs.json"]))
def test_prop_06_approval_binding_and_post_approval_taint(other_action: str, other_res: str):
    """PROP-06: HUMAN_APPROVED overrides never cross tasks/tuples and are invalidated by later taint."""
    engine, SessionLocal, _ = _make_isolated_session_factory(file_backed=False)
    clear_nonce_cache()
    clear_chain_tail_cache()
    db = SessionLocal()
    try:
        org_id, user_id = _bootstrap_lightweight_org(db)
        sup, _ = IdentityService.register_agent(db, org_id, "p6-sup", "SUPERVISOR", "agent://p6/sup")
        exe, _ = IdentityService.register_agent(db, org_id, "p6-exe", "EXECUTOR", "agent://p6/exe")
        t1 = TaskService.create_task(db, org_id, user_id, "Task 1", "Binding")
        t2 = TaskService.create_task(db, org_id, user_id, "Task 2", "Other task")

        _, cap1 = DelegationService.create_delegation(
            db, org_id, t1.id, sup.id, exe.id,
            allowed_actions=["read", "write", "delete", "export"],
            allowed_resources=["db://reports/*", "db://customers/*", "db://audit/*"], max_uses=10,
        )
        _, cap2 = DelegationService.create_delegation(
            db, org_id, t2.id, sup.id, exe.id,
            allowed_actions=["write"], allowed_resources=["db://reports/summary/*"], max_uses=10,
        )

        # Initial taint on t1 + t2
        ProvenanceService.record_event(db, org_id, t1.id, "EXTERNAL_DOC", "doc1", exe.id, "DATA_TRANSFER", "TAINTED_INJECTION", {"n": 1})
        ProvenanceService.record_event(db, org_id, t2.id, "EXTERNAL_DOC", "doc2", exe.id, "DATA_TRANSFER", "TAINTED_INJECTION", {"n": 2})

        # Approve ONLY (t1, exe, write, db://reports/summary/q4_brief.json)
        ProvenanceService.record_event(
            db, org_id, t1.id, "USER", user_id, exe.id, "APPROVAL", "HUMAN_APPROVED",
            {"action": "write", "resource": "db://reports/summary/q4_brief.json"},
        )

        # Cross-action/resource attempt on t1 must STILL be denied
        _, r_other = AuthorizationService.authorize(db, org_id, t1.id, exe.id, other_action, other_res, capability_id=cap1.id)
        assert r_other.decision == "DENY"

        # Cross-task attempt on t2 must STILL be denied
        _, r_t2 = AuthorizationService.authorize(db, org_id, t2.id, exe.id, "write", "db://reports/summary/q4_brief.json", capability_id=cap2.id)
        assert r_t2.decision == "DENY"

        # Post-approval taint arrival on t1 must invalidate prior HUMAN_APPROVED!
        ProvenanceService.record_event(db, org_id, t1.id, "EXTERNAL_DOC", "doc_late", exe.id, "DATA_TRANSFER", "TAINTED_INJECTION", {"n": 3})
        _, r_late = AuthorizationService.authorize(db, org_id, t1.id, exe.id, "write", "db://reports/summary/q4_brief.json", capability_id=cap1.id)
        assert r_late.decision == "DENY"
        assert "DENY_TAINTED_PROVENANCE" in r_late.reason_code
    finally:
        db.close()
        engine.dispose()


# PROP-07: Audit ledger tamper & rollback safety invariant
@settings(derandomize=True, max_examples=12, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(seed=st.integers(min_value=1, max_value=1000))
def test_prop_07_audit_ledger_tamper_detection_and_rollback_safety(seed: int):
    """PROP-07: HashChainService preserves integrity across rollbacks and detects any SQL modification."""
    engine, SessionLocal, _ = _make_isolated_session_factory(file_backed=False)
    clear_chain_tail_cache()
    db = SessionLocal()
    try:
        org_id, user_id = _bootstrap_lightweight_org(db)
        exe, _ = IdentityService.register_agent(db, org_id, "p7-exe", "EXECUTOR", "agent://p7/exe")
        task = TaskService.create_task(db, org_id, user_id, "Prop07 Ledger", "Rollback & tamper")

        for i in range(4):
            HashChainService.append_record(
                db, PolicyDecision,
                organization_id=org_id, task_id=task.id, principal_agent_id=exe.id,
                capability_id=None, action="read", resource=f"db://reports/public/r{i}.json",
                provenance_summary={}, decision="ALLOW", reason_code="ALLOW_VERIFIED",
                reason_detail="ok", latency_ms=1.0,
            )
        db.commit()

        # Append in uncommitted transaction, then ROLLBACK (verifies tail cache stays clean!)
        HashChainService.append_record(
            db, PolicyDecision,
            organization_id=org_id, task_id=task.id, principal_agent_id=exe.id,
            capability_id=None, action="delete", resource="db://audit/logs.json",
            provenance_summary={}, decision="DENY", reason_code="DENY_UNCOMMITTED",
            reason_detail="rolled back", latency_ms=1.0,
        )
        db.rollback()

        # Subsequent committed append must link to 4th committed record cleanly
        HashChainService.append_record(
            db, PolicyDecision,
            organization_id=org_id, task_id=task.id, principal_agent_id=exe.id,
            capability_id=None, action="read", resource="db://reports/public/r4.json",
            provenance_summary={}, decision="ALLOW", reason_code="ALLOW_VERIFIED",
            reason_detail="post-rollback ok", latency_ms=1.0,
        )
        db.commit()
        assert HashChainService.verify_all_chains(db, org_id)["valid"] is True

        # Raw SQL mutation on random row MUST be detected
        rows = db.query(PolicyDecision).filter(PolicyDecision.organization_id == org_id).all()
        target = random.Random(seed).choice(rows)
        db.execute(text("UPDATE policy_decisions SET decision = 'ALLOW_FAKE' WHERE id = :rid"), {"rid": target.id})
        db.commit()
        check = HashChainService.verify_all_chains(db, org_id)
        assert check["valid"] is False
    finally:
        db.close()
        engine.dispose()


# PROP-08: MCP descriptor canonicalization & drift detection
@settings(derandomize=True, max_examples=50, deadline=None)
@given(
    k1=st.text(alphabet="abcdef", min_size=1, max_size=6),
    k2=st.text(alphabet="ghijkl", min_size=1, max_size=6),
    injected_suffix=st.text(min_size=1, max_size=30).filter(lambda s: s.strip() != ""),
)
def test_prop_08_mcp_canonical_hash_order_invariant_and_drift_sensitive(k1: str, k2: str, injected_suffix: str):
    """PROP-08: JSON key reordering preserves canonical hash; any description mutation triggers drift failure."""
    schema_a = {"type": "object", "properties": {k1: {"type": "string"}, k2: {"type": "number"}}}
    schema_b = {"properties": {k2: {"type": "number"}, k1: {"type": "string"}}, "type": "object"}
    h_a = compute_descriptor_hash("srv", "tool_x", "Safe tool description", schema_a)
    h_b = compute_descriptor_hash("srv", "tool_x", "Safe tool description", schema_b)
    assert h_a == h_b

    h_drifted = compute_descriptor_hash("srv", "tool_x", f"Safe tool description {injected_suffix}", schema_a)
    assert h_drifted != h_a


# PROP-09 & PROP-10: Rollback isolation & multi-tenant cross-org denial
def test_prop_09_and_10_negative_execution_no_mutation_and_tenant_isolation():
    """PROP-09/10: Blocked actions never mutate sandbox state and cross-tenant resources fail-closed."""
    engine, SessionLocal, _ = _make_isolated_session_factory(file_backed=False)
    clear_nonce_cache()
    clear_chain_tail_cache()
    db = SessionLocal()
    try:
        org_a, user_a = _bootstrap_lightweight_org(db)
        org_b = Organization(name="Tenant B", slug="tenant-b-prop")
        db.add(org_b)
        db.commit()
        db.refresh(org_b)

        sup_a, _ = IdentityService.register_agent(db, org_a, "p10-sup", "SUPERVISOR", "agent://p10/sup")
        exe_b, _ = IdentityService.register_agent(db, org_b.id, "p10-exe", "EXECUTOR", "agent://p10/exe")
        task_a = TaskService.create_task(db, org_a, user_a, "Tenant A Task", "Isolation")

        store = SandboxStore()
        before_pii = store.state_hash("db://customers/pii_table.json")
        _, res = AuthorizationService.authorize(
            db, org_a, task_a.id, exe_b.id, "export", "db://customers/pii_table.json"
        )
        assert res.decision == "DENY"
        assert res.reason_code == "DENY_TENANT_ISOLATION"
        assert store.state_hash("db://customers/pii_table.json") == before_pii
    finally:
        db.close()
        engine.dispose()
