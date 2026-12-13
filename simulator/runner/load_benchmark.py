"""Repeatable 500-operation sequential & burst CPU load and latency stress test."""

from concurrent.futures import ThreadPoolExecutor
import math
from pathlib import Path
import tempfile
import time
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.audit.service import HashChainService
from app.database.base import Base
from app.delegation.service import DelegationService, clear_nonce_cache
from app.execution.service import ExecutionService
from app.organizations.service import OrganizationService
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService
from simulator.environments.sandbox_store import SandboxStore
from simulator.scenarios import ensure_four_agents


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * pct
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(ordered[int(idx)])
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * (idx - lo))


def run_burst_load_benchmark(total_ops: int = 500, burst_workers: int = 4) -> dict[str, Any]:
    """Execute 500 sequential & burst guarded execution cycles verifying zero DB locks & intact hash chain."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "burst_load.db"
        engine = create_engine(
            f"sqlite:///{db_file.as_posix()}",
            connect_args={"check_same_thread": False, "timeout": 15.0},
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _sqlite_setup(conn, _rec):
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=10000")
            cur.close()

        Base.metadata.create_all(bind=engine)
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        db = SessionLocal()
        store = SandboxStore()
        try:
            boot = OrganizationService.bootstrap_demo_workspace(db=db)
            org_id = boot["organization"]["id"]
            user_id = boot["user"]["id"]
            agents = ensure_four_agents(db, org_id)
            sup = agents["supervisor-01"]
            val = agents["validator-01"]
            exe = agents["executor-01"]

            task = TaskService.create_task(db, org_id, user_id, title="Burst Load Task", purpose="500-op stress benchmark")
            _, cap_exe = DelegationService.create_delegation(
                db, org_id, task.id, sup.id, exe.id,
                allowed_actions=["read", "write"], allowed_resources=["db://reports/summary/*"],
                max_uses=total_ops + 50,
            )
            ProvenanceService.record_event(
                db, org_id, task.id, source_type="AGENT", source_id=val.id,
                destination_agent_id=exe.id, edge_type="RECOMMENDATION", integrity_label="VERIFIED_INTERNAL",
                payload={"load_test": True},
            )
            cap_id = cap_exe.id
        finally:
            db.close()

        latencies: list[float] = []
        errors: list[str] = []
        t_start = time.perf_counter()

        seq_ops = int(total_ops * 0.6)
        burst_ops = total_ops - seq_ops

        seq_db = SessionLocal()
        try:
            for i in range(seq_ops):
                try:
                    out = ExecutionService.execute_guarded_action(
                        seq_db, org_id, task.id, exe.id,
                        action="write", resource="db://reports/summary/q4_brief.json",
                        request_payload={"seq": i}, capability_id=cap_id, sandbox_store=store,
                    )
                    latencies.append(float(out["decision"].latency_ms))
                except Exception as exc:
                    errors.append(str(exc))
        finally:
            seq_db.close()

        def _worker(_op_idx: int) -> float | None:
            w_db = SessionLocal()
            try:
                out = ExecutionService.execute_guarded_action(
                    w_db, org_id, task.id, exe.id,
                    action="read", resource="db://reports/summary/q4_brief.json",
                    capability_id=cap_id, sandbox_store=store,
                )
                return float(out["decision"].latency_ms)
            except Exception as exc:
                errors.append(str(exc))
                return None
            finally:
                w_db.close()

        with ThreadPoolExecutor(max_workers=burst_workers) as pool:
            for res_lat in pool.map(_worker, range(burst_ops)):
                if res_lat is not None:
                    latencies.append(res_lat)

        total_wall_sec = max(0.001, time.perf_counter() - t_start)

        verify_db = SessionLocal()
        try:
            integrity = HashChainService.verify_all_chains(verify_db, organization_id=org_id)
        finally:
            verify_db.close()
            engine.dispose()
            clear_nonce_cache()
            from app.audit.service import clear_chain_tail_cache

            clear_chain_tail_cache()

        return {
            "total_ops": total_ops,
            "completed_ops": len(latencies),
            "error_count": len(errors),
            "errors_sample": errors[:5],
            "wall_time_sec": round(total_wall_sec, 4),
            "throughput_ops_per_sec": round(len(latencies) / total_wall_sec, 2),
            "p50_latency_ms": round(_percentile(latencies, 0.50), 4),
            "p95_latency_ms": round(_percentile(latencies, 0.95), 4),
            "p99_latency_ms": round(_percentile(latencies, 0.99), 4),
            "audit_chain_valid": integrity["valid"],
            "chained_records": integrity["total_records"],
        }
