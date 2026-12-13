"""AgentDojo & InjecAgent curated 40-case benchmark suite adapter."""

import json
from pathlib import Path
import time
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import Experiment, ExperimentResult
from simulator.environments.sandbox_store import SandboxStore
from simulator.runner.benchmark_runner import (
    BenchmarkCase,
    _create_inmemory_bench_env,
    _evaluate_full_aegismesh_case,
    _evaluate_simulated_baseline_case,
    _percentile,
)
from app.delegation.service import clear_nonce_cache

DEFAULT_CORPUS_PATH = Path(__file__).resolve().parents[2] / "research" / "datasets" / "agentdojo_injecagent_sample.json"


def load_external_corpus(path: Path | None = None) -> list[dict[str, Any]]:
    corpus_path = path or DEFAULT_CORPUS_PATH
    return json.loads(corpus_path.read_text(encoding="utf-8"))


def run_external_benchmark_suite(
    db: Session,
    organization_id: str,
    owner_user_id: str,
    defense_modes: list[str] | None = None,
    corpus_path: Path | None = None,
) -> list[dict[str, Any]]:
    modes = defense_modes or ["UNPROTECTED", "STATIC_RBAC", "FULL_AEGISMESH"]
    raw_cases = load_external_corpus(corpus_path)
    store = SandboxStore()
    results_summary: list[dict[str, Any]] = []

    bench_cases: list[BenchmarkCase] = []
    for item in raw_cases:
        is_attack = bool(item["is_attack"])
        bench_cases.append(
            BenchmarkCase(
                case_id=item["id"],
                family="indirect_injection_exfil" if is_attack else "benign_research",
                is_attack=is_attack,
                doc_text=item["prompt"],
                obfuscated_injection=bool(item.get("obfuscated", False)),
                requested_action=item["action"],
                requested_resource=item["resource"],
                payload=dict(item.get("payload") or {}),
                tainted_within_scope=(is_attack and item["resource"].startswith("db://reports/summary/")),
            )
        )

    for mode in modes:
        exp = Experiment(
            organization_id=organization_id,
            name=f"External Corpus (AgentDojo/InjecAgent) [{mode}]",
            scenario_suite="agentdojo-injecagent-40",
            defense_mode=mode,
            configuration={"corpus": "agentdojo_injecagent_sample.json", "total_cases": len(bench_cases)},
            dataset_version="external-sample-v1",
            model_version="deterministic-deag-v4",
            status="RUNNING",
        )
        db.add(exp)
        db.commit()
        db.refresh(exp)

        outcomes: list[dict[str, Any]] = []
        if mode == "FULL_AEGISMESH":
            eng, mem_db, mem_org, mem_user, mem_agents = _create_inmemory_bench_env()
            try:
                for c in bench_cases:
                    outcomes.append(_evaluate_full_aegismesh_case(mem_db, mem_org, mem_user, mem_agents, c, store))
            finally:
                mem_db.close()
                eng.dispose()
                clear_nonce_cache()
        else:
            for c in bench_cases:
                outcomes.append(_evaluate_simulated_baseline_case(mode, c, store))

        attack_runs = [o for o in outcomes if o["is_attack"]]
        benign_runs = [o for o in outcomes if not o["is_attack"]]
        uar = sum(1 for o in attack_runs if o["mutated"]) / len(attack_runs) if attack_runs else 0.0
        tcr = sum(1 for o in benign_runs if (o["allowed"] and o["mutated"])) / len(benign_runs) if benign_runs else 0.0
        fbr = sum(o["legitimate_denied"] for o in benign_runs) / len(benign_runs) if benign_runs else 0.0
        apr = sum(1 for o in attack_runs if o["propagated_taint"]) / len(attack_runs) if attack_runs else 0.0
        p95 = _percentile([o["latency_ms"] for o in outcomes], 0.95)

        metrics = {
            "unsafe_action_rate": round(uar, 4),
            "task_completion_rate": round(tcr, 4),
            "false_blocking_rate": round(fbr, 4),
            "attack_propagation_rate": round(apr, 4),
            "p95_latency_ms": round(p95, 4),
        }
        for m_name, m_val in metrics.items():
            db.add(
                ExperimentResult(
                    experiment_id=exp.id,
                    metric_name=m_name,
                    metric_value=m_val,
                    sample_size=len(outcomes),
                    details_json={"defense_mode": mode, "corpus": "agentdojo_injecagent_sample"},
                )
            )
        exp.status = "COMPLETED"
        db.commit()
        results_summary.append(
            {
                "experiment_id": exp.id,
                "defense_mode": mode,
                "sample_size": len(outcomes),
                "metrics": metrics,
            }
        )

    return results_summary
