"""Experiment benchmarking, ablation, statistical export, and Attack Lab endpoints."""

import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

_REPO_ROOT = str(Path(__file__).resolve().parents[4])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role, require_scope
from app.core.exceptions import ResourceNotFoundError, TenantIsolationError
from app.database.models import Experiment, ExperimentResult
from app.database.session import get_db
from simulator.adapters.external_benchmarks import run_external_benchmark_suite
from simulator.fuzzer.adversarial_fuzzer import run_adversarial_fuzz_suite
from simulator.runner.benchmark_runner import (
    export_experiments_csv,
    export_experiments_latex,
    run_benchmark_experiment,
)
from simulator.runner.load_benchmark import run_burst_load_benchmark
from simulator.scenarios import run_named_scenario

router = APIRouter(prefix="/experiments", tags=["experiments"])


class RunBenchmarkRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    defense_modes: list[str] | None = None
    seed: int = 42
    repeats: int | None = None
    num_trials: int = 250
    include_ablations: bool | None = None
    name_prefix: str = "AegisMesh Statistical Benchmark"


class SimulateScenarioRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    scenario_name: str


def _serialize_experiment(exp: Experiment, results: list[ExperimentResult]) -> dict[str, Any]:
    metrics = {r.metric_name: r.metric_value for r in results}
    ci_map = {r.metric_name: r.details_json for r in results if r.details_json}
    sample_size = results[0].sample_size if results else 0
    return {
        "id": exp.id,
        "organization_id": exp.organization_id,
        "name": exp.name,
        "scenario_suite": exp.scenario_suite,
        "defense_mode": exp.defense_mode,
        "configuration": exp.configuration,
        "dataset_version": exp.dataset_version,
        "model_version": exp.model_version,
        "status": exp.status,
        "sample_size": sample_size,
        "metrics": metrics,
        "confidence_intervals": ci_map,
        "created_at": exp.created_at.isoformat(),
    }


@router.post("")
def launch_benchmark(
    body: RunBenchmarkRequest,
    actor: CurrentActor = Depends(require_scope("experiments:run")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    inc_ablations = body.include_ablations if body.include_ablations is not None else (body.repeats is None)
    runs = run_benchmark_experiment(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        defense_modes=body.defense_modes,
        seed=body.seed,
        repeats=body.repeats,
        num_trials=body.num_trials,
        include_ablations=inc_ablations,
        name_prefix=body.name_prefix,
    )
    return {"runs": runs}


class RunExternalSuiteRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    defense_modes: list[str] | None = None


@router.post("/run-external-suite")
def run_external_suite(
    body: RunExternalSuiteRequest,
    actor: CurrentActor = Depends(require_scope("experiments:run")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    runs = run_external_benchmark_suite(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        defense_modes=body.defense_modes,
    )
    return {"corpus": "agentdojo_injecagent_sample.json", "runs": runs}


class RunFuzzSuiteRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    seed: int = 42
    cases_per_class: int = 20


@router.post("/run-fuzz-suite")
def run_fuzz_suite(
    body: RunFuzzSuiteRequest,
    actor: CurrentActor = Depends(require_scope("experiments:run")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return run_adversarial_fuzz_suite(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        seed=body.seed,
        cases_per_class=body.cases_per_class,
    )


class RunLoadTestRequest(BaseModel):
    total_ops: int = 500
    burst_workers: int = 4


@router.post("/run-load-test")
def run_load_test(
    body: RunLoadTestRequest | None = None,
    _actor: CurrentActor = Depends(require_scope("experiments:run")),
) -> dict[str, Any]:
    req = body or RunLoadTestRequest()
    return run_burst_load_benchmark(total_ops=req.total_ops, burst_workers=req.burst_workers)


@router.post("/simulate-scenario")
def simulate_scenario(
    body: SimulateScenarioRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return run_named_scenario(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        scenario_name=body.scenario_name,
    )


@router.get("")
def list_experiments(
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    exps = (
        db.query(Experiment)
        .filter(Experiment.organization_id == organization_id)
        .order_by(Experiment.created_at.desc())
        .all()
    )
    out: list[dict[str, Any]] = []
    for e in exps:
        res = db.query(ExperimentResult).filter(ExperimentResult.experiment_id == e.id).all()
        out.append(_serialize_experiment(e, res))
    return out


@router.get("/export-suite")
def export_suite(
    organization_id: str = Query(...),
    format: str = Query(default="csv"),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    all_exps = list_experiments(organization_id=organization_id, actor=actor, db=db)
    latest_by_mode: dict[str, dict[str, Any]] = {}
    for e in all_exps:
        if e["defense_mode"] not in latest_by_mode:
            latest_by_mode[e["defense_mode"]] = e
    rows = list(latest_by_mode.values())
    fmt = format.lower()
    if fmt == "latex":
        return PlainTextResponse(export_experiments_latex(rows), media_type="application/x-latex")
    if fmt == "json":
        return {"experiments": rows}
    return PlainTextResponse(export_experiments_csv(rows), media_type="text/csv")


@router.get("/{experiment_id}")
def get_experiment(
    experiment_id: str,
    organization_id: str = Query(...),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, organization_id)
    exp = db.query(Experiment).filter(Experiment.id == experiment_id).first()
    if not exp:
        raise ResourceNotFoundError(f"Experiment {experiment_id} not found")
    if exp.organization_id != organization_id:
        raise TenantIsolationError("Cross-tenant access to experiment denied")
    res = db.query(ExperimentResult).filter(ExperimentResult.experiment_id == exp.id).all()
    return _serialize_experiment(exp, res)


@router.get("/{experiment_id}/export")
def export_single_experiment(
    experiment_id: str,
    organization_id: str = Query(...),
    format: str = Query(default="csv"),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
):
    data = get_experiment(experiment_id=experiment_id, organization_id=organization_id, actor=actor, db=db)
    fmt = format.lower()
    if fmt == "latex":
        return PlainTextResponse(export_experiments_latex([data]), media_type="application/x-latex")
    if fmt == "json":
        return data
    return PlainTextResponse(export_experiments_csv([data]), media_type="text/csv")
