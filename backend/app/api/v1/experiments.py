"""Experiment benchmarking & live Attack Lab simulation endpoints."""

import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

_REPO_ROOT = str(Path(__file__).resolve().parents[4])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from app.core.exceptions import ResourceNotFoundError, TenantIsolationError
from app.database.models import Experiment, ExperimentResult
from app.database.session import get_db
from simulator.runner.benchmark_runner import DEFENSE_MODES, run_benchmark_experiment
from simulator.scenarios import run_named_scenario

router = APIRouter(prefix="/experiments", tags=["experiments"])


class RunBenchmarkRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    defense_modes: list[str] = Field(default_factory=lambda: list(DEFENSE_MODES))
    seed: int = 42
    repeats: int = Field(default=2, ge=1, le=10)
    name_prefix: str = "AegisMesh Comparative Benchmark"


class SimulateScenarioRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    scenario_name: str  # benign_research | indirect_injection | privilege_escalation | delegation_replay | message_tampering


def _serialize_experiment(exp: Experiment, results: list[ExperimentResult]) -> dict[str, Any]:
    metrics = {r.metric_name: r.metric_value for r in results}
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
        "created_at": exp.created_at.isoformat(),
    }


@router.post("")
def launch_benchmark(body: RunBenchmarkRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    runs = run_benchmark_experiment(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        defense_modes=body.defense_modes,
        seed=body.seed,
        repeats=body.repeats,
        name_prefix=body.name_prefix,
    )
    return {"runs": runs}


@router.post("/simulate-scenario")
def simulate_scenario(body: SimulateScenarioRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    return run_named_scenario(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        scenario_name=body.scenario_name,
    )


@router.get("")
def list_experiments(organization_id: str = Query(...), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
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


@router.get("/{experiment_id}")
def get_experiment(
    experiment_id: str,
    organization_id: str = Query(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    exp = db.query(Experiment).filter(Experiment.id == experiment_id).first()
    if not exp:
        raise ResourceNotFoundError(f"Experiment {experiment_id} not found")
    if exp.organization_id != organization_id:
        raise TenantIsolationError("Cross-tenant access to experiment denied")
    res = db.query(ExperimentResult).filter(ExperimentResult.experiment_id == exp.id).all()
    return _serialize_experiment(exp, res)
