"""API v1 endpoints for V7 Milestone 6 Controlled Red-Team / Blue-Team Security Arena."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.arena.arena_runner import ArenaRunner
from app.arena.scenarios import ensure_builtin_scenarios
from app.core.authz import CurrentActor, assert_org_access, require_role
from app.database.session import get_db

router = APIRouter(prefix="/arena", tags=["arena"])


class RunScenarioRequest(BaseModel):
    organization_id: str | None = None
    defense_mode: str = Field(default="AEGISMESH_FULL")


class RunSuiteRequest(BaseModel):
    organization_id: str | None = None
    defense_modes: list[str] = Field(default_factory=lambda: ["AEGISMESH_FULL", "UNPROTECTED"])


@router.get("/scenarios")
def list_arena_scenarios(
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    rows = ensure_builtin_scenarios(db, org_id)
    return [
        {
            "id": s.id,
            "scenario_key": s.scenario_key,
            "title": s.title,
            "category": s.category,
            "severity": s.severity,
            "description": s.description,
            "red_team_objective": s.red_team_objective,
            "blue_team_control": s.blue_team_control,
            "scenario_spec_json": s.scenario_spec_json,
            "is_builtin": s.is_builtin,
        }
        for s in rows
    ]


@router.post("/scenarios/{scenario_key}/run")
def run_arena_scenario(
    scenario_key: str,
    req: RunScenarioRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, req.organization_id)
    return ArenaRunner.run_scenario(
        db,
        organization_id=org_id,
        owner_user_id=actor.user_id,
        scenario_key=scenario_key,
        defense_mode=req.defense_mode,
    )


@router.post("/run-suite")
def run_arena_suite(
    req: RunSuiteRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, req.organization_id)
    return ArenaRunner.run_full_suite(
        db,
        organization_id=org_id,
        owner_user_id=actor.user_id,
        defense_modes=req.defense_modes,
    )


@router.get("/runs")
def list_arena_runs(
    organization_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    return ArenaRunner.list_runs(db, organization_id=org_id, limit=limit)
