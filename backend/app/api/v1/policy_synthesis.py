"""API v1 endpoints for V7 Milestone 5 Counterexample-Guided Policy Synthesis."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.authz import CurrentActor, assert_org_access, require_role
from app.database.session import get_db
from app.policy_synthesis.policy_candidate import PolicySynthesisService
from app.policy_synthesis.synthesis_report import build_synthesis_report

router = APIRouter(prefix="/policy-synthesis", tags=["policy-synthesis"])


class RunSynthesisRequest(BaseModel):
    organization_id: str | None = None
    include_formal_counterexamples: bool = True
    extra_traces: list[dict[str, Any]] = Field(default_factory=list)


class ReviewCandidateRequest(BaseModel):
    reviewer_note: str = Field(default="Reviewed by security operator", max_length=1000)


@router.post("/run")
def run_policy_synthesis(
    req: RunSynthesisRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, req.organization_id)
    res = PolicySynthesisService.run_synthesis(
        db,
        organization_id=org_id,
        extra_traces=req.extra_traces,
        include_formal_counterexamples=req.include_formal_counterexamples,
    )
    return {
        **res,
        "report": build_synthesis_report(run=res["run"], candidates=res["candidates"]),
    }


@router.get("/runs")
def list_synthesis_runs(
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    return PolicySynthesisService.list_runs(db, organization_id=org_id)


@router.get("/candidates")
def list_synthesis_candidates(
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    org_id = assert_org_access(actor, organization_id)
    return PolicySynthesisService.list_candidates(db, organization_id=org_id)


@router.get("/candidates/{candidate_id}")
def get_synthesis_candidate(
    candidate_id: str,
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER", "VIEWER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    return PolicySynthesisService.get_candidate_detail(db, organization_id=org_id, candidate_id=candidate_id)


@router.post("/candidates/{candidate_id}/approve")
def approve_synthesis_candidate(
    candidate_id: str,
    req: ReviewCandidateRequest,
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    return PolicySynthesisService.approve_and_activate(
        db,
        organization_id=org_id,
        candidate_id=candidate_id,
        reviewer_user_id=actor.user_id,
        reviewer_note=req.reviewer_note,
    )


@router.post("/candidates/{candidate_id}/reject")
def reject_synthesis_candidate(
    candidate_id: str,
    req: ReviewCandidateRequest,
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    return PolicySynthesisService.reject_candidate(
        db,
        organization_id=org_id,
        candidate_id=candidate_id,
        reviewer_user_id=actor.user_id,
        reviewer_note=req.reviewer_note,
    )


@router.post("/candidates/{candidate_id}/rollback")
def rollback_synthesis_candidate(
    candidate_id: str,
    req: ReviewCandidateRequest,
    organization_id: str | None = Query(default=None),
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    org_id = assert_org_access(actor, organization_id)
    return PolicySynthesisService.rollback_candidate(
        db,
        organization_id=org_id,
        candidate_id=candidate_id,
        reviewer_user_id=actor.user_id,
        reviewer_note=req.reviewer_note,
    )
