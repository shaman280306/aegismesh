"""API v1 router aggregation."""

from fastapi import APIRouter

from app.api.v1 import (
    a2a,
    agents,
    alerts,
    analytics,
    approvals,
    arena,
    assurance,
    audit,
    auth,
    authorize,
    compliance,
    compositional,
    delegations,
    effects,
    executions,
    experiments,
    forensics,
    health,
    lab,
    mcp,
    metrics,
    policies,
    policy_synthesis,
    provenance,
    rag,
    stream,
    tasks,
    transparency,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(metrics.router)
api_router.include_router(auth.router)
api_router.include_router(agents.router)
api_router.include_router(tasks.router)
api_router.include_router(delegations.router)
api_router.include_router(authorize.router)
api_router.include_router(executions.router)
api_router.include_router(effects.router)
api_router.include_router(provenance.router)
api_router.include_router(audit.router)
api_router.include_router(policies.router)
api_router.include_router(alerts.router)
api_router.include_router(approvals.router)
api_router.include_router(mcp.router)
api_router.include_router(rag.router)
api_router.include_router(a2a.router)
api_router.include_router(forensics.router)
api_router.include_router(compliance.router)
api_router.include_router(stream.router)
api_router.include_router(lab.router)
api_router.include_router(experiments.router)
api_router.include_router(analytics.router)
api_router.include_router(assurance.router)
api_router.include_router(compositional.router)
api_router.include_router(transparency.router)
api_router.include_router(policy_synthesis.router)
api_router.include_router(arena.router)
