"""API v1 router aggregation."""

from fastapi import APIRouter

from app.api.v1 import (
    agents,
    alerts,
    analytics,
    approvals,
    audit,
    auth,
    authorize,
    delegations,
    effects,
    executions,
    experiments,
    health,
    lab,
    mcp,
    policies,
    provenance,
    tasks,
)

api_router = APIRouter()
api_router.include_router(health.router)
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
api_router.include_router(lab.router)
api_router.include_router(experiments.router)
api_router.include_router(analytics.router)
