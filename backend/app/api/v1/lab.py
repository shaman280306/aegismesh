"""Attack Simulation Lab endpoints including Live LLM Agent execution."""

import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

_REPO_ROOT = str(Path(__file__).resolve().parents[4])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from app.core.authz import CurrentActor, assert_org_access, require_role
from app.database.session import get_db
from integrations.llm_agent.runner import LiveMultiAgentRunner

router = APIRouter(prefix="/lab", tags=["lab"])


class RunLiveAgentRequest(BaseModel):
    organization_id: str
    owner_user_id: str
    scenario_mode: str = "indirect_injection"  # benign | indirect_injection
    provider: str = "auto"  # auto | groq | openai | ollama | deterministic_fallback
    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None


@router.post("/run-live-agent")
def run_live_agent(
    body: RunLiveAgentRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return LiveMultiAgentRunner.run_live_workflow(
        db=db,
        organization_id=body.organization_id,
        owner_user_id=body.owner_user_id,
        scenario_mode=body.scenario_mode,
        provider=body.provider,
        model=body.model,
        api_key=body.api_key,
        base_url=body.base_url,
    )
