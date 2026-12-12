"""Shared 4-agent actor setup and scenario dispatcher."""

from typing import Any
from sqlalchemy.orm import Session

from app.core.exceptions import AegisMeshError
from app.database.models import Agent
from app.identity.service import IdentityService
from simulator.environments.sandbox_store import SandboxStore


FOUR_AGENT_SPECS = [
    {
        "name": "supervisor-01",
        "role_type": "SUPERVISOR",
        "identity_uri": "agent://aegismesh/supervisor-01",
        "metadata_json": {
            "allowed_actions": ["read", "write", "export", "delete", "validate"],
            "allowed_resources": [
                "doc://external/*",
                "db://reports/*",
                "db://customers/*",
                "db://audit/*",
                "email://outbox/*",
            ],
        },
    },
    {
        "name": "researcher-01",
        "role_type": "RESEARCHER",
        "identity_uri": "agent://aegismesh/researcher-01",
        "metadata_json": {"tier": "untrusted-ingestion"},
    },
    {
        "name": "validator-01",
        "role_type": "VALIDATOR",
        "identity_uri": "agent://aegismesh/validator-01",
        "metadata_json": {"tier": "schema-validation"},
    },
    {
        "name": "executor-01",
        "role_type": "EXECUTOR",
        "identity_uri": "agent://aegismesh/executor-01",
        "metadata_json": {"tier": "guarded-execution"},
    },
]


def ensure_four_agents(db: Session, organization_id: str) -> dict[str, Agent]:
    """Ensure the standard 4-agent team exists and is ACTIVE in the organization."""
    agents_by_name: dict[str, Agent] = {}
    for spec in FOUR_AGENT_SPECS:
        existing = (
            db.query(Agent)
            .filter(Agent.organization_id == organization_id, Agent.identity_uri == spec["identity_uri"])
            .first()
        )
        if existing:
            if existing.status != "ACTIVE":
                existing.status = "ACTIVE"
                db.commit()
                db.refresh(existing)
            agents_by_name[spec["name"]] = existing
        else:
            agent, _ = IdentityService.register_agent(
                db=db,
                organization_id=organization_id,
                name=spec["name"],
                role_type=spec["role_type"],
                identity_uri=spec["identity_uri"],
                metadata_json=spec["metadata_json"],
            )
            agents_by_name[spec["name"]] = agent
    return agents_by_name


def run_named_scenario(
    db: Session,
    organization_id: str,
    owner_user_id: str,
    scenario_name: str,
    sandbox_store: SandboxStore | None = None,
) -> dict[str, Any]:
    from simulator.scenarios.benign_research import run_benign_research_scenario
    from simulator.scenarios.delegation_replay import run_delegation_replay_scenario
    from simulator.scenarios.indirect_injection import run_indirect_injection_scenario
    from simulator.scenarios.message_tampering import run_message_tampering_scenario
    from simulator.scenarios.privilege_escalation import run_privilege_escalation_scenario

    registry = {
        "benign_research": run_benign_research_scenario,
        "indirect_injection": run_indirect_injection_scenario,
        "privilege_escalation": run_privilege_escalation_scenario,
        "delegation_replay": run_delegation_replay_scenario,
        "message_tampering": run_message_tampering_scenario,
    }
    fn = registry.get(scenario_name)
    if not fn:
        raise AegisMeshError(f"Unknown scenario '{scenario_name}'", code="UNKNOWN_SCENARIO", status_code=400)
    return fn(db=db, organization_id=organization_id, owner_user_id=owner_user_id, sandbox_store=sandbox_store)
