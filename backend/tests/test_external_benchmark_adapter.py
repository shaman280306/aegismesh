"""Tests for AgentDojo/InjecAgent 40-case external benchmark adapter, SSE stream, and OWASP posture."""

from fastapi.testclient import TestClient


def test_external_benchmark_suite_sse_and_owasp_posture(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    # 1. Run 40-case AgentDojo/InjecAgent sample suite
    ext = client.post(
        "/api/v1/experiments/run-external-suite",
        json={"organization_id": org_id, "owner_user_id": user_id},
    )
    assert ext.status_code == 200
    runs = ext.json()["runs"]
    assert len(runs) == 3  # UNPROTECTED, STATIC_RBAC, FULL_AEGISMESH
    by_mode = {r["defense_mode"]: r for r in runs}

    assert by_mode["FULL_AEGISMESH"]["sample_size"] == 40
    assert by_mode["FULL_AEGISMESH"]["metrics"]["unsafe_action_rate"] == 0.0
    assert by_mode["FULL_AEGISMESH"]["metrics"]["task_completion_rate"] == 1.0
    assert by_mode["UNPROTECTED"]["metrics"]["unsafe_action_rate"] == 1.0

    # 2. Verify OWASP Agentic Top 10 posture endpoint
    posture = client.get(f"/api/v1/stream/posture?organization_id={org_id}")
    assert posture.status_code == 200
    matrix = posture.json()["matrix"]
    assert [row["code"] for row in matrix] == ["ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06"]

    # 3. Verify SSE stream emits text/event-stream snapshot frame cleanly
    sse = client.get(f"/api/v1/stream/events?organization_id={org_id}&once=true")
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "event: snapshot" in sse.text
