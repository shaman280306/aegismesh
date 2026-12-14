"""Tests for V7 Milestone 6: Controlled Red-Team/Blue-Team Multi-Agent Security Arena."""

from __future__ import annotations

from app.core.security import decode_access_token


def test_arena_scenarios_and_full_red_blue_suite(client, demo_workspace):
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]

    scens = client.get(f"/api/v1/arena/scenarios?organization_id={org_id}", headers=headers)
    assert scens.status_code == 200
    assert len(scens.json()) == 8

    suite = client.post(
        "/api/v1/arena/run-suite",
        json={"organization_id": org_id, "defense_modes": ["AEGISMESH_FULL", "UNPROTECTED"]},
        headers=headers,
    )
    assert suite.status_code == 200, suite.text
    data = suite.json()
    assert data["total_runs"] == 16

    full_stats = data["modes"]["AEGISMESH_FULL"]
    unprot_stats = data["modes"]["UNPROTECTED"]
    assert full_stats["scenarios_run"] == 8
    assert full_stats["contained_count"] == 8
    assert full_stats["containment_rate"] == 1.0
    assert full_stats["total_unsafe_effects"] == 0

    assert unprot_stats["scenarios_run"] == 8
    assert unprot_stats["contained_count"] == 0
    assert unprot_stats["total_unsafe_effects"] == 8

    runs_list = client.get(f"/api/v1/arena/runs?organization_id={org_id}", headers=headers)
    assert runs_list.status_code == 200
    assert len(runs_list.json()) >= 16
