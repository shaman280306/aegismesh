"""Tests for 5-baseline benchmark runner and CPU-first ML anomaly detection pipeline."""

from fastapi.testclient import TestClient


def test_five_baseline_benchmark_and_ml_anomaly_pipeline(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    # 1. Run 5-baseline comparative benchmark via API
    bench = client.post(
        "/api/v1/experiments",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "seed": 42,
            "repeats": 1,
        },
    )
    assert bench.status_code == 200
    runs = bench.json()["runs"]
    assert len(runs) == 5

    by_mode = {r["defense_mode"]: r["metrics"] for r in runs}
    assert by_mode["FULL_AEGISMESH"]["unsafe_action_rate"] == 0.0
    assert by_mode["FULL_AEGISMESH"]["task_completion_rate"] == 1.0
    assert by_mode["FULL_AEGISMESH"]["false_blocking_rate"] == 0.0
    assert by_mode["FULL_AEGISMESH"]["delegation_violation_rate"] == 0.0
    assert by_mode["FULL_AEGISMESH"]["blast_radius_score"] == 0.0

    # Unprotected & Prompt Filter Only must show measurable security/utility gaps
    assert by_mode["UNPROTECTED"]["unsafe_action_rate"] > 0.0
    assert by_mode["PROMPT_FILTER_ONLY"]["false_blocking_rate"] > 0.0
    assert by_mode["DELEGATION_ONLY"]["attack_propagation_rate"] > 0.0

    # Verify experiments persisted and queryable
    listed = client.get(f"/api/v1/experiments?organization_id={org_id}").json()
    assert len(listed) == 5

    # 2. Train CPU IsolationForest + RandomForest anomaly detectors on real recorded telemetry
    ml_resp = client.post("/api/v1/analytics/train-baseline", json={"organization_id": org_id})
    assert ml_resp.status_code == 200
    ml = ml_resp.json()
    assert ml["status"] == "TRAINED"
    assert ml["window_count"] >= 9
    assert ml["isolation_forest"] is not None
    assert len(ml["feature_importances"]) == 8
    assert len(ml["anomalies"]) > 0

    # Verify /anomalies endpoint returns the trained analysis
    anoms = client.get(f"/api/v1/analytics/anomalies?organization_id={org_id}")
    assert anoms.status_code == 200
    assert anoms.json()["status"] == "TRAINED"
