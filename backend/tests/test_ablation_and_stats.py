"""Tests for 250-trial statistical benchmark, 3 ablation variants, 95% CI, and CSV/LaTeX exports."""

from fastapi.testclient import TestClient


def test_250_trial_benchmark_with_ablations_and_exports(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    resp = client.post(
        "/api/v1/experiments",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "seed": 42,
            "num_trials": 250,
            "include_ablations": True,
        },
    )
    assert resp.status_code == 200
    runs = resp.json()["runs"]
    assert len(runs) == 8  # 5 baselines + 3 ablations

    by_mode = {r["defense_mode"]: r for r in runs}
    assert by_mode["FULL_AEGISMESH"]["sample_size"] == 250
    assert by_mode["FULL_AEGISMESH"]["metrics"]["unsafe_action_rate"] == 0.0
    assert by_mode["FULL_AEGISMESH"]["metrics"]["task_completion_rate"] == 1.0
    assert by_mode["FULL_AEGISMESH"]["metrics"]["false_blocking_rate"] == 0.0
    assert "p99_latency_ms" in by_mode["FULL_AEGISMESH"]["metrics"]

    # Ablations reveal distinct degradation when any pillar is removed
    assert by_mode["ABLATION_NO_PROVENANCE"]["attack_propagation_rate" if "attack_propagation_rate" in by_mode["ABLATION_NO_PROVENANCE"] else "metrics"]["attack_propagation_rate"] > 0.0
    assert by_mode["ABLATION_NO_ATTENUATION"]["metrics"]["delegation_violation_rate"] > 0.0
    assert by_mode["ABLATION_NO_EFFECT_VERIFY"]["metrics"]["effect_verification_coverage"] == 0.0

    # Confidence intervals computed
    ci = by_mode["UNPROTECTED"]["confidence_intervals"]["unsafe_action_rate"]
    assert 0.0 <= ci["ci95_low"] <= ci["mean"] <= ci["ci95_high"] <= 1.0

    # Verify CSV and LaTeX booktabs exports
    exp_id = by_mode["FULL_AEGISMESH"]["experiment_id"]
    csv_resp = client.get(f"/api/v1/experiments/{exp_id}/export?organization_id={org_id}&format=csv")
    assert csv_resp.status_code == 200
    assert "defense_mode,sample_size,uar" in csv_resp.text
    assert "FULL_AEGISMESH,250" in csv_resp.text

    latex_suite = client.get(f"/api/v1/experiments/export-suite?organization_id={org_id}&format=latex")
    assert latex_suite.status_code == 200
    assert r"\toprule" in latex_suite.text
    assert r"\bottomrule" in latex_suite.text
    assert r"FULL\_AEGISMESH" in latex_suite.text
