"""Tests for OpenTelemetry spans, Prometheus /metrics, signed Compliance Pack, and 500-op load test."""

from fastapi.testclient import TestClient

from simulator.scenarios.benign_research import run_benign_research_scenario


def test_telemetry_prometheus_compliance_and_burst_load(client: TestClient, db_session, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    run_benign_research_scenario(db_session, org_id, user_id)

    # 1. Prometheus /metrics exposition format
    prom = client.get("/api/v1/metrics")
    assert prom.status_code == 200
    assert "aegismesh_authorizations_total" in prom.text
    assert "aegismesh_blocks_total" in prom.text
    assert "aegismesh_authz_latency_ms_bucket" in prom.text
    assert "aegismesh_audit_chain_valid 1" in prom.text

    # 2. OpenTelemetry span breakdown JSON
    telem = client.get("/api/v1/metrics/telemetry").json()
    assert telem["span_count"] >= 1
    assert "policy_ms" in telem["avg_stage_latencies_ms"]
    assert "effect_hash_ms" in telem["avg_stage_latencies_ms"]

    # 3. Signed Compliance Evidence Pack
    pack = client.get(f"/api/v1/compliance/evidence-pack?organization_id={org_id}")
    assert pack.status_code == 200
    p_data = pack.json()
    assert p_data["audit_integrity"]["valid"] is True
    assert p_data["bundle_hash"]
    assert p_data["attestation_signature_hmac_sha256"]
    assert len(p_data["frameworks"]["OWASP_AGENTIC_TOP_10_2026"]) == 6
    assert len(p_data["frameworks"]["NIST_AI_RMF_1_0"]) == 4
    assert len(p_data["frameworks"]["SOC_2_TYPE_II"]) == 4

    # 4. 500-op sequential & burst concurrency load test
    load_resp = client.post(
        "/api/v1/experiments/run-load-test",
        json={"total_ops": 500, "burst_workers": 4},
    )
    assert load_resp.status_code == 200
    l_data = load_resp.json()
    assert l_data["completed_ops"] == 500
    assert l_data["error_count"] == 0
    assert l_data["audit_chain_valid"] is True
    assert l_data["throughput_ops_per_sec"] > 0
