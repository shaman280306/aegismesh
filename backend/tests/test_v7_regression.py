"""V7 Final Regression & End-to-End Integration Check."""

from __future__ import annotations

import os
from pathlib import Path

from app.core.security import decode_access_token
from formal.v7.v7_model_checker import run_v7_compositional_formal_check, run_v7_merkle_formal_check


def test_v7_end_to_end_pipeline_integration(client, demo_workspace):
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]

    # 1. Verify compositional monitor + budget rules ready
    m = client.get(f"/api/v1/compositional/monitors?organization_id={org_id}", headers=headers)
    assert m.status_code == 200 and m.json()["total_rules"] >= 5

    # 2. Verify Merkle transparency checkpoint + integrity
    cp = client.post(
        "/api/v1/transparency/checkpoints",
        json={"organization_id": org_id, "sync_audit_records": True},
        headers=headers,
    )
    assert cp.status_code == 200
    assert cp.json()["witness_record"]["verification_status"] == "VERIFIED"

    ver = client.get(f"/api/v1/transparency/verify?organization_id={org_id}", headers=headers)
    assert ver.status_code == 200 and ver.json()["valid"] is True

    # 3. Verify Policy Synthesis produces pending human-gated candidates
    syn = client.post(
        "/api/v1/policy-synthesis/run",
        json={"organization_id": org_id, "include_formal_counterexamples": True},
        headers=headers,
    )
    assert syn.status_code == 200 and len(syn.json()["candidates"]) >= 1

    # 4. Verify Arena + MCP transport health endpoints are live
    th = client.get(f"/api/v1/mcp/transport-health?organization_id={org_id}", headers=headers)
    assert th.status_code == 200 and "stdio" in th.json()["transports"]

    sc = client.get(f"/api/v1/arena/scenarios?organization_id={org_id}", headers=headers)
    assert sc.status_code == 200 and len(sc.json()) == 8

    # 5. V7 bounded formal checks pass cleanly
    fc = run_v7_compositional_formal_check()
    fm = run_v7_merkle_formal_check()
    assert fc["status"] == "PASSED"
    assert fm["status"] == "PASSED"
    assert len(fc["fault_injection_counterexamples"]) == 4
    assert len(fm["fault_injection_counterexamples"]) == 3
