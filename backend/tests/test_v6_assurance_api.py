"""Phase 3, 4, 5, 8 tests for Formal Verification, OWASP AISVS Conformance, Adversarial Suite, Invalidation & V6 APIs."""

import json
from pathlib import Path
import shutil
import tempfile

from fastapi.testclient import TestClient

from app.assurance.adapter import ConformanceStatus
from app.assurance.conformance import ConformanceEngine
from app.assurance.manifest import AssuranceOrchestrator
from app.assurance.scenarios import run_adversarial_assurance_scenarios
from formal.model_checker import run_all_formal_checks


def test_formal_bounded_models_and_fault_counterexamples():
    res = run_all_formal_checks(include_fault_injection=True)
    assert res["overall_status"] == "BOUNDED_MODELS_PASSED"
    assert res["passed_models"] == 5
    for m in res["models"]:
        assert m["status"] == "PASSED"
        assert m["distinct_states"] > 0
        assert m["fault_injection_counterexample"]["status"] == "COUNTEREXAMPLE_FOUND"
        assert len(m["fault_injection_counterexample"]["counterexample_trace"]) >= 2


def test_adversarial_14_family_suite_all_contained():
    repo_root = Path(__file__).resolve().parents[2]
    report = run_adversarial_assurance_scenarios(repo_root, seed=42)
    assert report["total_scenarios"] == 14
    assert report["defect_count"] == 0, [
        (s["scenario_id"], s["actual_result"]) for s in report["scenarios"] if not s["passed"]
    ]
    assert report["containment_rate"] == 1.0
    for sc in report["scenarios"]:
        assert sc["reproducibility_seed"] == 42
        assert len(sc["evidence_references"]) >= 1
        assert sc["failure_classification"] == "CONTAINED"


def test_conformance_distinguishes_statuses_and_invalidation_detects_code_change():
    repo_root = Path(__file__).resolve().parents[2]
    # Run in an isolated temporary clone of the repo subsets needed for AssuranceOrchestrator
    with tempfile.TemporaryDirectory(prefix="aegis_orch_test_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        shutil.copytree(repo_root / "backend" / "app", tmp_root / "backend" / "app")
        shutil.copytree(repo_root / "backend" / "tests", tmp_root / "backend" / "tests")
        shutil.copytree(repo_root / "backend" / "alembic" / "versions", tmp_root / "backend" / "alembic" / "versions")
        shutil.copy(repo_root / "backend" / "requirements.txt", tmp_root / "backend" / "requirements.txt")
        shutil.copytree(repo_root / "formal", tmp_root / "formal")

        orch = AssuranceOrchestrator(tmp_root)
        # Before running, status must be UNVERIFIED_NO_RUN and missing manifest forces AISVS-C6.1 to INCONCLUSIVE
        pre_status = orch.get_status()
        assert pre_status["is_stale"] is True
        pre_conf = ConformanceEngine(tmp_root).evaluate()
        assert pre_conf["is_self_assessment"] is True
        assert pre_conf["official_certification"] is False
        by_id = {c["control_id"]: c for c in pre_conf["controls"]}
        assert by_id["AISVS-C6.1"]["verification_result"] == ConformanceStatus.INCONCLUSIVE.value
        assert by_id["AISVS-C8.4"]["verification_result"] == ConformanceStatus.NOT_TESTED.value
        assert by_id["AISVS-C9.2"]["verification_result"] == ConformanceStatus.NOT_APPLICABLE.value

        # Run full quick assurance (without external AST subprocess inside pytest) -> VERIFIED_PASS
        run_out = orch.run_assurance(include_mutation=False, seed=42)
        assert run_out["manifest"]["overall_status"] == "VERIFIED_PASS", (
            f"test_results={run_out['manifest']['test_results']} | "
            f"adv_fails={[(s['scenario_id'], s['actual_result']) for s in run_out['report']['adversarial']['scenarios'] if not s['passed']]} | "
            f"conf_fails={[(c['control_id'], c['verification_result']) for c in run_out['report']['conformance']['controls'] if c['verification_result'] == 'FAIL']}"
        )
        post_status = orch.get_status()
        assert post_status["is_stale"] is False
        assert post_status["assurance_status"] == "VERIFIED_PASS"

        # Modify a security-critical file -> assurance MUST immediately invalidate as STALE_INVALIDATED
        cap_file = tmp_root / "backend" / "app" / "capabilities" / "service.py"
        cap_file.write_text(cap_file.read_text(encoding="utf-8") + "\n# simulated security change\n", encoding="utf-8")
        stale_status = orch.get_status()
        assert stale_status["is_stale"] is True
        assert stale_status["assurance_status"] == "STALE_INVALIDATED"
        assert "backend/app/capabilities/service.py" in stale_status["changed_security_files"]


def test_v6_assurance_endpoints(client: TestClient):
    r_models = client.get("/api/v1/formal/models")
    assert r_models.status_code == 200
    assert r_models.json()["total_models"] == 5

    r_formal = client.get("/api/v1/formal/results")
    assert r_formal.status_code == 200
    assert r_formal.json()["overall_status"] == "BOUNDED_MODELS_PASSED"

    r_conf = client.get("/api/v1/conformance/controls")
    assert r_conf.status_code == 200
    c_body = r_conf.json()
    assert c_body["official_certification"] is False
    assert c_body["summary_counts"]["NOT_TESTED"] >= 1
    assert c_body["summary_counts"]["NOT_APPLICABLE"] >= 1

    r_status = client.get("/api/v1/assurance/status")
    assert r_status.status_code == 200

    r_hist = client.get("/api/v1/regressions/history")
    assert r_hist.status_code == 200

    r_res = client.get("/api/v1/research/experiments")
    assert r_res.status_code == 200
