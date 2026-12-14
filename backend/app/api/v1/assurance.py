"""V6 Formal Assurance, Conformance, Regression History, and Research API endpoints."""

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.assurance.conformance import ConformanceEngine
from app.assurance.manifest import AssuranceOrchestrator
from app.core.authz import CurrentActor, get_current_actor, require_role
from formal.model_checker import write_verification_results

router = APIRouter(tags=["assurance-v6"])

_REPO_ROOT = Path(__file__).resolve().parents[4]

FORMAL_MODEL_CATALOG = [
    {
        "model_id": "capability_delegation",
        "title": "Capability Delegation & Attenuation State Machine",
        "tla_spec_path": "formal/capabilities/CapabilityDelegation.tla",
        "cfg_path": "formal/capabilities/CapabilityDelegation.cfg",
        "state_variables": ["caps", "consumedNonces", "now", "authLog"],
        "invariants": [
            "Inv1_ChildNeverExceedsParent",
            "Inv2_RevokedCannotAuthorize",
            "Inv3_TaskBindingPreserved",
            "Inv4_SingleUseNonceUnique",
            "Inv5_NormalizationNonExpansion",
        ],
        "bounds": "MaxDepth=2, MaxTime=3, max_states=8000",
    },
    {
        "model_id": "key_rotation",
        "title": "Envelope KMS Key Rotation Lifecycle",
        "tla_spec_path": "formal/key_rotation/KeyRotation.tla",
        "cfg_path": "formal/key_rotation/KeyRotation.cfg",
        "state_variables": ["keyState", "graceExpiry", "currentActive", "now", "verifiedEvents"],
        "invariants": [
            "Inv_SingleActiveKey",
            "Inv_RevokedNeverVerifies",
            "Inv_GraceBounded",
            "Inv_LookupConsistent",
        ],
        "bounds": "MaxVersion=3, MaxTime=4, max_states=8000",
    },
    {
        "model_id": "human_approval",
        "title": "Human-in-the-Loop (HITL) Approval & Taint Ordering",
        "tla_spec_path": "formal/approvals/HumanApproval.tla",
        "cfg_path": "formal/approvals/HumanApproval.cfg",
        "state_variables": ["status", "boundTuple", "expiry", "now", "consumed", "postTainted", "stateMutated", "executedTuples"],
        "invariants": [
            "Inv_OnlyApprovedMutates",
            "Inv_TupleBound",
            "Inv_NoUnauthorizedStateMutation",
            "Inv_NoExecutionAfterPostApprovalTaint",
        ],
        "bounds": "MaxTime=3, 3 target tuples, max_states=5000",
    },
    {
        "model_id": "audit_ledger",
        "title": "Append-Only Hash-Chain Audit Ledger",
        "tla_spec_path": "formal/audit_ledger/AuditLedger.tla",
        "cfg_path": "formal/audit_ledger/AuditLedger.cfg",
        "state_variables": ["committedLedger", "anchoredTail", "ledger", "lastVerifyPass"],
        "invariants": [
            "Inv_CleanLedgerValid",
            "Inv_TamperNeverPassesVerification",
        ],
        "bounds": "MaxLen=3, Payloads={p1,p2}, max_states=5000",
    },
    {
        "model_id": "mcp_integrity",
        "title": "MCP Descriptor Integrity & Quarantine State Machine",
        "tla_spec_path": "formal/mcp_integrity/McpIntegrity.tla",
        "cfg_path": "formal/mcp_integrity/McpIntegrity.cfg",
        "state_variables": ["pinnedCanonicalHash", "manifestStatus", "liveDescriptor", "evalHistory"],
        "invariants": [
            "Inv_AllowImpliesPinnedAndMatch",
            "Inv_DriftAlwaysBlocked",
            "Inv_QuarantineFailClosed",
        ],
        "bounds": "3 canonical descriptor variants, max_states=3000",
    },
]


class AssuranceRunRequest(BaseModel):
    include_mutation: bool = False
    seed: int = 42


@router.get("/assurance/status")
def get_assurance_status(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    return AssuranceOrchestrator(_REPO_ROOT).get_status()


@router.get("/assurance/controls")
def get_assurance_controls(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    return ConformanceEngine(_REPO_ROOT).evaluate()


@router.post("/assurance/run")
def run_assurance_pipeline(
    payload: AssuranceRunRequest,
    _actor=Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
) -> dict[str, Any]:
    return AssuranceOrchestrator(_REPO_ROOT).run_assurance(
        include_mutation=payload.include_mutation,
        seed=payload.seed,
    )


@router.get("/assurance/runs/{run_id}")
def get_assurance_run(run_id: str, _actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    run = AssuranceOrchestrator(_REPO_ROOT).get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Assurance run '{run_id}' not found")
    return run


@router.get("/assurance/runs/{run_id}/evidence")
def get_assurance_run_evidence(run_id: str, _actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    orch = AssuranceOrchestrator(_REPO_ROOT)
    run = orch.get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Assurance run '{run_id}' not found")
    manifest = orch.get_status().get("latest_manifest") or {}
    return {
        "run_id": run_id,
        "git_commit": run.get("git_commit"),
        "overall_status": run.get("overall_status"),
        "evidence_artifact_hashes": manifest.get("evidence_artifact_hashes", {}),
        "controls_evidence": [
            {
                "control_id": c["control_id"],
                "verification_result": c["verification_result"],
                "required_evidence": c["required_evidence"],
                "observed_evidence_refs": c["observed_evidence_refs"],
            }
            for c in run.get("conformance", {}).get("controls", [])
        ],
        "adversarial_scenarios": run.get("adversarial", {}).get("scenarios", []),
    }


@router.get("/formal/models")
def list_formal_models(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    models = []
    for m in FORMAL_MODEL_CATALOG:
        spec_file = _REPO_ROOT / m["tla_spec_path"]
        models.append(
            {
                **m,
                "spec_exists": spec_file.exists(),
                "spec_preview": spec_file.read_text(encoding="utf-8")[:1200] if spec_file.exists() else "",
            }
        )
    return {"total_models": len(models), "models": models}


@router.get("/formal/results")
def get_formal_verification_results(
    refresh: bool = False,
    _actor: CurrentActor = Depends(get_current_actor),
) -> dict[str, Any]:
    results_path = _REPO_ROOT / "formal" / "verification_results.json"
    if refresh or not results_path.exists():
        return write_verification_results(results_path)
    return json.loads(results_path.read_text(encoding="utf-8"))


@router.get("/conformance/controls")
def get_conformance_controls(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    return ConformanceEngine(_REPO_ROOT).evaluate()


@router.get("/regressions/history")
def get_regression_history(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    orch = AssuranceOrchestrator(_REPO_ROOT)
    history = orch.get_regression_history()
    status = orch.get_status()
    return {
        "is_stale": status["is_stale"],
        "assurance_status": status["assurance_status"],
        "changed_security_files": status["changed_security_files"],
        "total_runs": len(history),
        "history": history,
    }


@router.get("/research/experiments")
def get_v6_research_experiments(_actor: CurrentActor = Depends(get_current_actor)) -> dict[str, Any]:
    eval_path = _REPO_ROOT / "research" / "results" / "v6_assurance_eval.json"
    if not eval_path.exists():
        return {
            "status": "NOT_RUN",
            "message": "Run research/v6_assurance_eval.py to generate empirical V6 assurance metrics.",
            "research_question": (
                "Can machine-checkable security invariants combined with independent, mutation-tested "
                "conformance evaluation improve the detection of security regressions in capability-based "
                "multi-agent execution systems?"
            ),
            "trials": [],
        }
    return json.loads(eval_path.read_text(encoding="utf-8"))
