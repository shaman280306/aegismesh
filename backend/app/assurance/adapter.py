"""Pluggable target-agnostic SecurityTargetAdapter interface and AegisMesh self-target adapter."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class ConformanceStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_TESTED = "NOT_TESTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INCONCLUSIVE = "INCONCLUSIVE"


class SecurityTargetAdapter(ABC):
    """Independent evaluation contract implementable by AegisMesh or external agent security targets."""

    target_name: str
    target_version: str
    is_self_assessment: bool = True

    @abstractmethod
    def discover_capabilities(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def execute_test_case(self, case_id: str, context: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def collect_evidence(self, case_id: str, raw_outcome: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def verify_evidence(self, case_id: str, evidence: dict[str, Any]) -> ConformanceStatus:
        raise NotImplementedError

    @abstractmethod
    def report_result(self, results: list[dict[str, Any]]) -> dict[str, Any]:
        raise NotImplementedError


class AegisMeshSelfTargetAdapter(SecurityTargetAdapter):
    """Evaluates AegisMesh control-plane invariants using live codebase checks and verification artifacts.

    NOTE: This adapter evaluates AegisMesh itself (self-assessment) and explicitly marks
    certification claims as False; missing artifacts never escalate to PASS.
    """

    target_name = "AegisMesh Control Plane (Self-Target)"
    target_version = "6.0.0"
    is_self_assessment = True

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root

    def discover_capabilities(self) -> dict[str, Any]:
        subsystems = {
            "capabilities": (self.repo_root / "backend" / "app" / "capabilities" / "service.py").exists(),
            "delegation": (self.repo_root / "backend" / "app" / "delegation" / "service.py").exists(),
            "kms_rotation": (self.repo_root / "backend" / "app" / "core" / "kms.py").exists(),
            "approvals": (self.repo_root / "backend" / "app" / "approvals" / "service.py").exists(),
            "audit_ledger": (self.repo_root / "backend" / "app" / "audit" / "service.py").exists(),
            "mcp_integrity": (self.repo_root / "backend" / "app" / "mcp" / "service.py").exists(),
            "rag_firewall": (self.repo_root / "backend" / "app" / "rag" / "service.py").exists(),
            "a2a_bus": (self.repo_root / "backend" / "app" / "a2a" / "service.py").exists(),
            "hardware_hsm_pkcs11": False,
            "multi_node_distributed_lock": False,
        }
        return {
            "target": self.target_name,
            "version": self.target_version,
            "is_self_assessment": True,
            "official_certification": False,
            "subsystems_present": subsystems,
            "discovered_at_utc": datetime.now(timezone.utc).isoformat(),
        }

    def execute_test_case(self, case_id: str, context: dict[str, Any]) -> dict[str, Any]:
        handler = context.get("probe")
        if handler is None:
            return {
                "case_id": case_id,
                "executed": False,
                "error": None,
                "status_hint": context.get("default_status", ConformanceStatus.NOT_TESTED.value),
            }
        try:
            outcome = handler()
            return {"case_id": case_id, "executed": True, "outcome": outcome, "error": None}
        except Exception as exc:
            return {"case_id": case_id, "executed": True, "outcome": None, "error": str(exc)}

    def collect_evidence(self, case_id: str, raw_outcome: dict[str, Any]) -> dict[str, Any]:
        return {
            "case_id": case_id,
            "collected_at_utc": datetime.now(timezone.utc).isoformat(),
            "executed": raw_outcome.get("executed", False),
            "outcome": raw_outcome.get("outcome"),
            "error": raw_outcome.get("error"),
            "status_hint": raw_outcome.get("status_hint"),
        }

    def verify_evidence(self, case_id: str, evidence: dict[str, Any]) -> ConformanceStatus:
        if evidence.get("error"):
            return ConformanceStatus.FAIL
        hint = evidence.get("status_hint")
        if not evidence.get("executed"):
            if hint == ConformanceStatus.NOT_APPLICABLE.value:
                return ConformanceStatus.NOT_APPLICABLE
            if hint == ConformanceStatus.INCONCLUSIVE.value:
                return ConformanceStatus.INCONCLUSIVE
            return ConformanceStatus.NOT_TESTED
        outcome = evidence.get("outcome")
        if not isinstance(outcome, dict) or not outcome.get("evidence_refs"):
            return ConformanceStatus.INCONCLUSIVE
        if outcome.get("passed") is True:
            return ConformanceStatus.PASS
        if outcome.get("passed") is False:
            return ConformanceStatus.FAIL
        return ConformanceStatus.INCONCLUSIVE

    def report_result(self, results: list[dict[str, Any]]) -> dict[str, Any]:
        counts = {status.value: 0 for status in ConformanceStatus}
        for row in results:
            counts[row["verification_result"]] = counts.get(row["verification_result"], 0) + 1
        return {
            "target_name": self.target_name,
            "target_version": self.target_version,
            "is_self_assessment": self.is_self_assessment,
            "official_certification": False,
            "summary_counts": counts,
            "controls": results,
        }
