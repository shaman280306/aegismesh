"""Phase 5 machine-readable Assurance Manifest, code-change invalidation detector, and regression tracker."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
from typing import Any

from app.assurance.conformance import ConformanceEngine
from app.assurance.mutation import run_mutation_testing
from app.assurance.scenarios import run_adversarial_assurance_scenarios
from app.core.security import sha256_hex
from app.database.base import new_uuid
from formal.model_checker import FORMAL_MODEL_VERSION, write_verification_results

SECURITY_CRITICAL_PATHS = [
    "backend/app/capabilities",
    "backend/app/delegation",
    "backend/app/policies",
    "backend/app/authorization",
    "backend/app/provenance",
    "backend/app/audit",
    "backend/app/approvals",
    "backend/app/mcp",
    "backend/app/rag",
    "backend/app/a2a",
    "backend/app/identity",
    "backend/app/core/kms.py",
    "backend/app/core/security.py",
    "backend/alembic/versions",
    "formal/capabilities/CapabilityDelegation.tla",
    "formal/key_rotation/KeyRotation.tla",
    "formal/approvals/HumanApproval.tla",
    "formal/audit_ledger/AuditLedger.tla",
    "formal/mcp_integrity/McpIntegrity.tla",
]


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compute_security_code_hashes(repo_root: Path) -> tuple[str, dict[str, str]]:
    """Compute per-file and aggregate SHA-256 digests for all security-critical modules."""
    file_hashes: dict[str, str] = {}
    for rel in SECURITY_CRITICAL_PATHS:
        target = repo_root / rel
        if not target.exists():
            continue
        if target.is_file():
            file_hashes[rel] = _file_sha256(target)
        else:
            for p in sorted(target.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.suffix in (".py", ".tla", ".cfg"):
                    file_hashes[p.relative_to(repo_root).as_posix()] = _file_sha256(p)
    aggregate = sha256_hex(file_hashes)
    return aggregate, file_hashes


def _get_git_meta(repo_root: Path) -> tuple[str, bool]:
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(repo_root), stderr=subprocess.DEVNULL, text=True
        ).strip() or "unknown"
        dirty = bool(
            subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=str(repo_root), stderr=subprocess.DEVNULL, text=True
            ).strip()
        )
        return commit, dirty
    except Exception:
        return "unknown", False


def _get_alembic_head(repo_root: Path) -> str:
    versions_dir = repo_root / "backend" / "alembic" / "versions"
    if not versions_dir.exists():
        return "unknown"
    files = sorted(p.name for p in versions_dir.glob("*.py"))
    return files[-1].split("_", 1)[0] if files else "unknown"


def _compute_lockfile_hash(repo_root: Path) -> str:
    hashes: dict[str, str] = {}
    for rel in ("backend/requirements.txt", "frontend/package-lock.json", "frontend/package.json"):
        p = repo_root / rel
        if p.exists():
            hashes[rel] = _file_sha256(p)
    return sha256_hex(hashes)


class AssuranceOrchestrator:
    """Executes bounded formal, conformance, adversarial, and optional mutation assurance runs."""

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root.resolve()
        self.assurance_dir = self.repo_root / "assurance"
        self.runs_dir = self.assurance_dir / "runs"
        self.assurance_dir.mkdir(parents=True, exist_ok=True)
        self.runs_dir.mkdir(parents=True, exist_ok=True)

    @property
    def latest_manifest_path(self) -> Path:
        return self.assurance_dir / "latest_manifest.json"

    @property
    def latest_report_path(self) -> Path:
        return self.assurance_dir / "latest_report.json"

    @property
    def history_path(self) -> Path:
        return self.assurance_dir / "history.json"

    def _load_json(self, path: Path) -> Any:
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def get_status(self) -> dict[str, Any]:
        manifest = self._load_json(self.latest_manifest_path)
        latest_report = self._load_json(self.latest_report_path)
        history = self._load_json(self.history_path) or []
        live_digest, live_files = compute_security_code_hashes(self.repo_root)
        live_commit, live_dirty = _get_git_meta(self.repo_root)

        if not manifest:
            return {
                "assurance_status": "UNVERIFIED_NO_RUN",
                "is_stale": True,
                "invalidated_reasons": ["No assurance run has been executed yet."],
                "changed_security_files": [],
                "live_git_commit": live_commit,
                "live_git_dirty": live_dirty,
                "live_security_code_digest": live_digest,
                "latest_manifest": None,
                "latest_report_summary": None,
                "recent_history_count": len(history),
            }

        prev_files: dict[str, str] = manifest.get("security_file_hashes") or {}
        changed_files = sorted(
            f
            for f in (set(prev_files.keys()) | set(live_files.keys()))
            if prev_files.get(f) != live_files.get(f)
        )
        reasons: list[str] = []
        if changed_files:
            reasons.append(f"{len(changed_files)} security-critical file(s) modified since last assurance run")
        if manifest.get("lockfile_hash") != _compute_lockfile_hash(self.repo_root):
            reasons.append("Dependency lockfile hash changed since last assurance run")

        is_stale = len(reasons) > 0
        raw_status = manifest.get("overall_status", "UNKNOWN")
        status = "STALE_INVALIDATED" if is_stale else raw_status

        return {
            "assurance_status": status,
            "is_stale": is_stale,
            "invalidated_reasons": reasons,
            "changed_security_files": changed_files,
            "live_git_commit": live_commit,
            "live_git_dirty": live_dirty,
            "live_security_code_digest": live_digest,
            "latest_manifest": manifest,
            "latest_report_summary": {
                "run_id": latest_report.get("run_id") if latest_report else None,
                "conformance_summary": (latest_report or {}).get("conformance", {}).get("summary_counts"),
                "adversarial_summary": {
                    k: v
                    for k, v in ((latest_report or {}).get("adversarial") or {}).items()
                    if k != "scenarios"
                },
                "mutation_summary": {
                    k: v
                    for k, v in ((latest_report or {}).get("mutation") or {}).items()
                    if k != "mutants"
                } if (latest_report or {}).get("mutation") else None,
            },
            "recent_history_count": len(history),
        }

    def run_assurance(
        self,
        include_mutation: bool = False,
        seed: int = 42,
        tests_passed_override: bool | None = None,
    ) -> dict[str, Any]:
        run_id = f"asrun-{new_uuid()[:12]}"
        commit, dirty = _get_git_meta(self.repo_root)
        sec_digest, sec_files = compute_security_code_hashes(self.repo_root)
        lock_hash = _compute_lockfile_hash(self.repo_root)

        # 1. Run bounded formal model checks and update formal/verification_results.json
        formal_report = write_verification_results(self.repo_root / "formal" / "verification_results.json")

        # 2. Run coverage-driven 14-family adversarial evaluation
        adversarial_report = run_adversarial_assurance_scenarios(self.repo_root, seed=seed)

        # 3. Optional real AST/file mutation run (bounded subprocess tests)
        mutation_report = run_mutation_testing(self.repo_root) if include_mutation else None

        # Pre-write preliminary manifest so AISVS-C6.1 knows current run state
        all_scenarios_ok = adversarial_report["defect_count"] == 0
        all_formal_ok = formal_report["overall_status"] == "BOUNDED_MODELS_PASSED"
        mutation_ok = (
            True
            if mutation_report is None
            else (
                mutation_report["mutation_score"] >= 0.85
                and not any(m["status"].startswith("HARNESS_ERROR") for m in mutation_report["mutants"])
            )
        )
        tests_passed = tests_passed_override if tests_passed_override is not None else (all_scenarios_ok and all_formal_ok)

        prelim_manifest = {
            "run_id": run_id,
            "project_version": "6.0.0",
            "git_commit": commit,
            "git_dirty": dirty,
            "tests_passed": tests_passed,
            "formal_model_version": FORMAL_MODEL_VERSION,
        }
        self.latest_manifest_path.write_text(json.dumps(prelim_manifest, indent=2), encoding="utf-8")

        # 4. Run OWASP AISVS 1.0 Conformance Engine
        conformance_report = ConformanceEngine(self.repo_root).evaluate()

        has_conformance_fail = conformance_report["summary_counts"].get("FAIL", 0) > 0
        overall_status = (
            "VERIFIED_PASS"
            if (all_formal_ok and all_scenarios_ok and mutation_ok and not has_conformance_fail and tests_passed)
            else "REGRESSION_OR_DEFECT"
        )

        full_report = {
            "run_id": run_id,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "git_commit": commit,
            "git_dirty": dirty,
            "overall_status": overall_status,
            "formal": formal_report,
            "conformance": conformance_report,
            "adversarial": adversarial_report,
            "mutation": mutation_report,
        }
        run_report_path = self.runs_dir / f"{run_id}.json"
        run_report_path.write_text(json.dumps(full_report, indent=2), encoding="utf-8")
        self.latest_report_path.write_text(json.dumps(full_report, indent=2), encoding="utf-8")

        manifest = {
            "manifest_version": "1.0",
            "run_id": run_id,
            "project_version": "6.0.0",
            "git_commit": commit,
            "git_dirty": dirty,
            "policy_version": "aegismesh-default-policy:v2",
            "migration_revision": _get_alembic_head(self.repo_root),
            "test_suite_version": "pytest-v6.0",
            "formal_model_version": FORMAL_MODEL_VERSION,
            "conformance_mapping_version": conformance_report["mapping_version"],
            "lockfile_hash": lock_hash,
            "security_code_digest": sec_digest,
            "security_file_hashes": sec_files,
            "tests_passed": tests_passed,
            "overall_status": overall_status,
            "test_results": {
                "formal_overall": formal_report["overall_status"],
                "formal_passed_models": formal_report["passed_models"],
                "formal_total_models": formal_report["total_models"],
                "adversarial_containment_rate": adversarial_report["containment_rate"],
                "adversarial_total": adversarial_report["total_scenarios"],
                "conformance_summary": conformance_report["summary_counts"],
                "mutation_score": mutation_report["mutation_score"] if mutation_report else None,
                "mutation_total": mutation_report["total_mutants"] if mutation_report else None,
            },
            "evidence_artifact_hashes": {
                "formal_verification_results": _file_sha256(self.repo_root / "formal" / "verification_results.json"),
                "run_report": _file_sha256(run_report_path),
            },
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "environment": {
                "os": platform.platform(),
                "python": platform.python_version(),
                "machine": platform.machine(),
            },
        }
        self.latest_manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        # Update regression history with commit-to-commit deltas
        history: list[dict[str, Any]] = self._load_json(self.history_path) or []
        prev_entry = history[0] if history else None
        prev_failed_ctrls = set((prev_entry or {}).get("failed_controls", []))
        curr_failed_ctrls = {
            c["control_id"] for c in conformance_report["controls"] if c["verification_result"] == "FAIL"
        }
        prev_defects = set((prev_entry or {}).get("defect_scenarios", []))
        curr_defects = {s["scenario_id"] for s in adversarial_report["scenarios"] if not s["passed"]}

        hist_entry = {
            "run_id": run_id,
            "timestamp_utc": manifest["timestamp_utc"],
            "git_commit": commit,
            "overall_status": overall_status,
            "formal_states": formal_report["total_distinct_states"],
            "conformance_summary": conformance_report["summary_counts"],
            "adversarial_containment_rate": adversarial_report["containment_rate"],
            "mutation_score": mutation_report["mutation_score"] if mutation_report else None,
            "failed_controls": sorted(curr_failed_ctrls),
            "defect_scenarios": sorted(curr_defects),
            "newly_introduced_failures": sorted((curr_failed_ctrls - prev_failed_ctrls) | (curr_defects - prev_defects)),
            "previously_fixed_regressions": sorted((prev_failed_ctrls - curr_failed_ctrls) | (prev_defects - curr_defects)),
        }
        history.insert(0, hist_entry)
        self.history_path.write_text(json.dumps(history[:50], indent=2), encoding="utf-8")

        return {"manifest": manifest, "report": full_report, "history_entry": hist_entry}

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        return self._load_json(self.runs_dir / f"{run_id}.json")

    def get_regression_history(self) -> list[dict[str, Any]]:
        return self._load_json(self.history_path) or []
