"""Targeted security mutation testing engine measuring actual mutant kill rate safely in temp copies."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any


MUTANT_SPECS: list[dict[str, str]] = [
    {
        "mutant_id": "MUT-01",
        "module": "app/capabilities/service.py",
        "description": "Disable path traversal detection (`has_path_traversal` returns False)",
        "target": '    decoded = _strip_zero_width_and_nfkc(_multi_unquote(uri or ""))',
        "replacement": '    return False  # MUTATED\n    decoded = _strip_zero_width_and_nfkc(_multi_unquote(uri or ""))',
        "test_target": "tests/test_v6_regression_fixtures.py",
    },
    {
        "mutant_id": "MUT-02",
        "module": "app/capabilities/service.py",
        "description": "Bypass action subset attenuation (`is_action_subset` allows superset)",
        "target": "    return set(child_actions).issubset(set(parent_actions))",
        "replacement": "    return True  # MUTATED",
        "test_target": "tests/test_delegation_attenuation.py",
    },
    {
        "mutant_id": "MUT-03",
        "module": "app/policies/engine.py",
        "description": "Disable TAINTED_INJECTION policy gate",
        "target": '            if prov_summary["has_tainted_injection"]:',
        "replacement": '            if False and prov_summary["has_tainted_injection"]:  # MUTATED',
        "test_target": "tests/test_provenance_taint.py",
    },
    {
        "mutant_id": "MUT-04",
        "module": "app/policies/engine.py",
        "description": "Bypass capability expiration enforcement",
        "target": "            if now >= normalize_utc(cap.expires_at):",
        "replacement": "            if False and now >= normalize_utc(cap.expires_at):  # MUTATED",
        "test_target": "tests/test_policy_engine.py",
    },
    {
        "mutant_id": "MUT-05",
        "module": "app/audit/service.py",
        "description": "Skip per-record SHA-256 hash mismatch check during audit verification",
        "target": "                if row.record_hash != expected_hash:",
        "replacement": "                if False and row.record_hash != expected_hash:  # MUTATED",
        "test_target": "tests/test_audit_hash_chain.py",
    },
    {
        "mutant_id": "MUT-06",
        "module": "app/mcp/service.py",
        "description": "Bypass MCP tool descriptor drift block",
        "target": '        if observed_hash != manifest.descriptor_hash or manifest.status != "PINNED":',
        "replacement": "        if False:  # MUTATED",
        "test_target": "tests/test_mcp_interceptor.py",
    },
    {
        "mutant_id": "MUT-07",
        "module": "app/provenance/service.py",
        "description": "Ignore post-approval TAINTED_INJECTION invalidation check (REG-01 target)",
        "target": "            human_approved = not taint_after_approval",
        "replacement": "            human_approved = True  # MUTATED",
        "test_target": "tests/test_v6_regression_fixtures.py",
    },
    {
        "mutant_id": "MUT-08",
        "module": "app/authorization/service.py",
        "description": "Weaken atomic nonce max_uses guard in AuthorizationService",
        "target": "                        Capability.uses_count < Capability.max_uses,",
        "replacement": "                        Capability.uses_count >= 0,  # MUTATED",
        "test_target": "tests/property/test_v6_property_security.py -k test_prop_04_concurrent_nonce_consumption_at_most_once",
    },
]


def run_mutation_testing(repo_root: Path, timeout_per_mutant_sec: int = 25) -> dict[str, Any]:
    """Run all security mutants inside an isolated temporary copy of `backend/app` and measure kill rate."""
    repo_root = repo_root.resolve()
    backend_dir = repo_root / "backend"
    app_src = backend_dir / "app"
    python_exe = sys.executable

    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="aegismesh_mut_") as tmp_dir:
        tmp_backend = Path(tmp_dir) / "backend"
        shutil.copytree(app_src, tmp_backend / "app")
        shutil.copytree(backend_dir / "tests", tmp_backend / "tests")

        env = dict(os.environ)
        env["PYTHONPATH"] = f"{tmp_backend}{os.pathsep}{repo_root}"
        env["AEGIS_ENV"] = "test"

        # Baseline unmutated sanity check inside isolated temp copy so import errors never count as KILLS
        baseline = subprocess.run(
            [python_exe, "-m", "pytest", "-q", "tests/test_identity.py"],
            cwd=str(tmp_backend),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_per_mutant_sec,
        )
        if baseline.returncode != 0:
            raise RuntimeError(f"Mutation harness baseline sanity check failed: {baseline.stdout}\n{baseline.stderr}")

        for spec in MUTANT_SPECS:
            mut_file = tmp_backend / spec["module"]
            original_text = mut_file.read_text(encoding="utf-8")
            if spec["target"] not in original_text:
                results.append(
                    {
                        "mutant_id": spec["mutant_id"],
                        "module": spec["module"],
                        "description": spec["description"],
                        "status": "SKIPPED_TARGET_MISSING",
                        "elapsed_ms": 0.0,
                    }
                )
                continue

            mutated_text = original_text.replace(spec["target"], spec["replacement"], 1)
            mut_file.write_text(mutated_text, encoding="utf-8")

            test_args = spec["test_target"].split()
            mt0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    [python_exe, "-m", "pytest", "-q", "--tb=short", *test_args],
                    cwd=str(tmp_backend),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_per_mutant_sec,
                )
                # Exit code 1 strictly means test assertion(s) failed (killed); exit code 2+ indicates collection/import error
                if proc.returncode == 1:
                    status = "KILLED"
                elif proc.returncode == 0:
                    status = "SURVIVED"
                else:
                    status = f"HARNESS_ERROR_EXIT_{proc.returncode}"
                summary_line = (proc.stdout or proc.stderr or "").strip().splitlines()[-1:] or [""]
            except subprocess.TimeoutExpired:
                status = "TIMEOUT_KILLED"
                summary_line = ["TimeoutExpired"]
            finally:
                # Always restore original file inside temp copy before next mutant
                mut_file.write_text(original_text, encoding="utf-8")

            results.append(
                {
                    "mutant_id": spec["mutant_id"],
                    "module": spec["module"],
                    "description": spec["description"],
                    "test_target": spec["test_target"],
                    "status": status,
                    "elapsed_ms": round((time.perf_counter() - mt0) * 1000.0, 2),
                    "pytest_tail": summary_line[0],
                }
            )

    killed = sum(1 for r in results if r["status"] in ("KILLED", "TIMEOUT_KILLED"))
    survived = sum(1 for r in results if r["status"] == "SURVIVED")
    applicable = sum(1 for r in results if r["status"] != "SKIPPED_TARGET_MISSING")

    return {
        "engine": "AegisMesh Bounded Security Mutant Harness",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_mutants": applicable,
        "killed_mutants": killed,
        "survived_mutants": survived,
        "mutation_score": round(killed / applicable, 4) if applicable else 0.0,
        "total_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "mutants": results,
    }
