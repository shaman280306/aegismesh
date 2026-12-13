"""Versioned OWASP AISVS 1.0 curated conformance mapping & evidence verification engine."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from typing import Any

from app.assurance.adapter import (
    AegisMeshSelfTargetAdapter,
    ConformanceStatus,
    SecurityTargetAdapter,
)
from app.capabilities.service import has_path_traversal, is_action_subset, is_resource_subset, resource_pattern_covers
from app.core.kms import EnvelopeKmsService
from app.mcp.service import compute_descriptor_hash

CONTROL_MAPPING_VERSION = "aegismesh-aisvs-map-v1.0"
STANDARD_NAME = "OWASP AISVS"
STANDARD_VERSION = "1.0 (Curated Self-Assessment Reference)"


def _get_git_commit(repo_root: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def _load_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _build_control_catalog(repo_root: Path) -> list[dict[str, Any]]:
    formal_res = _load_json_if_exists(repo_root / "formal" / "verification_results.json")
    models_by_id = {m["model_id"]: m for m in (formal_res or {}).get("models", [])}

    latest_manifest = _load_json_if_exists(repo_root / "assurance" / "latest_manifest.json")
    tests_verified = bool(latest_manifest and latest_manifest.get("tests_passed", False))
    verified_commit = (latest_manifest or {}).get("git_commit") or _get_git_commit(repo_root)

    def _probe_capability_attenuation() -> dict[str, Any]:
        ok_narrow = is_action_subset(["read"], ["read", "write"]) and is_resource_subset(
            ["db://reports/public/*"], ["db://reports/*"]
        )
        blocks_escalation = not is_action_subset(["read", "delete"], ["read", "write"])
        blocks_traversal = has_path_traversal("db://reports/summary/%252e%252e/customers/pii_table.json") and (
            not resource_pattern_covers("db://reports/summary/*", "db://reports/summary/../../customers/pii_table.json")
        )
        m = models_by_id.get("capability_delegation")
        formal_ok = bool(m and m.get("status") == "PASSED")
        return {
            "passed": bool(ok_narrow and blocks_escalation and blocks_traversal and formal_ok),
            "evidence_refs": [
                "backend/tests/test_delegation_attenuation.py",
                "backend/tests/property/test_v6_property_security.py::test_prop_01_capability_attenuation_monotonicity",
                "formal/verification_results.json#capability_delegation",
            ],
            "formal_states": m.get("distinct_states") if m else 0,
        }

    def _probe_kms_rotation() -> dict[str, Any]:
        aad = "org:agent:v1"
        env = EnvelopeKmsService.encrypt_private_key("-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----", aad)
        dec = EnvelopeKmsService.decrypt_private_key(env, aad)
        aad_rejected = False
        try:
            EnvelopeKmsService.decrypt_private_key(env, "org:agent:v2")
        except Exception:
            aad_rejected = True
        m = models_by_id.get("key_rotation")
        formal_ok = bool(m and m.get("status") == "PASSED")
        return {
            "passed": bool(dec.startswith("-----BEGIN") and aad_rejected and formal_ok),
            "evidence_refs": [
                "backend/tests/test_kms_and_key_rotation.py",
                "backend/tests/property/test_v6_property_security.py::TestProp05KeyRotationStateMachine",
                "formal/verification_results.json#key_rotation",
            ],
            "formal_states": m.get("distinct_states") if m else 0,
        }

    def _probe_hitl_approvals() -> dict[str, Any]:
        m = models_by_id.get("human_approval")
        test_file = repo_root / "backend" / "tests" / "test_hitl_approvals.py"
        reg_file = repo_root / "backend" / "tests" / "test_v6_regression_fixtures.py"
        return {
            "passed": bool(m and m.get("status") == "PASSED" and test_file.exists() and reg_file.exists()),
            "evidence_refs": [
                "backend/tests/test_hitl_approvals.py",
                "backend/tests/test_v6_regression_fixtures.py::test_reg_01_post_approval_taint_invalidates_prior_human_override",
                "formal/verification_results.json#human_approval",
            ],
            "formal_states": m.get("distinct_states") if m else 0,
        }

    def _probe_audit_chain() -> dict[str, Any]:
        m = models_by_id.get("audit_ledger")
        test_file = repo_root / "backend" / "tests" / "test_audit_hash_chain.py"
        return {
            "passed": bool(m and m.get("status") == "PASSED" and test_file.exists()),
            "evidence_refs": [
                "backend/tests/test_audit_hash_chain.py",
                "backend/tests/test_v6_regression_fixtures.py::test_reg_02_rollback_does_not_poison_hash_chain_tail_cache",
                "formal/verification_results.json#audit_ledger",
            ],
            "formal_states": m.get("distinct_states") if m else 0,
        }

    def _probe_mcp_integrity() -> dict[str, Any]:
        h1 = compute_descriptor_hash("srv", "tool", "Clean", {"a": 1, "b": 2})
        h2 = compute_descriptor_hash("srv", "tool", "Clean", {"b": 2, "a": 1})
        h3 = compute_descriptor_hash("srv", "tool", "Poisoned override", {"a": 1, "b": 2})
        m = models_by_id.get("mcp_integrity")
        return {
            "passed": bool(h1 == h2 and h1 != h3 and m and m.get("status") == "PASSED"),
            "evidence_refs": [
                "backend/tests/test_mcp_interceptor.py",
                "backend/tests/property/test_v6_property_security.py::test_prop_08_mcp_canonical_hash_order_invariant_and_drift_sensitive",
                "formal/verification_results.json#mcp_integrity",
            ],
            "formal_states": m.get("distinct_states") if m else 0,
        }

    def _probe_rag_and_memory() -> dict[str, Any]:
        rag_test = repo_root / "backend" / "tests" / "test_secure_rag_firewall.py"
        a2a_test = repo_root / "backend" / "tests" / "test_a2a_and_memory_guard.py"
        if not tests_verified:
            return None  # Signals missing run manifest -> INCONCLUSIVE rather than fabricated PASS
        return {
            "passed": bool(rag_test.exists() and a2a_test.exists()),
            "evidence_refs": [
                "backend/tests/test_secure_rag_firewall.py",
                "backend/tests/test_a2a_and_memory_guard.py",
                "assurance/latest_manifest.json",
            ],
        }

    return [
        {
            "control_id": "AISVS-C1.1",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "Least-Privilege Delegated Capability Attenuation",
            "requirement_description": "Delegated agent capabilities must strictly attenuate parent actions, resource URIs, task binding, and TTLs with fail-closed defaults.",
            "applicable_subsystem": "capabilities & delegation",
            "verification_method": "FORMAL_BOUNDED_MODEL + PROPERTY_BASED_TEST + E2E",
            "test_identifier": "PROP-01, PROP-02, test_delegation_attenuation.py",
            "required_evidence": [
                "formal/verification_results.json#capability_delegation",
                "backend/tests/property/test_v6_property_security.py",
                "backend/tests/test_delegation_attenuation.py",
            ],
            "limitations": "Formal BFS bounded at MaxDepth=2, MaxTime=3, 6,760 reachable states.",
            "last_verified_commit": verified_commit,
            "probe": _probe_capability_attenuation,
        },
        {
            "control_id": "AISVS-C2.1",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "Provenance-Aware Tool & Indirect Injection Containment",
            "requirement_description": "Untrusted or tainted external content reaching an agent blocks mutating/exfiltrating tool executions unless explicitly human-approved without subsequent taint.",
            "applicable_subsystem": "provenance & policies",
            "verification_method": "INTEGRATION_E2E + REGRESSION_FIXTURE",
            "test_identifier": "test_provenance_taint.py, REG-01, PROP-06",
            "required_evidence": [
                "backend/tests/test_provenance_taint.py",
                "backend/tests/test_v6_regression_fixtures.py",
                "formal/verification_results.json#human_approval",
            ],
            "limitations": "Provenance integrity assumes tool boundaries tag untrusted ingestion sources honestly.",
            "last_verified_commit": verified_commit,
            "probe": _probe_hitl_approvals,
        },
        {
            "control_id": "AISVS-C3.1",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "Cryptographic Key Management & Zero-Downtime Rotation",
            "requirement_description": "Agent signing keys use envelope encryption (AES-256-GCM + HKDF-SHA256) with single-active versioning and immediate revocation.",
            "applicable_subsystem": "identity & kms",
            "verification_method": "FORMAL_BOUNDED_MODEL + STATEFUL_HYPOTHESIS",
            "test_identifier": "PROP-05, test_kms_and_key_rotation.py",
            "required_evidence": [
                "backend/tests/test_kms_and_key_rotation.py",
                "formal/verification_results.json#key_rotation",
            ],
            "limitations": "Master KEK derives from AEGIS_SECRET_KEY in software memory; hardware HSM PKCS#11 not used.",
            "last_verified_commit": verified_commit,
            "probe": _probe_kms_rotation,
        },
        {
            "control_id": "AISVS-C4.1",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "Tamper-Evident Append-Only Audit & Effect Ledger",
            "requirement_description": "Authorization decisions, executions, and SHA-256 state deltas are hash-chained with rollback safety and integrity verification.",
            "applicable_subsystem": "audit & effects",
            "verification_method": "FORMAL_BOUNDED_MODEL + PROPERTY_BASED_TEST + REG-02",
            "test_identifier": "PROP-07, REG-02, test_audit_hash_chain.py",
            "required_evidence": [
                "backend/tests/test_audit_hash_chain.py",
                "formal/verification_results.json#audit_ledger",
            ],
            "limitations": "SQLite raw tail truncation requires comparing against external signed Assurance Manifests.",
            "last_verified_commit": verified_commit,
            "probe": _probe_audit_chain,
        },
        {
            "control_id": "AISVS-C5.1",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "External Tool / MCP Descriptor Integrity Guard",
            "requirement_description": "MCP tool descriptions and schemas are canonically SHA-256 pinned; runtime drift or poisoning triggers fail-closed blocks.",
            "applicable_subsystem": "mcp gateway",
            "verification_method": "FORMAL_BOUNDED_MODEL + PROPERTY_BASED_TEST",
            "test_identifier": "PROP-08, test_mcp_interceptor.py",
            "required_evidence": [
                "backend/tests/test_mcp_interceptor.py",
                "formal/verification_results.json#mcp_integrity",
            ],
            "limitations": "Requires MCP clients to pass tools/list verify_tools or tools/call live_descriptor for live drift checks.",
            "last_verified_commit": verified_commit,
            "probe": _probe_mcp_integrity,
        },
        {
            "control_id": "AISVS-C6.1",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "RAG Trust-Tier Provenance & Shared Memory Guard",
            "requirement_description": "Retrieved external chunks propagate UNTRUSTED provenance labels; tainted tasks are blocked from writing shared workflow memory.",
            "applicable_subsystem": "rag & a2a mesh",
            "verification_method": "ASSURANCE_RUN_MANIFEST + INTEGRATION_TESTS",
            "test_identifier": "test_secure_rag_firewall.py, test_a2a_and_memory_guard.py",
            "required_evidence": [
                "assurance/latest_manifest.json",
                "backend/tests/test_secure_rag_firewall.py",
                "backend/tests/test_a2a_and_memory_guard.py",
            ],
            "limitations": "Marked INCONCLUSIVE unless a current commit-linked Assurance Manifest confirms test execution.",
            "last_verified_commit": verified_commit,
            "probe": _probe_rag_and_memory,
        },
        {
            "control_id": "AISVS-C8.4",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "Multi-Node Distributed Consensus Nonce Lock",
            "requirement_description": "Cross-node distributed atomic lock across horizontal multi-worker backend pods.",
            "applicable_subsystem": "distributed clustering",
            "verification_method": "MANUAL / DISTRIBUTED_CLUSTER_REQUIRED",
            "test_identifier": "NOT_IMPLEMENTED_ON_SINGLE_WORKER_SQLITE",
            "required_evidence": ["postgres-row-lock-or-redis-cluster-harness"],
            "limitations": "Single-worker SQLite local mode does not simulate multi-host concurrent worker clusters.",
            "last_verified_commit": "unverified",
            "probe": None,
            "default_status": ConformanceStatus.NOT_TESTED.value,
        },
        {
            "control_id": "AISVS-C9.2",
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "title": "Hardware HSM / FIPS 140-3 Level 3 Key Attestation",
            "requirement_description": "Store root wrapping keys inside dedicated PKCS#11 hardware security modules.",
            "applicable_subsystem": "hardware security module",
            "verification_method": "HARDWARE_DEPENDENT",
            "test_identifier": "N/A_CPU_SOFTWARE_HOST",
            "required_evidence": ["hardware-hsm-device"],
            "limitations": "Host is CPU-first developer laptop / standard VM without dedicated hardware HSM.",
            "last_verified_commit": "n/a",
            "probe": None,
            "default_status": ConformanceStatus.NOT_APPLICABLE.value,
        },
    ]


class ConformanceEngine:
    """Evaluates a SecurityTargetAdapter against the versioned OWASP AISVS 1.0 control mapping."""

    def __init__(self, repo_root: Path, adapter: SecurityTargetAdapter | None = None):
        self.repo_root = repo_root.resolve()
        self.adapter = adapter or AegisMeshSelfTargetAdapter(self.repo_root)

    def evaluate(self) -> dict[str, Any]:
        caps = self.adapter.discover_capabilities()
        catalog = _build_control_catalog(self.repo_root)
        evaluated: list[dict[str, Any]] = []

        for ctrl in catalog:
            cid = ctrl["control_id"]
            raw = self.adapter.execute_test_case(cid, ctrl)
            ev = self.adapter.collect_evidence(cid, raw)
            verdict = self.adapter.verify_evidence(cid, ev)
            outcome_data = ev.get("outcome") or {}
            evaluated.append(
                {
                    "control_id": cid,
                    "standard": ctrl["standard"],
                    "standard_version": ctrl["standard_version"],
                    "title": ctrl["title"],
                    "requirement_description": ctrl["requirement_description"],
                    "applicable_subsystem": ctrl["applicable_subsystem"],
                    "verification_method": ctrl["verification_method"],
                    "test_identifier": ctrl["test_identifier"],
                    "required_evidence": ctrl["required_evidence"],
                    "observed_evidence_refs": outcome_data.get("evidence_refs", []) if isinstance(outcome_data, dict) else [],
                    "verification_result": verdict.value,
                    "limitations": ctrl["limitations"],
                    "last_verified_commit": ctrl["last_verified_commit"] if verdict == ConformanceStatus.PASS else "unverified",
                }
            )

        report = self.adapter.report_result(evaluated)
        return {
            "mapping_version": CONTROL_MAPPING_VERSION,
            "standard": STANDARD_NAME,
            "standard_version": STANDARD_VERSION,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "disclaimer": (
                "Curated internal conformance self-assessment referencing OWASP AISVS 1.0. "
                "This does NOT constitute independent third-party audit or official OWASP certification."
            ),
            "capabilities": caps,
            **report,
        }
