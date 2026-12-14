"""V7 Milestone 4: Witness adapters & split-view / rollback / truncation verification.

CRITICAL SECURITY BOUNDARY:
- LocalDevWitnessAdapter shares the application process and SQLite/DB trust domain:
  `trust_domain_independent = False`. It detects logical inconsistencies and uncoordinated
  tampering during development/testing, NOT a compromised host OS or DBA.
- SeparateFileWitnessAdapter persists witness checkpoints in a separate filesystem ledger
  outside the application database (and optionally signs attestations with its own key).
  When deployed on the same host filesystem, `trust_domain_independent = False`.
- RemoteWitnessClient communicates over HTTP(S) with an independently operated witness
  service (`trust_domain_independent = True` when hosted in a separate failure domain).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, Sequence

import httpx

from app.core.security import canonical_json, generate_ed25519_keypair, sign_ed25519
from app.core.url_safety import validate_outbound_url
from app.transparency.consistency_proof import verify_consistency_proof
from app.transparency.signed_checkpoint import build_checkpoint_payload, verify_tree_head


@dataclass
class WitnessObservation:
    witness_id: str
    witness_mode: str
    trust_domain_independent: bool
    log_id: str
    tree_size: int
    root_hash: str
    verification_status: str
    reason: str
    witness_signature_b64: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


class WitnessAdapter(Protocol):
    witness_id: str
    witness_mode: str
    trust_domain_independent: bool

    def observe_checkpoint(
        self,
        *,
        log_id: str,
        tree_size: int,
        root_hash: str,
        checkpoint_timestamp_iso: str,
        previous_root_hash: str | None,
        signing_key_id: str,
        public_key_pem: str,
        signature_b64: str,
        consistency_proof: Sequence[str],
        max_age_seconds: int | None = None,
    ) -> WitnessObservation: ...


def _verify_checkpoint_transition(
    *,
    prev_state: dict[str, Any] | None,
    log_id: str,
    tree_size: int,
    root_hash: str,
    checkpoint_timestamp_iso: str,
    previous_root_hash: str | None,
    signing_key_id: str,
    public_key_pem: str,
    signature_b64: str,
    consistency_proof: Sequence[str],
    max_age_seconds: int | None = None,
) -> tuple[str, str]:
    """Core deterministic witness state transition check (fail-closed)."""
    payload = build_checkpoint_payload(
        log_id=log_id,
        tree_size=tree_size,
        root_hash=root_hash,
        checkpoint_timestamp_iso=checkpoint_timestamp_iso,
        previous_root_hash=previous_root_hash,
        signing_key_id=signing_key_id,
    )
    if not verify_tree_head(payload, public_key_pem, signature_b64):
        return "INVALID_SIGNATURE", "Ed25519 Signed Tree Head verification failed"

    if max_age_seconds is not None:
        try:
            ckpt_dt = datetime.fromisoformat(checkpoint_timestamp_iso.replace("Z", "+00:00"))
            if ckpt_dt.tzinfo is None:
                ckpt_dt = ckpt_dt.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - ckpt_dt).total_seconds()
            if age > max_age_seconds:
                return "STALE_CHECKPOINT", f"Checkpoint age {age:.1f}s exceeds max_age_seconds={max_age_seconds}"
        except ValueError:
            return "STALE_CHECKPOINT", "Unparseable checkpoint timestamp"

    if prev_state is None:
        return "VERIFIED", "Initial checkpoint verified by witness"

    prev_size = int(prev_state["tree_size"])
    prev_root = str(prev_state["root_hash"])

    if tree_size < prev_size:
        return (
            "ROLLBACK_DETECTED",
            f"Checkpoint tree_size={tree_size} is smaller than previously witnessed tree_size={prev_size}",
        )

    if tree_size == prev_size:
        if root_hash != prev_root:
            return (
                "SPLIT_VIEW_DETECTED",
                f"Equivocation at tree_size={tree_size}: witnessed root {prev_root[:12]} != candidate {root_hash[:12]}",
            )
        return "VERIFIED", "Idempotent checkpoint matches witnessed tree head"

    # tree_size > prev_size: consistency proof MUST link prev_root -> root_hash (unless prev_size == 0)
    if prev_size > 0:
        if previous_root_hash and previous_root_hash != prev_root:
            return (
                "SPLIT_VIEW_DETECTED",
                f"Candidate previous_root_hash {previous_root_hash[:12]} conflicts with witnessed root {prev_root[:12]}",
            )
        if not verify_consistency_proof(
            first_size=prev_size,
            second_size=tree_size,
            first_root=prev_root,
            second_root=root_hash,
            proof=consistency_proof,
        ):
            return (
                "CONSISTENCY_PROOF_FAILED",
                f"RFC 6962 consistency proof failed from size {prev_size} to {tree_size}",
            )

    return "VERIFIED", f"Checkpoint verified monotonically from size {prev_size} to {tree_size}"


class LocalDevWitnessAdapter:
    """In-process development witness. Explicitly NOT host-compromise independent."""

    trust_domain_independent: bool = False

    def __init__(self, witness_id: str = "local-dev-witness") -> None:
        self.witness_id = witness_id
        self.witness_mode = "LOCAL_DEV"
        self._state_by_log: dict[str, dict[str, Any]] = {}
        self._priv_pem, self._pub_pem = generate_ed25519_keypair()

    def observe_checkpoint(
        self,
        *,
        log_id: str,
        tree_size: int,
        root_hash: str,
        checkpoint_timestamp_iso: str,
        previous_root_hash: str | None,
        signing_key_id: str,
        public_key_pem: str,
        signature_b64: str,
        consistency_proof: Sequence[str],
        max_age_seconds: int | None = None,
    ) -> WitnessObservation:
        prev = self._state_by_log.get(log_id)
        status, reason = _verify_checkpoint_transition(
            prev_state=prev,
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            checkpoint_timestamp_iso=checkpoint_timestamp_iso,
            previous_root_hash=previous_root_hash,
            signing_key_id=signing_key_id,
            public_key_pem=public_key_pem,
            signature_b64=signature_b64,
            consistency_proof=consistency_proof,
            max_age_seconds=max_age_seconds,
        )
        if status == "VERIFIED":
            self._state_by_log[log_id] = {
                "tree_size": tree_size,
                "root_hash": root_hash,
                "timestamp": checkpoint_timestamp_iso,
            }
        sig = sign_ed25519(
            self._priv_pem,
            canonical_json({"witness_id": self.witness_id, "log_id": log_id, "tree_size": tree_size, "root_hash": root_hash, "status": status}),
        )
        return WitnessObservation(
            witness_id=self.witness_id,
            witness_mode=self.witness_mode,
            trust_domain_independent=False,
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            verification_status=status,
            reason=reason,
            witness_signature_b64=sig,
            details={
                "limitation_notice": "Shares host & DB trust domain with application; local dev verification only.",
                "witness_public_key_pem": self._pub_pem,
            },
        )


class SeparateFileWitnessAdapter:
    """File-backed witness stored independently of the SQL database."""

    def __init__(
        self,
        store_path: Path | str,
        witness_id: str = "file-witness-01",
        trust_domain_independent: bool = False,
    ) -> None:
        self.witness_id = witness_id
        self.witness_mode = "SEPARATE_FILE"
        self.trust_domain_independent = trust_domain_independent
        self.store_path = Path(store_path)
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self._priv_pem, self._pub_pem = generate_ed25519_keypair()

    def _load(self) -> dict[str, Any]:
        if not self.store_path.exists():
            return {"logs": {}, "history": []}
        return json.loads(self.store_path.read_text(encoding="utf-8"))

    def _save(self, data: dict[str, Any]) -> None:
        self.store_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def latest_for_log(self, log_id: str) -> dict[str, Any] | None:
        data = self._load()
        return data.get("logs", {}).get(log_id)

    def observe_checkpoint(
        self,
        *,
        log_id: str,
        tree_size: int,
        root_hash: str,
        checkpoint_timestamp_iso: str,
        previous_root_hash: str | None,
        signing_key_id: str,
        public_key_pem: str,
        signature_b64: str,
        consistency_proof: Sequence[str],
        max_age_seconds: int | None = None,
    ) -> WitnessObservation:
        state = self._load()
        prev = state.get("logs", {}).get(log_id)
        status, reason = _verify_checkpoint_transition(
            prev_state=prev,
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            checkpoint_timestamp_iso=checkpoint_timestamp_iso,
            previous_root_hash=previous_root_hash,
            signing_key_id=signing_key_id,
            public_key_pem=public_key_pem,
            signature_b64=signature_b64,
            consistency_proof=consistency_proof,
            max_age_seconds=max_age_seconds,
        )
        if status == "VERIFIED":
            state.setdefault("logs", {})[log_id] = {
                "tree_size": tree_size,
                "root_hash": root_hash,
                "timestamp": checkpoint_timestamp_iso,
            }
        state.setdefault("history", []).append(
            {
                "log_id": log_id,
                "tree_size": tree_size,
                "root_hash": root_hash,
                "status": status,
                "reason": reason,
            }
        )
        self._save(state)
        sig = sign_ed25519(
            self._priv_pem,
            canonical_json({"witness_id": self.witness_id, "log_id": log_id, "tree_size": tree_size, "root_hash": root_hash, "status": status}),
        )
        return WitnessObservation(
            witness_id=self.witness_id,
            witness_mode=self.witness_mode,
            trust_domain_independent=self.trust_domain_independent,
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            verification_status=status,
            reason=reason,
            witness_signature_b64=sig,
            details={
                "store_path": str(self.store_path),
                "isolation_note": (
                    "Separate file store outside SQLite DB; independent failure domain only when mounted/operated on separate host."
                ),
            },
        )


class RemoteWitnessClient:
    """HTTP client interface for an external, independently operated witness node."""

    trust_domain_independent: bool = True

    def __init__(
        self,
        endpoint_url: str,
        witness_id: str = "remote-witness",
        timeout_seconds: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.rstrip("/")
        self.witness_id = witness_id
        self.witness_mode = "REMOTE_HTTP"
        self.timeout_seconds = timeout_seconds
        self._client = client

    def observe_checkpoint(
        self,
        *,
        log_id: str,
        tree_size: int,
        root_hash: str,
        checkpoint_timestamp_iso: str,
        previous_root_hash: str | None,
        signing_key_id: str,
        public_key_pem: str,
        signature_b64: str,
        consistency_proof: Sequence[str],
        max_age_seconds: int | None = None,
    ) -> WitnessObservation:
        body = {
            "log_id": log_id,
            "tree_size": tree_size,
            "root_hash": root_hash,
            "checkpoint_timestamp": checkpoint_timestamp_iso,
            "previous_root_hash": previous_root_hash,
            "signing_key_id": signing_key_id,
            "public_key_pem": public_key_pem,
            "signature_b64": signature_b64,
            "consistency_proof": list(consistency_proof),
            "max_age_seconds": max_age_seconds,
        }
        if self._client is not None:
            resp = self._client.post(f"{self.endpoint_url}/checkpoints/verify", json=body)
        else:
            safe_url = validate_outbound_url(self.endpoint_url, allow_http=False, allow_private=False)
            with httpx.Client(timeout=self.timeout_seconds, follow_redirects=False) as client:
                resp = client.post(f"{safe_url}/checkpoints/verify", json=body)
        resp.raise_for_status()
        data = resp.json()
        return WitnessObservation(
            witness_id=data.get("witness_id", self.witness_id),
            witness_mode=self.witness_mode,
            trust_domain_independent=True,
            log_id=log_id,
            tree_size=int(data.get("observed_tree_size", tree_size)),
            root_hash=str(data.get("observed_root_hash", root_hash)),
            verification_status=str(data["verification_status"]),
            reason=str(data.get("reason", "Remote witness response")),
            witness_signature_b64=data.get("witness_signature_b64"),
            details=data.get("details", {}),
        )


def verify_gossip_split_view(observations: Sequence[WitnessObservation]) -> dict[str, Any]:
    """Compare observations across witnesses at matching tree sizes to detect split-view attacks."""
    by_size: dict[int, set[str]] = {}
    witness_views: list[dict[str, Any]] = []
    for obs in observations:
        by_size.setdefault(obs.tree_size, set()).add(obs.root_hash)
        witness_views.append(
            {
                "witness_id": obs.witness_id,
                "tree_size": obs.tree_size,
                "root_hash": obs.root_hash,
                "status": obs.verification_status,
                "trust_domain_independent": obs.trust_domain_independent,
            }
        )
    conflicting_sizes = [sz for sz, roots in by_size.items() if len(roots) > 1]
    split_view_detected = len(conflicting_sizes) > 0 or any(
        obs.verification_status in ("SPLIT_VIEW_DETECTED", "ROLLBACK_DETECTED", "TRUNCATION_DETECTED")
        for obs in observations
    )
    return {
        "consistent": not split_view_detected,
        "split_view_detected": split_view_detected,
        "conflicting_tree_sizes": conflicting_sizes,
        "witness_count": len(observations),
        "independent_witness_count": sum(1 for o in observations if o.trust_domain_independent),
        "views": witness_views,
    }
