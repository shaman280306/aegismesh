"""Application service orchestrating Merkle transparency log, checkpoints, proofs, and witnesses."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import (
    EffectRecord,
    ExecutionEvent,
    MerkleLogEntry,
    PolicyDecision,
    TransparencyCheckpoint,
    WitnessRecord,
)
from app.transparency.checkpoint_verifier import CheckpointVerifier
from app.transparency.consistency_proof import generate_consistency_proof, verify_consistency_proof
from app.transparency.inclusion_proof import generate_inclusion_proof, verify_inclusion_proof
from app.transparency.merkle_tree import compute_merkle_root, hash_leaf
from app.transparency.signed_checkpoint import TransparencyKeyStore, build_checkpoint_payload, sign_tree_head
from app.transparency.witness_client import (
    LocalDevWitnessAdapter,
    SeparateFileWitnessAdapter,
    WitnessAdapter,
    WitnessObservation,
    verify_gossip_split_view,
)

DEFAULT_WITNESS_DIR = Path(__file__).resolve().parents[2] / ".transparency_keys" / "witnesses"


def _utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


class TransparencyService:
    """High-level orchestration for Merkle log insertion, STH signing, proofs, and witness checks."""

    def __init__(self, key_store: TransparencyKeyStore | None = None, witness_dir: Path | None = None) -> None:
        self.key_store = key_store or TransparencyKeyStore()
        self._explicit_witness_dir = witness_dir

    @property
    def witness_dir(self) -> Path:
        if self._explicit_witness_dir is not None:
            return self._explicit_witness_dir
        if os.environ.get("AEGIS_TRANSPARENCY_DIR"):
            return Path(os.environ["AEGIS_TRANSPARENCY_DIR"]) / "witnesses"
        if os.environ.get("AEGIS_KEY_DIR"):
            return Path(os.environ["AEGIS_KEY_DIR"]) / "witnesses"
        return DEFAULT_WITNESS_DIR

    def append_record(
        self,
        db: Session,
        *,
        organization_id: str,
        source_table: str,
        source_record_id: str,
        canonical_payload: dict[str, Any],
        log_id: str = "aegismesh-audit-log",
    ) -> MerkleLogEntry:
        existing = db.scalar(
            select(MerkleLogEntry).where(
                MerkleLogEntry.organization_id == organization_id,
                MerkleLogEntry.log_id == log_id,
                MerkleLogEntry.source_table == source_table,
                MerkleLogEntry.source_record_id == source_record_id,
            )
        )
        if existing is not None:
            return existing

        max_idx = db.scalar(
            select(func.max(MerkleLogEntry.leaf_index)).where(
                MerkleLogEntry.organization_id == organization_id,
                MerkleLogEntry.log_id == log_id,
            )
        )
        next_idx = 0 if max_idx is None else int(max_idx) + 1
        leaf_digest = hash_leaf(
            {
                "log_id": log_id,
                "leaf_index": next_idx,
                "source_table": source_table,
                "source_record_id": source_record_id,
                "payload": canonical_payload,
            }
        )
        entry = MerkleLogEntry(
            organization_id=organization_id,
            log_id=log_id,
            leaf_index=next_idx,
            source_table=source_table,
            source_record_id=source_record_id,
            canonical_payload=canonical_payload,
            leaf_hash=leaf_digest,
        )
        db.add(entry)
        db.commit()
        db.refresh(entry)
        return entry

    def sync_from_audit_tables(
        self,
        db: Session,
        *,
        organization_id: str,
        log_id: str = "aegismesh-audit-log",
    ) -> dict[str, Any]:
        """Synchronize unindexed PolicyDecision, ExecutionEvent, and EffectRecord entries into the Merkle log."""
        added = 0
        existing_pairs = set(
            db.execute(
                select(MerkleLogEntry.source_table, MerkleLogEntry.source_record_id).where(
                    MerkleLogEntry.organization_id == organization_id,
                    MerkleLogEntry.log_id == log_id,
                )
            ).all()
        )
        max_idx = db.scalar(
            select(func.max(MerkleLogEntry.leaf_index)).where(
                MerkleLogEntry.organization_id == organization_id,
                MerkleLogEntry.log_id == log_id,
            )
        )
        next_idx = 0 if max_idx is None else int(max_idx) + 1

        for d in db.scalars(
            select(PolicyDecision)
            .where(PolicyDecision.organization_id == organization_id)
            .order_by(PolicyDecision.created_at.asc(), PolicyDecision.id.asc())
        ).all():
            if ("policy_decisions", d.id) in existing_pairs:
                continue
            payload = {
                "id": d.id,
                "task_id": d.task_id,
                "agent_id": d.principal_agent_id,
                "action": d.action,
                "resource": d.resource,
                "decision": d.decision,
                "reason_code": d.reason_code,
                "record_hash": d.record_hash,
            }
            leaf_digest = hash_leaf(
                {
                    "log_id": log_id,
                    "leaf_index": next_idx,
                    "source_table": "policy_decisions",
                    "source_record_id": d.id,
                    "payload": payload,
                }
            )
            db.add(
                MerkleLogEntry(
                    organization_id=organization_id,
                    log_id=log_id,
                    leaf_index=next_idx,
                    source_table="policy_decisions",
                    source_record_id=d.id,
                    canonical_payload=payload,
                    leaf_hash=leaf_digest,
                )
            )
            existing_pairs.add(("policy_decisions", d.id))
            next_idx += 1
            added += 1

        for e in db.scalars(
            select(ExecutionEvent)
            .where(ExecutionEvent.organization_id == organization_id)
            .order_by(ExecutionEvent.created_at.asc(), ExecutionEvent.id.asc())
        ).all():
            if ("execution_events", e.id) in existing_pairs:
                continue
            payload = {
                "id": e.id,
                "task_id": e.task_id,
                "agent_id": e.agent_id,
                "action": e.action,
                "resource": e.resource,
                "status": e.status,
                "record_hash": e.record_hash,
            }
            leaf_digest = hash_leaf(
                {
                    "log_id": log_id,
                    "leaf_index": next_idx,
                    "source_table": "execution_events",
                    "source_record_id": e.id,
                    "payload": payload,
                }
            )
            db.add(
                MerkleLogEntry(
                    organization_id=organization_id,
                    log_id=log_id,
                    leaf_index=next_idx,
                    source_table="execution_events",
                    source_record_id=e.id,
                    canonical_payload=payload,
                    leaf_hash=leaf_digest,
                )
            )
            existing_pairs.add(("execution_events", e.id))
            next_idx += 1
            added += 1

        for ef in db.scalars(
            select(EffectRecord)
            .where(EffectRecord.organization_id == organization_id)
            .order_by(EffectRecord.created_at.asc(), EffectRecord.id.asc())
        ).all():
            if ("effect_records", ef.id) in existing_pairs:
                continue
            payload = {
                "id": ef.id,
                "task_id": ef.task_id,
                "agent_id": ef.agent_id,
                "resource": ef.resource,
                "before_state_hash": ef.before_state_hash,
                "after_state_hash": ef.after_state_hash,
                "effect_status": ef.effect_status,
                "record_hash": ef.record_hash,
            }
            leaf_digest = hash_leaf(
                {
                    "log_id": log_id,
                    "leaf_index": next_idx,
                    "source_table": "effect_records",
                    "source_record_id": ef.id,
                    "payload": payload,
                }
            )
            db.add(
                MerkleLogEntry(
                    organization_id=organization_id,
                    log_id=log_id,
                    leaf_index=next_idx,
                    source_table="effect_records",
                    source_record_id=ef.id,
                    canonical_payload=payload,
                    leaf_hash=leaf_digest,
                )
            )
            existing_pairs.add(("effect_records", ef.id))
            next_idx += 1
            added += 1

        if added > 0:
            db.commit()
        return {"added_leaves": added, "total_tree_size": next_idx, "log_id": log_id}

    def list_entries(
        self,
        db: Session,
        *,
        organization_id: str,
        log_id: str = "aegismesh-audit-log",
        limit: int = 100,
    ) -> list[MerkleLogEntry]:
        return list(
            db.scalars(
                select(MerkleLogEntry)
                .where(MerkleLogEntry.organization_id == organization_id, MerkleLogEntry.log_id == log_id)
                .order_by(MerkleLogEntry.leaf_index.desc())
                .limit(limit)
            ).all()
        )

    def _ordered_leaf_hashes(self, db: Session, organization_id: str, log_id: str) -> list[str]:
        rows = db.scalars(
            select(MerkleLogEntry)
            .where(MerkleLogEntry.organization_id == organization_id, MerkleLogEntry.log_id == log_id)
            .order_by(MerkleLogEntry.leaf_index.asc())
        ).all()
        return [r.leaf_hash for r in rows]

    def create_checkpoint(
        self,
        db: Session,
        *,
        organization_id: str,
        log_id: str = "aegismesh-audit-log",
        witness: WitnessAdapter | None = None,
        sync_audit_records: bool = True,
    ) -> dict[str, Any]:
        if sync_audit_records:
            self.sync_from_audit_tables(db, organization_id=organization_id, log_id=log_id)

        leaf_hashes = self._ordered_leaf_hashes(db, organization_id, log_id)
        tree_size = len(leaf_hashes)
        root_hash = compute_merkle_root(leaf_hashes)

        prev = db.scalar(
            select(TransparencyCheckpoint)
            .where(TransparencyCheckpoint.organization_id == organization_id, TransparencyCheckpoint.log_id == log_id)
            .order_by(TransparencyCheckpoint.created_at.desc(), TransparencyCheckpoint.tree_size.desc())
        )
        prev_id = prev.id if prev else None
        prev_root = prev.root_hash if prev else None
        consistency_proof = (
            generate_consistency_proof(leaf_hashes, prev.tree_size, tree_size)
            if prev is not None and prev.tree_size <= tree_size
            else []
        )

        key_info = self.key_store.get_or_create_log_key(f"{organization_id}_{log_id}")
        ckpt_ts = datetime.now(timezone.utc)
        ckpt_ts_iso = _utc_iso(ckpt_ts)
        payload = build_checkpoint_payload(
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            checkpoint_timestamp_iso=ckpt_ts_iso,
            previous_root_hash=prev_root,
            signing_key_id=key_info["signing_key_id"],
            signature_algorithm=key_info["signature_algorithm"],
        )
        sig_b64 = sign_tree_head(payload, key_info["private_key_pem"])

        ckpt = TransparencyCheckpoint(
            organization_id=organization_id,
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            checkpoint_timestamp=ckpt_ts,
            previous_checkpoint_id=prev_id,
            previous_root_hash=prev_root,
            signing_key_id=key_info["signing_key_id"],
            public_key_pem=key_info["public_key_pem"],
            signature_algorithm=key_info["signature_algorithm"],
            signature_b64=sig_b64,
            consistency_proof_from_prev=consistency_proof,
        )
        db.add(ckpt)
        db.commit()
        db.refresh(ckpt)

        active_witness = witness or SeparateFileWitnessAdapter(
            store_path=self.witness_dir / f"{organization_id}_witness.json",
            witness_id="separate-file-witness-01",
            trust_domain_independent=False,
        )
        obs = active_witness.observe_checkpoint(
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            checkpoint_timestamp_iso=ckpt_ts_iso,
            previous_root_hash=prev_root,
            signing_key_id=key_info["signing_key_id"],
            public_key_pem=key_info["public_key_pem"],
            signature_b64=sig_b64,
            consistency_proof=consistency_proof,
        )
        witness_row = WitnessRecord(
            organization_id=organization_id,
            checkpoint_id=ckpt.id,
            witness_id=obs.witness_id,
            witness_mode=obs.witness_mode,
            trust_domain_independent=obs.trust_domain_independent,
            observed_tree_size=obs.tree_size,
            observed_root_hash=obs.root_hash,
            verification_status=obs.verification_status,
            witness_signature_b64=obs.witness_signature_b64,
            details_json={"reason": obs.reason, **obs.details},
        )
        db.add(witness_row)
        db.commit()
        db.refresh(witness_row)

        return {
            "checkpoint": self._serialize_checkpoint(ckpt),
            "witness_record": self._serialize_witness(witness_row),
        }

    def get_inclusion_proof(
        self,
        db: Session,
        *,
        organization_id: str,
        leaf_index: int,
        log_id: str = "aegismesh-audit-log",
    ) -> dict[str, Any]:
        leaf_hashes = self._ordered_leaf_hashes(db, organization_id, log_id)
        if not leaf_hashes or leaf_index < 0 or leaf_index >= len(leaf_hashes):
            raise ValueError(f"Invalid leaf_index={leaf_index} for tree_size={len(leaf_hashes)}")
        proof = generate_inclusion_proof(leaf_hashes, leaf_index)
        root_hash = compute_merkle_root(leaf_hashes)
        verified = verify_inclusion_proof(
            leaf_hash=leaf_hashes[leaf_index],
            leaf_index=leaf_index,
            tree_size=len(leaf_hashes),
            proof=proof,
            expected_root=root_hash,
        )
        return {
            "log_id": log_id,
            "leaf_index": leaf_index,
            "leaf_hash": leaf_hashes[leaf_index],
            "tree_size": len(leaf_hashes),
            "root_hash": root_hash,
            "proof": proof,
            "verified": verified,
        }

    def get_consistency_proof(
        self,
        db: Session,
        *,
        organization_id: str,
        first_size: int,
        second_size: int,
        log_id: str = "aegismesh-audit-log",
    ) -> dict[str, Any]:
        leaf_hashes = self._ordered_leaf_hashes(db, organization_id, log_id)
        if first_size < 0 or second_size > len(leaf_hashes) or first_size > second_size:
            raise ValueError(f"Invalid consistency range {first_size}..{second_size} for tree_size={len(leaf_hashes)}")
        first_root = compute_merkle_root(leaf_hashes[:first_size])
        second_root = compute_merkle_root(leaf_hashes[:second_size])
        proof = generate_consistency_proof(leaf_hashes, first_size, second_size)
        verified = verify_consistency_proof(
            first_size=first_size,
            second_size=second_size,
            first_root=first_root,
            second_root=second_root,
            proof=proof,
        )
        return {
            "log_id": log_id,
            "first_size": first_size,
            "second_size": second_size,
            "first_root": first_root,
            "second_root": second_root,
            "proof": proof,
            "verified": verified,
        }

    def verify_integrity(
        self,
        db: Session,
        *,
        organization_id: str,
        log_id: str = "aegismesh-audit-log",
    ) -> dict[str, Any]:
        leaf_hashes = self._ordered_leaf_hashes(db, organization_id, log_id)
        checkpoints = db.scalars(
            select(TransparencyCheckpoint)
            .where(TransparencyCheckpoint.organization_id == organization_id, TransparencyCheckpoint.log_id == log_id)
            .order_by(TransparencyCheckpoint.created_at.asc(), TransparencyCheckpoint.tree_size.asc())
        ).all()
        witnesses = db.scalars(
            select(WitnessRecord)
            .where(WitnessRecord.organization_id == organization_id)
            .order_by(WitnessRecord.created_at.asc())
        ).all()

        ckpt_dicts = [
            {
                "id": c.id,
                "log_id": c.log_id,
                "tree_size": c.tree_size,
                "root_hash": c.root_hash,
                "checkpoint_timestamp": _utc_iso(c.checkpoint_timestamp),
                "previous_root_hash": c.previous_root_hash,
                "signing_key_id": c.signing_key_id,
                "public_key_pem": c.public_key_pem,
                "signature_algorithm": c.signature_algorithm,
                "signature_b64": c.signature_b64,
                "consistency_proof_from_prev": c.consistency_proof_from_prev,
                "created_at": c.created_at.isoformat(),
            }
            for c in checkpoints
        ]
        witness_dicts = [self._serialize_witness(w) for w in witnesses]

        # Also check external witness file if present to catch DB rollback even if witness_records row was rolled back!
        file_witness = SeparateFileWitnessAdapter(
            store_path=self.witness_dir / f"{organization_id}_witness.json",
            witness_id="separate-file-witness-01",
        )
        ext_latest = file_witness.latest_for_log(log_id)
        if ext_latest:
            witness_dicts.append(
                {
                    "witness_id": file_witness.witness_id,
                    "observed_tree_size": ext_latest["tree_size"],
                    "observed_root_hash": ext_latest["root_hash"],
                    "verification_status": "VERIFIED",
                }
            )

        summary = CheckpointVerifier.verify_full_history(
            leaf_hashes=leaf_hashes,
            checkpoints=ckpt_dicts,
            witness_records=witness_dicts,
        )
        return {
            **summary,
            "current_computed_root": compute_merkle_root(leaf_hashes),
            "trust_domain_model": {
                "local_dev_and_same_host_file_independent": False,
                "note": (
                    "Internal SQLite + same-host file witnesses detect accidental truncation and uncoordinated writes; "
                    "defeating a malicious host DBA requires a RemoteWitnessClient in a separate failure domain."
                ),
            },
        }

    def list_checkpoints(
        self, db: Session, *, organization_id: str, log_id: str = "aegismesh-audit-log"
    ) -> list[dict[str, Any]]:
        rows = db.scalars(
            select(TransparencyCheckpoint)
            .where(TransparencyCheckpoint.organization_id == organization_id, TransparencyCheckpoint.log_id == log_id)
            .order_by(TransparencyCheckpoint.created_at.desc(), TransparencyCheckpoint.tree_size.desc())
        ).all()
        return [self._serialize_checkpoint(r) for r in rows]

    def list_witness_records(self, db: Session, *, organization_id: str) -> list[dict[str, Any]]:
        rows = db.scalars(
            select(WitnessRecord)
            .where(WitnessRecord.organization_id == organization_id)
            .order_by(WitnessRecord.created_at.desc())
        ).all()
        return [self._serialize_witness(r) for r in rows]

    @staticmethod
    def simulate_gossip_split_view_demo(
        *,
        log_id: str = "aegismesh-audit-log",
    ) -> dict[str, Any]:
        """Controlled demonstration of multi-witness gossip catching a split-view attack."""
        w1 = LocalDevWitnessAdapter("witness-alpha")
        w2 = LocalDevWitnessAdapter("witness-beta")
        k1 = TransparencyKeyStore().get_or_create_log_key(f"demo_gossip_{log_id}")
        ts = datetime.now(timezone.utc).isoformat()
        root_a = hash_leaf({"event": "honest-view"})
        root_b = hash_leaf({"event": "adversarial-split-view"})
        p_a = build_checkpoint_payload(
            log_id=log_id,
            tree_size=1,
            root_hash=root_a,
            checkpoint_timestamp_iso=ts,
            previous_root_hash="",
            signing_key_id=k1["signing_key_id"],
        )
        p_b = build_checkpoint_payload(
            log_id=log_id,
            tree_size=1,
            root_hash=root_b,
            checkpoint_timestamp_iso=ts,
            previous_root_hash="",
            signing_key_id=k1["signing_key_id"],
        )
        obs1: WitnessObservation = w1.observe_checkpoint(
            log_id=log_id,
            tree_size=1,
            root_hash=root_a,
            checkpoint_timestamp_iso=ts,
            previous_root_hash=None,
            signing_key_id=k1["signing_key_id"],
            public_key_pem=k1["public_key_pem"],
            signature_b64=sign_tree_head(p_a, k1["private_key_pem"]),
            consistency_proof=[],
        )
        obs2: WitnessObservation = w2.observe_checkpoint(
            log_id=log_id,
            tree_size=1,
            root_hash=root_b,
            checkpoint_timestamp_iso=ts,
            previous_root_hash=None,
            signing_key_id=k1["signing_key_id"],
            public_key_pem=k1["public_key_pem"],
            signature_b64=sign_tree_head(p_b, k1["private_key_pem"]),
            consistency_proof=[],
        )
        return verify_gossip_split_view([obs1, obs2])

    @staticmethod
    def _serialize_checkpoint(ckpt: TransparencyCheckpoint) -> dict[str, Any]:
        return {
            "id": ckpt.id,
            "organization_id": ckpt.organization_id,
            "log_id": ckpt.log_id,
            "tree_size": ckpt.tree_size,
            "root_hash": ckpt.root_hash,
            "checkpoint_timestamp": _utc_iso(ckpt.checkpoint_timestamp),
            "previous_checkpoint_id": ckpt.previous_checkpoint_id,
            "previous_root_hash": ckpt.previous_root_hash,
            "signing_key_id": ckpt.signing_key_id,
            "public_key_pem": ckpt.public_key_pem,
            "signature_algorithm": ckpt.signature_algorithm,
            "signature_b64": ckpt.signature_b64,
            "consistency_proof_from_prev": ckpt.consistency_proof_from_prev,
            "created_at": ckpt.created_at.isoformat(),
        }

    @staticmethod
    def _serialize_witness(w: WitnessRecord) -> dict[str, Any]:
        return {
            "id": w.id,
            "checkpoint_id": w.checkpoint_id,
            "witness_id": w.witness_id,
            "witness_mode": w.witness_mode,
            "trust_domain_independent": w.trust_domain_independent,
            "observed_tree_size": w.observed_tree_size,
            "observed_root_hash": w.observed_root_hash,
            "verification_status": w.verification_status,
            "witness_signature_b64": w.witness_signature_b64,
            "details_json": w.details_json,
            "created_at": w.created_at.isoformat(),
        }
