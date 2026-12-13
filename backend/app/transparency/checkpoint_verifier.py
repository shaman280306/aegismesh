"""Checkpoint verification & truncation/rollback/split-view detector across DB history."""

from __future__ import annotations

from typing import Any, Sequence

from app.transparency.consistency_proof import verify_consistency_proof
from app.transparency.merkle_tree import compute_merkle_root
from app.transparency.signed_checkpoint import build_checkpoint_payload, verify_tree_head


class CheckpointVerifier:
    """Verifies a sequence of Merkle leaves, Signed Tree Heads, and inter-checkpoint consistency."""

    @staticmethod
    def verify_full_history(
        *,
        leaf_hashes: Sequence[str],
        checkpoints: Sequence[dict[str, Any]],
        witness_records: Sequence[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        issues: list[dict[str, Any]] = []
        actual_tree_size = len(leaf_hashes)

        if not checkpoints:
            return {
                "valid": True,
                "tree_size": actual_tree_size,
                "checkpoint_count": 0,
                "issues": [],
                "status": "NO_CHECKPOINTS_YET" if actual_tree_size == 0 else "UNCHECKPOINTED_LEAVES",
            }

        ordered = sorted(checkpoints, key=lambda c: (c.get("created_at", ""), int(c["tree_size"])))
        prev_ckpt: dict[str, Any] | None = None

        for idx, ckpt in enumerate(ordered):
            tree_size = int(ckpt["tree_size"])
            root_hash = str(ckpt["root_hash"])
            payload = build_checkpoint_payload(
                log_id=str(ckpt["log_id"]),
                tree_size=tree_size,
                root_hash=root_hash,
                checkpoint_timestamp_iso=str(ckpt["checkpoint_timestamp"]),
                previous_root_hash=ckpt.get("previous_root_hash"),
                signing_key_id=str(ckpt["signing_key_id"]),
                signature_algorithm=str(ckpt.get("signature_algorithm", "Ed25519")),
            )
            if not verify_tree_head(payload, str(ckpt["public_key_pem"]), str(ckpt["signature_b64"])):
                issues.append({"index": idx, "code": "INVALID_SIGNATURE", "tree_size": tree_size})

            # Detect database truncation (checkpoint asserts more leaves than exist in DB)
            if tree_size > actual_tree_size:
                issues.append(
                    {
                        "index": idx,
                        "code": "TRUNCATION_DETECTED",
                        "checkpoint_tree_size": tree_size,
                        "actual_leaf_count": actual_tree_size,
                    }
                )
            else:
                recomputed = compute_merkle_root(leaf_hashes[:tree_size])
                if recomputed != root_hash:
                    issues.append(
                        {
                            "index": idx,
                            "code": "ROOT_MISMATCH_TAMPERED_LEAF",
                            "tree_size": tree_size,
                            "expected": root_hash,
                            "recomputed": recomputed,
                        }
                    )

            if prev_ckpt is not None:
                prev_size = int(prev_ckpt["tree_size"])
                prev_root = str(prev_ckpt["root_hash"])
                if tree_size < prev_size:
                    issues.append(
                        {
                            "index": idx,
                            "code": "ROLLBACK_DETECTED",
                            "prev_tree_size": prev_size,
                            "current_tree_size": tree_size,
                        }
                    )
                elif tree_size == prev_size and root_hash != prev_root:
                    issues.append(
                        {
                            "index": idx,
                            "code": "SPLIT_VIEW_DETECTED",
                            "tree_size": tree_size,
                            "root_a": prev_root,
                            "root_b": root_hash,
                        }
                    )
                elif tree_size > prev_size and prev_size > 0:
                    proof = ckpt.get("consistency_proof_from_prev") or []
                    if not verify_consistency_proof(
                        first_size=prev_size,
                        second_size=tree_size,
                        first_root=prev_root,
                        second_root=root_hash,
                        proof=proof,
                    ):
                        issues.append(
                            {
                                "index": idx,
                                "code": "CONSISTENCY_PROOF_FAILED",
                                "prev_tree_size": prev_size,
                                "current_tree_size": tree_size,
                            }
                        )
            prev_ckpt = ckpt

        # Cross-check against external witness records (detects DB rollback where BOTH leaves and latest checkpoint were deleted!)
        latest_db_size = int(ordered[-1]["tree_size"])
        latest_db_root = str(ordered[-1]["root_hash"])
        if witness_records:
            max_witness_size = max(int(w["observed_tree_size"]) for w in witness_records)
            if latest_db_size < max_witness_size:
                issues.append(
                    {
                        "code": "ROLLBACK_VS_WITNESS_DETECTED",
                        "db_tree_size": latest_db_size,
                        "witness_max_tree_size": max_witness_size,
                    }
                )
            for w in witness_records:
                if int(w["observed_tree_size"]) == latest_db_size and str(w["observed_root_hash"]) != latest_db_root:
                    issues.append(
                        {
                            "code": "SPLIT_VIEW_VS_WITNESS_DETECTED",
                            "tree_size": latest_db_size,
                            "db_root": latest_db_root,
                            "witness_root": w["observed_root_hash"],
                        }
                    )
                if w.get("verification_status") not in ("VERIFIED",):
                    issues.append(
                        {
                            "code": f"WITNESS_FLAGGED_{w.get('verification_status')}",
                            "witness_id": w.get("witness_id"),
                        }
                    )

        return {
            "valid": len(issues) == 0,
            "status": "VERIFIED" if len(issues) == 0 else issues[0]["code"],
            "tree_size": actual_tree_size,
            "checkpoint_count": len(ordered),
            "latest_checkpoint_tree_size": latest_db_size,
            "latest_root_hash": latest_db_root,
            "issues": issues,
        }
