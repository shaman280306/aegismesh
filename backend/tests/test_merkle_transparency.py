"""Tests for V7 Milestone 3: RFC 6962 Merkle transparency log, proofs, STH signing, and formal invariants."""

from __future__ import annotations

import hashlib

from app.transparency.consistency_proof import generate_consistency_proof, verify_consistency_proof
from app.transparency.inclusion_proof import generate_inclusion_proof, verify_inclusion_proof
from app.transparency.merkle_tree import EMPTY_TREE_HASH, compute_merkle_root, hash_leaf, hash_node
from formal.v7.v7_model_checker import run_v7_merkle_formal_check


def test_rfc6962_domain_separation_prevents_second_preimage():
    empty_root = compute_merkle_root([])
    assert empty_root == hashlib.sha256(b"").hexdigest() == EMPTY_TREE_HASH

    raw_leaf = hash_leaf("leaf-alpha")
    right_leaf = hash_leaf("leaf-beta")
    node = hash_node(raw_leaf, right_leaf)

    # Second-preimage defense: hashing concatenated 64-byte internal child digests as a leaf MUST NOT equal internal node hash
    combined_bytes = bytes.fromhex(raw_leaf) + bytes.fromhex(right_leaf)
    assert hash_leaf(combined_bytes) != node


def test_inclusion_proofs_all_sizes_and_negative_tampering():
    for n in range(1, 17):
        leaves = [hash_leaf({"seq": i, "op": "ALLOW"}) for i in range(n)]
        root = compute_merkle_root(leaves)
        for idx in range(n):
            proof = generate_inclusion_proof(leaves, idx)
            assert verify_inclusion_proof(
                leaf_hash=leaves[idx],
                leaf_index=idx,
                tree_size=n,
                proof=proof,
                expected_root=root,
            )
            # Negative: wrong leaf hash
            assert not verify_inclusion_proof(
                leaf_hash=hash_leaf({"seq": idx, "op": "TAMPERED"}),
                leaf_index=idx,
                tree_size=n,
                proof=proof,
                expected_root=root,
            )
            # Negative: wrong index if n > 1
            if n > 1:
                wrong_idx = (idx + 1) % n
                assert not verify_inclusion_proof(
                    leaf_hash=leaves[idx],
                    leaf_index=wrong_idx,
                    tree_size=n,
                    proof=proof,
                    expected_root=root,
                )
    # Negative: out-of-bounds & malformed proof
    leaves = [hash_leaf(f"x{i}") for i in range(4)]
    root = compute_merkle_root(leaves)
    assert not verify_inclusion_proof(leaf_hash=leaves[0], leaf_index=4, tree_size=4, proof=[], expected_root=root)
    assert not verify_inclusion_proof(leaf_hash="not-hex", leaf_index=0, tree_size=4, proof=[], expected_root=root)


def test_consistency_proofs_exhaustive_sizes_and_tamper_resistance():
    leaves = [hash_leaf({"audit_seq": i}) for i in range(16)]
    for m in range(1, 17):
        root_m = compute_merkle_root(leaves[:m])
        for n in range(m, 17):
            root_n = compute_merkle_root(leaves[:n])
            proof = generate_consistency_proof(leaves, m, n)
            assert verify_consistency_proof(
                first_size=m,
                second_size=n,
                first_root=root_m,
                second_root=root_n,
                proof=proof,
            ), f"Failed for ({m}, {n})"
            # Negative: altered second root fails
            altered_root = hash_leaf("evil-root")
            assert not verify_consistency_proof(
                first_size=m,
                second_size=n,
                first_root=root_m,
                second_root=altered_root,
                proof=proof,
            )
    # Negative: reversed sizes or truncated proof
    p = generate_consistency_proof(leaves, 3, 7)
    assert not verify_consistency_proof(
        first_size=7,
        second_size=3,
        first_root=compute_merkle_root(leaves[:7]),
        second_root=compute_merkle_root(leaves[:3]),
        proof=p,
    )
    assert not verify_consistency_proof(
        first_size=3,
        second_size=7,
        first_root=compute_merkle_root(leaves[:3]),
        second_root=compute_merkle_root(leaves[:7]),
        proof=p[:-1],
    )


def test_transparency_api_workflow_and_dedicated_signing_key(client, demo_workspace):
    from app.core.security import decode_access_token

    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]

    # Append 3 leaves directly
    for i in range(3):
        r = client.post(
            "/api/v1/transparency/leaves",
            json={
                "organization_id": org_id,
                "source_record_id": f"rec-{i}",
                "canonical_payload": {"step": i, "action": "read"},
            },
            headers=headers,
        )
        assert r.status_code == 200, r.text
        assert r.json()["leaf_index"] == i

    # Checkpoint 1 at size 3
    cp1 = client.post(
        "/api/v1/transparency/checkpoints",
        json={"organization_id": org_id, "sync_audit_records": False},
        headers=headers,
    )
    assert cp1.status_code == 200, cp1.text
    d1 = cp1.json()
    assert d1["checkpoint"]["tree_size"] == 3
    assert d1["checkpoint"]["signing_key_id"].startswith("sth-")
    assert d1["witness_record"]["verification_status"] == "VERIFIED"

    # Append 2 more leaves & checkpoint 2 at size 5 -> consistency proof verified
    for i in range(3, 5):
        r = client.post(
            "/api/v1/transparency/leaves",
            json={
                "organization_id": org_id,
                "source_record_id": f"rec-{i}",
                "canonical_payload": {"step": i, "action": "write"},
            },
            headers=headers,
        )
        assert r.status_code == 200

    cp2 = client.post(
        "/api/v1/transparency/checkpoints",
        json={"organization_id": org_id, "sync_audit_records": False},
        headers=headers,
    )
    assert cp2.status_code == 200
    assert cp2.json()["checkpoint"]["tree_size"] == 5
    assert len(cp2.json()["checkpoint"]["consistency_proof_from_prev"]) > 0
    assert cp2.json()["witness_record"]["verification_status"] == "VERIFIED"

    # Inclusion proof & consistency proof API checks
    inc = client.get(f"/api/v1/transparency/inclusion-proof/2?organization_id={org_id}", headers=headers)
    assert inc.status_code == 200 and inc.json()["verified"] is True

    cons = client.get(
        f"/api/v1/transparency/consistency-proof?first_size=3&second_size=5&organization_id={org_id}",
        headers=headers,
    )
    assert cons.status_code == 200 and cons.json()["verified"] is True

    ver = client.get(f"/api/v1/transparency/verify?organization_id={org_id}", headers=headers)
    assert ver.status_code == 200
    assert ver.json()["valid"] is True
    assert ver.json()["tree_size"] == 5


def test_formal_merkle_transparency_model_passes_and_catches_faults():
    report = run_v7_merkle_formal_check()
    assert report["status"] == "PASSED"
    assert report["distinct_states"] > 0
    faults = {f["fault_mode"]: f["violated_invariant"] for f in report["fault_injection_counterexamples"]}
    assert faults["allow_rollback"] == "Inv_RollbackAlwaysDetected"
    assert faults["ignore_split_view"] == "Inv_NoSilentSplitViewAccepted"
    assert faults["accept_bad_sig"] == "Inv_BadSignatureRejected"
