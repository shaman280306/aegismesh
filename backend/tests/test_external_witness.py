"""Tests for V7 Milestone 4: External witnesses, rollback, truncation, split-view & stale checkpoint detection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from sqlalchemy import select

from app.database.models import MerkleLogEntry, TransparencyCheckpoint
from app.transparency.checkpoint_verifier import CheckpointVerifier
from app.transparency.consistency_proof import generate_consistency_proof
from app.transparency.merkle_tree import compute_merkle_root, hash_leaf
from app.transparency.signed_checkpoint import TransparencyKeyStore, build_checkpoint_payload, sign_tree_head
from app.transparency.witness_client import (
    LocalDevWitnessAdapter,
    RemoteWitnessClient,
    SeparateFileWitnessAdapter,
    verify_gossip_split_view,
)


def _signed_sth(key_info: dict, log_id: str, leaves: list[str], prev_root: str | None = None, ts_iso: str | None = None):
    ts = ts_iso or datetime.now(timezone.utc).isoformat()
    root = compute_merkle_root(leaves)
    payload = build_checkpoint_payload(
        log_id=log_id,
        tree_size=len(leaves),
        root_hash=root,
        checkpoint_timestamp_iso=ts,
        previous_root_hash=prev_root,
        signing_key_id=key_info["signing_key_id"],
    )
    sig = sign_tree_head(payload, key_info["private_key_pem"])
    return root, ts, sig


def test_witness_trust_domain_honesty_and_rollback_detection(tmp_path: Path):
    ks = TransparencyKeyStore(tmp_path / "keys")
    key_info = ks.get_or_create_log_key("test-log")

    local_w = LocalDevWitnessAdapter()
    assert local_w.trust_domain_independent is False

    file_w = SeparateFileWitnessAdapter(tmp_path / "ext_witness.json", witness_id="ext-file-w1")
    assert file_w.trust_domain_independent is False  # same host filesystem

    leaves = [hash_leaf(f"e-{i}") for i in range(4)]
    r4, ts4, sig4 = _signed_sth(key_info, "test-log", leaves)

    obs4 = file_w.observe_checkpoint(
        log_id="test-log",
        tree_size=4,
        root_hash=r4,
        checkpoint_timestamp_iso=ts4,
        previous_root_hash=None,
        signing_key_id=key_info["signing_key_id"],
        public_key_pem=key_info["public_key_pem"],
        signature_b64=sig4,
        consistency_proof=[],
    )
    assert obs4.verification_status == "VERIFIED"

    # Rollback attack: adversary deletes 2 records and presents valid signed size=2 checkpoint
    r2, ts2, sig2 = _signed_sth(key_info, "test-log", leaves[:2])
    obs_rb = file_w.observe_checkpoint(
        log_id="test-log",
        tree_size=2,
        root_hash=r2,
        checkpoint_timestamp_iso=ts2,
        previous_root_hash=None,
        signing_key_id=key_info["signing_key_id"],
        public_key_pem=key_info["public_key_pem"],
        signature_b64=sig2,
        consistency_proof=[],
    )
    assert obs_rb.verification_status == "ROLLBACK_DETECTED"

    # Bad signature attack
    obs_sig = file_w.observe_checkpoint(
        log_id="test-log",
        tree_size=4,
        root_hash=r4,
        checkpoint_timestamp_iso=ts4,
        previous_root_hash=None,
        signing_key_id=key_info["signing_key_id"],
        public_key_pem=key_info["public_key_pem"],
        signature_b64="invalid-base64-sig==",
        consistency_proof=[],
    )
    assert obs_sig.verification_status == "INVALID_SIGNATURE"

    # Stale checkpoint rejection
    stale_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    r4s, ts4s, sig4s = _signed_sth(key_info, "test-log", leaves, ts_iso=stale_ts)
    obs_stale = local_w.observe_checkpoint(
        log_id="test-log",
        tree_size=4,
        root_hash=r4s,
        checkpoint_timestamp_iso=ts4s,
        previous_root_hash=None,
        signing_key_id=key_info["signing_key_id"],
        public_key_pem=key_info["public_key_pem"],
        signature_b64=sig4s,
        consistency_proof=[],
        max_age_seconds=60,
    )
    assert obs_stale.verification_status == "STALE_CHECKPOINT"


def test_split_view_gossip_and_endpoint_detection(client, demo_workspace, tmp_path: Path):
    ks = TransparencyKeyStore(tmp_path / "keys")
    key_info = ks.get_or_create_log_key("gossip-log")
    w1 = LocalDevWitnessAdapter("w-north")
    w2 = LocalDevWitnessAdapter("w-south")

    leaves_a = [hash_leaf("honest-0"), hash_leaf("honest-1")]
    leaves_b = [hash_leaf("honest-0"), hash_leaf("evil-1")]
    ra, tsa, siga = _signed_sth(key_info, "gossip-log", leaves_a)
    rb, tsb, sigb = _signed_sth(key_info, "gossip-log", leaves_b)

    obs1 = w1.observe_checkpoint(
        log_id="gossip-log",
        tree_size=2,
        root_hash=ra,
        checkpoint_timestamp_iso=tsa,
        previous_root_hash=None,
        signing_key_id=key_info["signing_key_id"],
        public_key_pem=key_info["public_key_pem"],
        signature_b64=siga,
        consistency_proof=[],
    )
    obs2 = w2.observe_checkpoint(
        log_id="gossip-log",
        tree_size=2,
        root_hash=rb,
        checkpoint_timestamp_iso=tsb,
        previous_root_hash=None,
        signing_key_id=key_info["signing_key_id"],
        public_key_pem=key_info["public_key_pem"],
        signature_b64=sigb,
        consistency_proof=[],
    )
    gossip = verify_gossip_split_view([obs1, obs2])
    assert gossip["split_view_detected"] is True
    assert gossip["consistent"] is False
    assert 2 in gossip["conflicting_tree_sizes"]

    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    demo_resp = client.post("/api/v1/transparency/simulate-split-view", headers=headers)
    assert demo_resp.status_code == 200
    assert demo_resp.json()["split_view_detected"] is True


def test_database_truncation_and_rollback_detection_against_external_witness(client, demo_workspace, db_session):
    from app.core.security import decode_access_token

    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]

    for i in range(4):
        client.post(
            "/api/v1/transparency/leaves",
            json={"organization_id": org_id, "source_record_id": f"r-{i}", "canonical_payload": {"i": i}},
            headers=headers,
        )
    cp = client.post(
        "/api/v1/transparency/checkpoints",
        json={"organization_id": org_id, "sync_audit_records": False},
        headers=headers,
    )
    assert cp.status_code == 200

    # Simulate DB truncation: delete latest 2 MerkleLogEntry rows while checkpoint still says tree_size=4
    rows = list(
        db_session.scalars(
            select(MerkleLogEntry).where(MerkleLogEntry.organization_id == org_id).order_by(MerkleLogEntry.leaf_index.desc())
        ).all()
    )
    db_session.delete(rows[0])
    db_session.delete(rows[1])
    db_session.commit()

    ver = client.get(f"/api/v1/transparency/verify?organization_id={org_id}", headers=headers)
    assert ver.status_code == 200
    assert ver.json()["valid"] is False
    assert ver.json()["status"] == "TRUNCATION_DETECTED"

    # Now simulate full coordinated DB rollback: attacker ALSO deletes latest checkpoint & witness_records in SQLite!
    for c in db_session.scalars(select(TransparencyCheckpoint).where(TransparencyCheckpoint.organization_id == org_id)).all():
        db_session.delete(c)
    db_session.commit()

    # Create a smaller rollback checkpoint at size 2
    cp_rb = client.post(
        "/api/v1/transparency/checkpoints",
        json={"organization_id": org_id, "sync_audit_records": False},
        headers=headers,
    )
    assert cp_rb.status_code == 200
    # External file witness catches the rollback!
    assert cp_rb.json()["witness_record"]["verification_status"] == "ROLLBACK_DETECTED"

    ver2 = client.get(f"/api/v1/transparency/verify?organization_id={org_id}", headers=headers)
    assert ver2.status_code == 200
    assert ver2.json()["valid"] is False


def test_remote_witness_client_mock_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/checkpoints/verify"
        return httpx.Response(
            200,
            json={
                "witness_id": "remote-ct-witness-eu",
                "observed_tree_size": 3,
                "observed_root_hash": "a" * 64,
                "verification_status": "VERIFIED",
                "reason": "Independent remote host verified STH",
            },
        )

    mock_http = httpx.Client(transport=httpx.MockTransport(handler))
    rw = RemoteWitnessClient("https://witness.example.org", client=mock_http)
    assert rw.trust_domain_independent is True
    obs = rw.observe_checkpoint(
        log_id="main",
        tree_size=3,
        root_hash="a" * 64,
        checkpoint_timestamp_iso=datetime.now(timezone.utc).isoformat(),
        previous_root_hash=None,
        signing_key_id="sth-1",
        public_key_pem="pub",
        signature_b64="sig",
        consistency_proof=[],
    )
    assert obs.trust_domain_independent is True
    assert obs.verification_status == "VERIFIED"


def test_checkpoint_verifier_consistency_proof_failure(tmp_path: Path):
    ks = TransparencyKeyStore(tmp_path / "keys")
    k = ks.get_or_create_log_key("cv-log")
    leaves = [hash_leaf(f"x-{i}") for i in range(4)]
    r2, ts2, sig2 = _signed_sth(k, "cv-log", leaves[:2])
    r4, ts4, sig4 = _signed_sth(k, "cv-log", leaves, prev_root=r2)
    # Valid history
    ok = CheckpointVerifier.verify_full_history(
        leaf_hashes=leaves,
        checkpoints=[
            {
                "log_id": "cv-log",
                "tree_size": 2,
                "root_hash": r2,
                "checkpoint_timestamp": ts2,
                "previous_root_hash": None,
                "signing_key_id": k["signing_key_id"],
                "public_key_pem": k["public_key_pem"],
                "signature_b64": sig2,
                "consistency_proof_from_prev": [],
                "created_at": "2026-01-01T00:00:00Z",
            },
            {
                "log_id": "cv-log",
                "tree_size": 4,
                "root_hash": r4,
                "checkpoint_timestamp": ts4,
                "previous_root_hash": r2,
                "signing_key_id": k["signing_key_id"],
                "public_key_pem": k["public_key_pem"],
                "signature_b64": sig4,
                "consistency_proof_from_prev": generate_consistency_proof(leaves, 2, 4),
                "created_at": "2026-01-01T00:01:00Z",
            },
        ],
    )
    assert ok["valid"] is True

    # Corrupt consistency proof
    bad = CheckpointVerifier.verify_full_history(
        leaf_hashes=leaves,
        checkpoints=[
            {
                "log_id": "cv-log",
                "tree_size": 2,
                "root_hash": r2,
                "checkpoint_timestamp": ts2,
                "previous_root_hash": None,
                "signing_key_id": k["signing_key_id"],
                "public_key_pem": k["public_key_pem"],
                "signature_b64": sig2,
                "consistency_proof_from_prev": [],
                "created_at": "2026-01-01T00:00:00Z",
            },
            {
                "log_id": "cv-log",
                "tree_size": 4,
                "root_hash": r4,
                "checkpoint_timestamp": ts4,
                "previous_root_hash": r2,
                "signing_key_id": k["signing_key_id"],
                "public_key_pem": k["public_key_pem"],
                "signature_b64": sig4,
                "consistency_proof_from_prev": ["f" * 64],
                "created_at": "2026-01-01T00:01:00Z",
            },
        ],
    )
    assert bad["valid"] is False
    assert any(i["code"] == "CONSISTENCY_PROOF_FAILED" for i in bad["issues"])
