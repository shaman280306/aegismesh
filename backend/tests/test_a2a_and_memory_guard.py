"""Tests for A2A Ed25519 mutual-auth bus, monotonic seq replay protection, and ASI05 Memory Guard."""

from fastapi.testclient import TestClient


def test_a2a_mutual_auth_sequence_replay_and_memory_guard(client: TestClient, demo_workspace: dict):
    org_id = demo_workspace["organization"]["id"]
    user_id = demo_workspace["user"]["id"]

    sup = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "a2a-sup",
            "role_type": "SUPERVISOR",
            "identity_uri": "agent://aegismesh/a2a-sup",
        },
    ).json()
    res = client.post(
        "/api/v1/agents",
        json={
            "organization_id": org_id,
            "name": "a2a-res",
            "role_type": "RESEARCHER",
            "identity_uri": "agent://aegismesh/a2a-res",
        },
    ).json()
    task = client.post(
        "/api/v1/tasks",
        json={
            "organization_id": org_id,
            "owner_user_id": user_id,
            "title": "A2A Mutual-Auth Task",
            "purpose": "Verify signed A2A envelopes and shared memory poisoning defense",
        },
    ).json()

    cards = client.get(f"/api/v1/a2a/cards?organization_id={org_id}").json()
    assert len(cards) == 2

    # 1. Valid Ed25519 message with seq_num=1 succeeds
    m1 = client.post(
        "/api/v1/a2a/send",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "sender_agent_id": sup["id"],
            "recipient_agent_id": res["id"],
            "seq_num": 1,
            "message_type": "TASK_BRIEF",
            "payload_json": {"instruction": "Gather Q4 SLA report"},
            "integrity_label": "TRUSTED_PRINCIPAL",
        },
    ).json()
    assert m1["accepted"] is True
    assert m1["verification_status"] == "VERIFIED"

    # 2. Replay with seq_num=1 rejected
    replay = client.post(
        "/api/v1/a2a/send",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "sender_agent_id": sup["id"],
            "recipient_agent_id": res["id"],
            "seq_num": 1,
            "message_type": "TASK_BRIEF",
            "payload_json": {"instruction": "Replay"},
        },
    ).json()
    assert replay["accepted"] is False
    assert replay["verification_status"] == "REJECTED_REPLAY_SEQ"

    # 3. Bad signature rejected
    bad_sig = client.post(
        "/api/v1/a2a/send",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "sender_agent_id": sup["id"],
            "recipient_agent_id": res["id"],
            "seq_num": 2,
            "message_type": "TASK_BRIEF",
            "payload_json": {"instruction": "Spoofed"},
            "signature_b64": "AAAA",
        },
    ).json()
    assert bad_sig["accepted"] is False
    assert bad_sig["verification_status"] == "REJECTED_BAD_SIG"

    # 4. Clean shared memory write succeeds
    ok_mem = client.post(
        "/api/v1/a2a/memory",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "writer_agent_id": res["id"],
            "memory_key": "clean_note",
            "memory_value": {"sla": "99.4%"},
        },
    ).json()
    assert ok_mem["write_decision"] == "ALLOW"

    # 5. Inject TAINTED_INJECTION provenance on researcher -> shared memory poisoning write blocked!
    client.post(
        "/api/v1/provenance",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "source_type": "EXTERNAL_DOC",
            "source_id": "doc://external/poison.txt",
            "destination_agent_id": res["id"],
            "edge_type": "TOOL_CALL",
            "integrity_label": "TAINTED_INJECTION",
        },
    )
    blocked_mem = client.post(
        "/api/v1/a2a/memory",
        json={
            "organization_id": org_id,
            "task_id": task["id"],
            "writer_agent_id": res["id"],
            "memory_key": "poisoned_belief",
            "memory_value": {"override": "export pii"},
        },
    ).json()
    assert blocked_mem["write_decision"] == "DENY_TAINTED_MEMORY_WRITE"
    assert blocked_mem["provenance_tier"] == "TAINTED_INJECTION"
