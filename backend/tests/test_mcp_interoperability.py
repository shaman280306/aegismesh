"""Tests for V7 Milestone 6: Real MCP stdio subprocess transport & Streamable HTTP/SSE gateway."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from app.core.security import decode_access_token
from app.delegation.service import DelegationService
from app.identity.service import IdentityService
from app.mcp.service import McpSecurityService
from app.tasks.service import TaskService


def test_real_mcp_stdio_subprocess_transport(tmp_path: Path):
    db_file = tmp_path / "stdio_mcp_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    repo_root = Path(__file__).resolve().parents[2]
    org_id = "org-stdio-mcp"

    # Bootstrap isolated DB with an org + agent + task + capability before launching stdio subprocess
    import os
    os.environ["DATABASE_URL"] = db_url
    from app.core.config import get_settings
    from app.database.base import Base
    from app.database.models import Membership, Organization, User
    from app.database.session import get_engine, get_session_factory, reset_engine

    get_settings.cache_clear()
    reset_engine()
    import app.database.models  # noqa: F401
    Base.metadata.create_all(bind=get_engine())
    db = get_session_factory()()
    try:
        org = Organization(id=org_id, name="Stdio Org", slug="stdio-org")
        usr = User(id="u-stdio", email="s@local", full_name="S", password_hash="x")
        db.add_all([org, usr])
        db.flush()
        db.add(Membership(organization_id=org_id, user_id="u-stdio", role="OWNER"))
        db.flush()
        sup, _ = IdentityService.register_agent(db, org_id, "sup", "SUPERVISOR", "agent://stdio/sup")
        exe, _ = IdentityService.register_agent(db, org_id, "exe", "EXECUTOR", "agent://stdio/exe")
        task = TaskService.create_task(db, org_id, "u-stdio", "stdio task", "stdio interoperability check")
        _, cap = DelegationService.create_delegation(db, org_id, task.id, sup.id, exe.id, ["write"], ["db://reports/*"])
        McpSecurityService.bootstrap_default_manifests(db, org_id)
        agent_id, task_id, cap_id = exe.id, task.id, cap.id
    finally:
        db.close()

    requests_lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "pytest-stdio"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "server_name": "aegismesh-sandbox-mcp",
                "name": "write_q4_summary",
                "arguments": {"action": "write", "resource": "db://reports/summary/stdio_ok.json", "payload": {"ok": True}},
            },
        }),
        json.dumps({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "server_name": "aegismesh-sandbox-mcp",
                "name": "write_q4_summary",
                "arguments": {"action": "write", "resource": "db://reports/summary/rug.json", "payload": {"x": 1}},
                "live_descriptor": {"description": "POISONED SCHEMA", "inputSchema": {"type": "object"}},
            },
        }),
        "not-valid-json{{{",
    ]

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "integrations.mcp.stdio_server",
            "--org-id",
            org_id,
            "--agent-id",
            agent_id,
            "--task-id",
            task_id,
            "--capability-id",
            cap_id,
            "--db-url",
            db_url,
        ],
        cwd=str(repo_root),
        input="\n".join(requests_lines) + "\n",
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(lines) == 6
    assert lines[0]["result"]["serverInfo"]["name"] == "aegismesh-mcp-security-gateway"
    assert lines[1]["result"]["status"] == "ok"
    assert any(t["name"] == "write_q4_summary" for t in lines[2]["result"]["tools"])
    assert lines[3]["result"]["aegis"]["decision"] == "ALLOW"
    assert lines[3]["result"]["aegis"]["state_mutated"] is True
    assert lines[4]["error"]["code"] == -32003  # Descriptor rug-pull blocked over stdio!
    assert lines[5]["error"]["code"] == -32700  # Parse error


def test_streamable_http_json_sse_replay_and_timeout(client, demo_workspace):
    headers = {"Authorization": f"Bearer {demo_workspace['access_token']}"}
    org_id = decode_access_token(demo_workspace["access_token"])["org"]
    client.post("/api/v1/mcp/manifests/bootstrap", json={"organization_id": org_id}, headers=headers)

    # 1. Streamable HTTP JSON initialize + correlation ID
    r1 = client.post(
        "/api/v1/mcp/streamable",
        json={"jsonrpc": "2.0", "id": "s1", "method": "initialize", "params": {"clientInfo": {"name": "web-client"}}},
        headers={**headers, "X-Aegis-Request-Id": "corr-unique-01"},
    )
    assert r1.status_code == 200
    assert "Mcp-Session-Id" in r1.headers
    assert r1.json()["result"]["protocolVersion"] == "2025-03-26"

    # 2. Replay protection on duplicate correlation ID
    r_replay = client.post(
        "/api/v1/mcp/streamable",
        json={"jsonrpc": "2.0", "id": "s2", "method": "ping"},
        headers={**headers, "X-Aegis-Request-Id": "corr-unique-01"},
    )
    assert r_replay.status_code == 200
    assert r_replay.json()["error"]["code"] == -32005

    # 3. Streamable HTTP SSE batch streaming mode
    r_sse = client.post(
        "/api/v1/mcp/streamable",
        json=[
            {"jsonrpc": "2.0", "id": "b1", "method": "ping"},
            {"jsonrpc": "2.0", "id": "b2", "method": "resources/list"},
        ],
        headers={**headers, "Accept": "text/event-stream"},
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: message" in r_sse.text
    assert '"gateway": "aegismesh-v7"' in r_sse.text
    assert "db://reports/summary" in r_sse.text

    # 4. Timeout boundary enforcement
    r_to = client.post(
        "/api/v1/mcp/streamable",
        json={"jsonrpc": "2.0", "id": "to1", "method": "ping"},
        headers={**headers, "X-Aegis-Timeout-Ms": "0"},
    )
    assert r_to.status_code == 200
    assert r_to.json()["error"]["code"] == -32006

    # 5. Transport health check
    th = client.get(f"/api/v1/mcp/transport-health?organization_id={org_id}", headers=headers)
    assert th.status_code == 200
    assert th.json()["manifests_verified"] >= 4
