"""Genuine MCP stdio JSON-RPC 2.0 server backed by AegisMesh zero-trust controls.

Usage:
  python -m integrations.mcp.stdio_server --org-id <ORG_ID> [--db-url sqlite:///...]

Communicates over newline-delimited JSON-RPC 2.0 on stdin/stdout (zero mock responses:
all `tools/list` and `tools/call` operations execute against McpSecurityService).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BACKEND_DIR = _REPO_ROOT / "backend"
for _p in (str(_BACKEND_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def serve_stdio(
    *,
    organization_id: str,
    default_agent_id: str | None = None,
    default_task_id: str | None = None,
    default_capability_id: str | None = None,
    db_url: str | None = None,
    stdin=None,
    stdout=None,
) -> int:
    if db_url:
        os.environ["DATABASE_URL"] = db_url

    from app.core.config import get_settings
    from app.database.base import Base
    from app.database.session import get_engine, get_session_factory, reset_engine
    from app.mcp.service import McpSecurityService
    from app.mcp.transport import McpTransportHandler

    get_settings.cache_clear()
    reset_engine()
    import app.database.models  # noqa: F401

    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    SessionLocal = get_session_factory()

    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout

    db = SessionLocal()
    try:
        McpSecurityService.bootstrap_default_manifests(db, organization_id)
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            params = payload.get("params", {}) if isinstance(payload, dict) else {}
            aegis_meta = params.get("_aegis", {}) if isinstance(params, dict) else {}
            resp = McpTransportHandler.handle_message(
                db=db,
                payload=payload,
                organization_id=aegis_meta.get("organization_id") or organization_id,
                agent_id=aegis_meta.get("agent_id") or default_agent_id,
                task_id=aegis_meta.get("task_id") or default_task_id,
                capability_id=aegis_meta.get("capability_id") or default_capability_id,
            )
            if resp is not None:
                out_stream.write(json.dumps(resp) + "\n")
                out_stream.flush()
    finally:
        db.close()
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisMesh MCP stdio JSON-RPC 2.0 server")
    parser.add_argument("--org-id", required=True)
    parser.add_argument("--agent-id", default=None)
    parser.add_argument("--task-id", default=None)
    parser.add_argument("--capability-id", default=None)
    parser.add_argument("--db-url", default=None)
    args = parser.parse_args()
    raise SystemExit(
        serve_stdio(
            organization_id=args.org_id,
            default_agent_id=args.agent_id,
            default_task_id=args.task_id,
            default_capability_id=args.capability_id,
            db_url=args.db_url,
        )
    )


if __name__ == "__main__":
    main()
