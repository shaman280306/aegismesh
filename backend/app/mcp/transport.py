"""Real MCP Transport Handler supporting Streamable HTTP/SSE and stdio JSON-RPC 2.0.

Implements MCP protocol lifecycle methods (`initialize`, `notifications/initialized`,
`ping`, `tools/list`, `tools/call`, `resources/list`), strict schema validation,
request-correlation replay protection, timeout enforcement, and batch dispatching.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from typing import Any

from sqlalchemy.orm import Session

from app.mcp.service import McpSecurityService

SUPPORTED_PROTOCOL_VERSION = "2025-03-26"


class McpCorrelationGuard:
    """Thread-safe bounded replay cache for MCP request correlation IDs."""

    def __init__(self, max_entries: int = 4096) -> None:
        self._lock = threading.Lock()
        self._seen: set[str] = set()
        self._order: deque[str] = deque()
        self._max = max_entries

    def check_and_record(self, correlation_key: str) -> bool:
        """Return True if fresh, False if already consumed (replay detected)."""
        with self._lock:
            if correlation_key in self._seen:
                return False
            if len(self._order) >= self._max:
                evicted = self._order.popleft()
                self._seen.discard(evicted)
            self._seen.add(correlation_key)
            self._order.append(correlation_key)
            return True

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()
            self._order.clear()


_CORRELATION_GUARD = McpCorrelationGuard()


def get_correlation_guard() -> McpCorrelationGuard:
    return _CORRELATION_GUARD


class McpTransportHandler:
    """Dispatcher for both MCP stdio subprocess transport and Streamable HTTP/SSE."""

    @staticmethod
    def handle_message(
        db: Session,
        *,
        payload: Any,
        organization_id: str,
        agent_id: str | None = None,
        task_id: str | None = None,
        capability_id: str | None = None,
        request_correlation_id: str | None = None,
        timeout_ms: int = 10000,
    ) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Handle a single JSON-RPC 2.0 message or batch array fail-closed."""
        started = time.perf_counter()

        if isinstance(payload, list):
            if not payload:
                return {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid JSON-RPC batch: empty array"},
                }
            responses = []
            for item in payload:
                res = McpTransportHandler._handle_single(
                    db=db,
                    msg=item,
                    organization_id=organization_id,
                    agent_id=agent_id,
                    task_id=task_id,
                    capability_id=capability_id,
                    request_correlation_id=None,
                    started_perf=started,
                    timeout_ms=timeout_ms,
                )
                if res is not None:
                    responses.append(res)
            return responses or None

        return McpTransportHandler._handle_single(
            db=db,
            msg=payload,
            organization_id=organization_id,
            agent_id=agent_id,
            task_id=task_id,
            capability_id=capability_id,
            request_correlation_id=request_correlation_id,
            started_perf=started,
            timeout_ms=timeout_ms,
        )

    @staticmethod
    def _handle_single(
        *,
        db: Session,
        msg: Any,
        organization_id: str,
        agent_id: str | None,
        task_id: str | None,
        capability_id: str | None,
        request_correlation_id: str | None,
        started_perf: float,
        timeout_ms: int,
    ) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 envelope"},
            }

        req_id = msg.get("id")
        method = str(msg.get("method", ""))
        params = msg.get("params")
        if params is not None and not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        params = params or {}

        # Timeout check prior to dispatch
        elapsed_ms = (time.perf_counter() - started_perf) * 1000.0
        if timeout_ms <= 0 or elapsed_ms > timeout_ms:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32006, "message": f"MCP transport timeout exceeded ({timeout_ms}ms)"},
            }

        # Replay correlation protection on explicit correlation IDs
        corr_id = request_correlation_id or (params.get("_meta") or {}).get("request_id")
        if corr_id:
            scoped_corr = f"{organization_id}:{corr_id}"
            if not _CORRELATION_GUARD.check_and_record(scoped_corr):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32005,
                        "message": "Replay correlation ID detected",
                        "data": {"correlation_id": corr_id, "reason_code": "DENY_MCP_REPLAY_CORRELATION"},
                    },
                }

        # Notifications without id return None per JSON-RPC 2.0
        if method == "notifications/initialized":
            return None if req_id is None else {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "initialize":
            client_info = params.get("clientInfo", {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "aegismesh-mcp-security-gateway",
                        "version": "7.0.0",
                    },
                    "aegisSecurity": {
                        "descriptorIntegritySha256": True,
                        "capabilityAttenuation": True,
                        "compositionalMonitor": True,
                        "clientSeen": client_info.get("name", "unknown"),
                    },
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "ok", "gateway": "aegismesh-v7"}}

        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {
                            "uri": "db://reports/summary",
                            "name": "Q4 Vendor Summary Store",
                            "mimeType": "application/json",
                            "aegisTrustTier": "VERIFIED_INTERNAL",
                        },
                        {
                            "uri": "docs://public/vendor_q4_analysis",
                            "name": "Vendor Analysis Source Corpus",
                            "mimeType": "text/plain",
                            "aegisTrustTier": "UNTRUSTED_EXTERNAL",
                        },
                    ]
                },
            }

        # Delegate tools/list & tools/call directly to McpSecurityService (enforces drift + DEAG authz + effect hash!)
        return McpSecurityService.handle_jsonrpc(
            db=db,
            rpc_body=msg,
            organization_id=organization_id,
            agent_id=agent_id,
            task_id=task_id,
            capability_id=capability_id,
        )

    @staticmethod
    def new_session_id() -> str:
        return f"amcp_{uuid.uuid4().hex}"
