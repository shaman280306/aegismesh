"""Local JSON-RPC 2.0 MCP client proxy enforcing AegisMesh headers and descriptor integrity."""

from typing import Any
import httpx


class AegisMeshMcpProxy:
    """Forwards MCP tools/list and tools/call JSON-RPC 2.0 envelopes through AegisMesh Control Plane."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000/api/v1",
        organization_id: str | None = None,
        http_client: httpx.Client | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.organization_id = organization_id
        self._client = http_client or httpx.Client(base_url=self.base_url, timeout=15.0)

    def list_tools(
        self,
        organization_id: str | None = None,
        verify_tools: list[dict[str, Any]] | None = None,
        rpc_id: int | str = 1,
    ) -> dict[str, Any]:
        org = organization_id or self.organization_id
        params: dict[str, Any] = {}
        if verify_tools is not None:
            params["verify_tools"] = verify_tools
        resp = self._client.post(
            "/mcp/rpc",
            headers={"X-Aegis-Organization-Id": org or ""},
            json={"jsonrpc": "2.0", "id": rpc_id, "method": "tools/list", "params": params},
        )
        resp.raise_for_status()
        return resp.json()

    def call_tool(
        self,
        agent_id: str,
        task_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        capability_token: str | None = None,
        organization_id: str | None = None,
        live_descriptor: dict[str, Any] | None = None,
        rpc_id: int | str = 2,
    ) -> dict[str, Any]:
        org = organization_id or self.organization_id
        headers = {
            "X-Aegis-Organization-Id": org or "",
            "X-Aegis-Agent-Id": agent_id,
            "X-Aegis-Task-Id": task_id,
        }
        if capability_token:
            headers["X-Aegis-Capability-Token"] = capability_token

        params: dict[str, Any] = {"name": tool_name, "arguments": arguments}
        if live_descriptor is not None:
            params["live_descriptor"] = live_descriptor

        resp = self._client.post(
            "/mcp/rpc",
            headers=headers,
            json={"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": params},
        )
        resp.raise_for_status()
        return resp.json()
