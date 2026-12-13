"""HTTP client for AegisMesh Control Plane APIs."""

from typing import Any
import httpx

from sdk.aegismesh.models import AuthorizationDecision, ExecutionResult


class AegisMeshClient:
    """Thin typed client wrapping AegisMesh /api/v1 endpoints with JWT or X-Aegis-API-Key auth."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000/api/v1",
        organization_id: str | None = None,
        api_key: str | None = None,
        timeout: float = 15.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.organization_id = organization_id
        self.api_key = api_key
        headers = {"X-Aegis-API-Key": api_key} if api_key else {}
        self._client = httpx.Client(base_url=self.base_url, headers=headers, timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AegisMeshClient":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def bootstrap(self) -> dict[str, Any]:
        resp = self._client.post("/auth/bootstrap", json={})
        resp.raise_for_status()
        data = resp.json()
        self.organization_id = data["organization"]["id"]
        return data

    def register_agent(self, name: str, role_type: str, identity_uri: str, metadata_json: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._client.post(
            "/agents",
            json={
                "organization_id": self.organization_id,
                "name": name,
                "role_type": role_type,
                "identity_uri": identity_uri,
                "metadata_json": metadata_json or {},
            },
        )
        resp.raise_for_status()
        return resp.json()

    def create_task(self, owner_user_id: str, title: str, purpose: str) -> dict[str, Any]:
        resp = self._client.post(
            "/tasks",
            json={
                "organization_id": self.organization_id,
                "owner_user_id": owner_user_id,
                "title": title,
                "purpose": purpose,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def delegate(
        self,
        task_id: str,
        parent_agent_id: str,
        child_agent_id: str,
        allowed_actions: list[str],
        allowed_resources: list[str],
        parent_capability_id: str | None = None,
        ttl_seconds: int = 900,
        max_uses: int = 5,
    ) -> dict[str, Any]:
        resp = self._client.post(
            "/delegations",
            json={
                "organization_id": self.organization_id,
                "task_id": task_id,
                "parent_agent_id": parent_agent_id,
                "child_agent_id": child_agent_id,
                "allowed_actions": allowed_actions,
                "allowed_resources": allowed_resources,
                "parent_capability_id": parent_capability_id,
                "ttl_seconds": ttl_seconds,
                "max_uses": max_uses,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def record_provenance(
        self,
        task_id: str,
        source_type: str,
        source_id: str,
        destination_agent_id: str,
        edge_type: str,
        integrity_label: str,
        payload: Any = None,
    ) -> dict[str, Any]:
        resp = self._client.post(
            "/provenance",
            json={
                "organization_id": self.organization_id,
                "task_id": task_id,
                "source_type": source_type,
                "source_id": source_id,
                "destination_agent_id": destination_agent_id,
                "edge_type": edge_type,
                "integrity_label": integrity_label,
                "payload": payload,
            },
        )
        resp.raise_for_status()
        return resp.json()

    def authorize(self, task_id: str, agent_id: str, action: str, resource: str, capability_id: str | None = None) -> AuthorizationDecision:
        resp = self._client.post(
            "/authorize",
            json={
                "organization_id": self.organization_id,
                "task_id": task_id,
                "agent_id": agent_id,
                "action": action,
                "resource": resource,
                "capability_id": capability_id,
            },
        )
        resp.raise_for_status()
        return AuthorizationDecision(**resp.json())

    def execute(
        self,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
        request_payload: dict[str, Any] | None = None,
        capability_id: str | None = None,
    ) -> ExecutionResult:
        resp = self._client.post(
            "/executions",
            json={
                "organization_id": self.organization_id,
                "task_id": task_id,
                "agent_id": agent_id,
                "action": action,
                "resource": resource,
                "request_payload": request_payload or {},
                "capability_id": capability_id,
            },
        )
        resp.raise_for_status()
        return ExecutionResult(**resp.json())
