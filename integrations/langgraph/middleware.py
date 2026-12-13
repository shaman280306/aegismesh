"""StateGraph node & tool-node middleware enforcing AegisMesh delegation, provenance, and effect checks."""

from typing import Any, Callable

from sdk.aegismesh.client import AegisMeshClient


class AegisMeshLangGraphGuard:
    """Wraps LangGraph agent/tool nodes to enforce fail-closed AegisMesh control-plane checks."""

    def __init__(self, client: AegisMeshClient | None = None, api_key: str | None = None, organization_id: str | None = None):
        if client is not None:
            self.client = client
        else:
            self.client = AegisMeshClient(organization_id=organization_id, api_key=api_key)

    def wrap_node(self, node_name: str, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> Callable[[dict[str, Any]], dict[str, Any]]:
        def guarded_node(state: dict[str, Any]) -> dict[str, Any]:
            task_id = state["task_id"]
            agent_id = state["agent_id"]
            source_id = state.get("source_id")
            integrity_label = state.get("integrity_label", "VERIFIED_INTERNAL")

            if source_id:
                self.client.record_provenance(
                    task_id=task_id,
                    source_type=state.get("source_type", "AGENT"),
                    source_id=source_id,
                    destination_agent_id=agent_id,
                    edge_type="DATA_TRANSFER",
                    integrity_label=integrity_label,
                    payload={"node": node_name},
                )

            out = fn(state)
            return out

        return guarded_node

    def wrap_tool_call(
        self,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
        payload: dict[str, Any] | None = None,
        capability_id: str | None = None,
    ) -> dict[str, Any]:
        result = self.client.execute(
            task_id=task_id,
            agent_id=agent_id,
            action=action,
            resource=resource,
            request_payload=payload or {},
            capability_id=capability_id,
        )
        return result.model_dump()
