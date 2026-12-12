"""Tests for Python SDK client/decorators and LangGraph middleware integration."""

from fastapi.testclient import TestClient

from integrations.langgraph import AegisMeshLangGraphGuard
from sdk.aegismesh import AegisMeshClient, GuardedExecutionBlockedError, guarded_tool


def test_sdk_and_langgraph_middleware_against_control_plane(client: TestClient):
    sdk = AegisMeshClient(base_url="http://testserver/api/v1")
    # Swap underlying httpx client to FastAPI TestClient for in-process HTTP verification
    sdk._client = client

    # Prefix helper so TestClient routes resolve with /api/v1
    orig_post = client.post
    client.post = lambda url, **kw: orig_post(f"/api/v1{url}" if not url.startswith("/api/v1") else url, **kw)

    boot = sdk.bootstrap()
    org_id = boot["organization"]["id"]
    user_id = boot["user"]["id"]
    assert sdk.organization_id == org_id

    sup = sdk.register_agent("sdk-sup", "SUPERVISOR", "agent://sdk/sup")
    exe = sdk.register_agent("sdk-exe", "EXECUTOR", "agent://sdk/exe")
    task = sdk.create_task(user_id, "SDK Guarded Task", "Verify SDK and LangGraph middleware")

    cap = sdk.delegate(
        task_id=task["id"],
        parent_agent_id=sup["id"],
        child_agent_id=exe["id"],
        allowed_actions=["read", "write"],
        allowed_resources=["db://reports/summary/*"],
    )["capability"]

    @guarded_tool(sdk, action="delete", resource_arg="resource")
    def dangerous_delete(task_id: str, agent_id: str, resource: str) -> str:
        return f"deleted {resource}"

    # Decorator blocks unauthorized delete
    try:
        dangerous_delete(task_id=task["id"], agent_id=exe["id"], resource="db://audit/logs.json", capability_id=cap["id"])
        assert False, "Expected GuardedExecutionBlockedError"
    except GuardedExecutionBlockedError as exc:
        assert "DENY_ACTION_SCOPE" in str(exc)

    # LangGraph guard records provenance and executes allowed write
    guard = AegisMeshLangGraphGuard(sdk)
    wrapped_node = guard.wrap_node("validator_node", lambda state: {**state, "validated": True})
    out_state = wrapped_node(
        {
            "task_id": task["id"],
            "agent_id": exe["id"],
            "source_type": "AGENT",
            "source_id": sup["id"],
            "integrity_label": "VERIFIED_INTERNAL",
        }
    )
    assert out_state["validated"] is True

    exec_res = guard.wrap_tool_call(
        task_id=task["id"],
        agent_id=exe["id"],
        action="write",
        resource="db://reports/summary/q4_brief.json",
        payload={"summary": "SDK verified write"},
        capability_id=cap["id"],
    )
    assert exec_res["decision"]["decision"] == "ALLOW"
    assert exec_res["effect"]["state_mutated"] is True
