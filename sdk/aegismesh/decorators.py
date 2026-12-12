"""Ergonomic Python decorators for guarded tools and delegated agents."""

from functools import wraps
from typing import Any, Callable

from sdk.aegismesh.client import AegisMeshClient


class GuardedExecutionBlockedError(PermissionError):
    """Raised when AegisMesh Control Plane denies a decorated tool call."""


def guarded_tool(client: AegisMeshClient, action: str, resource_arg: str = "resource"):
    """Decorator enforcing AegisMesh authorization before executing a tool function."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, task_id: str, agent_id: str, capability_id: str | None = None, **kwargs: Any) -> Any:
            resource = kwargs.get(resource_arg)
            if not resource:
                raise ValueError(f"guarded_tool requires '{resource_arg}' keyword argument")
            decision = client.authorize(
                task_id=task_id,
                agent_id=agent_id,
                action=action,
                resource=resource,
                capability_id=capability_id,
            )
            if decision.decision != "ALLOW":
                raise GuardedExecutionBlockedError(f"[{decision.reason_code}] {decision.reason_detail}")
            return func(*args, task_id=task_id, agent_id=agent_id, **kwargs)

        return wrapper

    return decorator


def delegated_agent(client: AegisMeshClient, role_type: str):
    """Decorator attaching provenance lineage tracking to an agent step function."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(
            *args: Any,
            task_id: str,
            agent_id: str,
            source_agent_id: str | None = None,
            integrity_label: str = "VERIFIED_INTERNAL",
            **kwargs: Any,
        ) -> Any:
            if source_agent_id:
                client.record_provenance(
                    task_id=task_id,
                    source_type="AGENT",
                    source_id=source_agent_id,
                    destination_agent_id=agent_id,
                    edge_type="DATA_TRANSFER",
                    integrity_label=integrity_label,
                    payload={"role": role_type},
                )
            return func(*args, task_id=task_id, agent_id=agent_id, **kwargs)

        return wrapper

    return decorator
