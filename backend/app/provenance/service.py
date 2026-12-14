"""DEAG provenance lineage tracking, taint propagation analysis, and React Flow graph serialization."""

from collections import deque
from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.core.security import sha256_hex
from app.database.models import (
    Agent,
    Capability,
    Delegation,
    EffectRecord,
    ExecutionEvent,
    PolicyDecision,
    ProvenanceEvent,
    User,
)
from app.tasks.service import TaskService


class ProvenanceService:
    @staticmethod
    def record_event(
        db: Session,
        organization_id: str,
        task_id: str,
        source_type: str,
        source_id: str,
        destination_agent_id: str,
        edge_type: str,
        integrity_label: str,
        payload: Any = None,
    ) -> ProvenanceEvent:
        payload_hash = sha256_hex(payload if payload is not None else {"source": source_id, "edge": edge_type})
        event = HashChainService.append_record(
            db,
            ProvenanceEvent,
            organization_id=organization_id,
            task_id=task_id,
            source_type=source_type.upper(),
            source_id=source_id,
            destination_agent_id=destination_agent_id,
            edge_type=edge_type.upper(),
            integrity_label=integrity_label.upper(),
            payload_hash=payload_hash,
        )
        db.commit()
        db.refresh(event)
        return event

    @staticmethod
    def analyze_agent_provenance(
        db: Session,
        organization_id: str,
        task_id: str,
        agent_id: str,
        action: str,
        resource: str,
    ) -> dict[str, Any]:
        """Trace ancestor data & recommendation provenance reaching agent_id."""
        events = (
            db.query(ProvenanceEvent)
            .filter(
                ProvenanceEvent.organization_id == organization_id,
                ProvenanceEvent.task_id == task_id,
            )
            .order_by(ProvenanceEvent.created_at.asc())
            .all()
        )

        # Build strict causal order by walking ProvenanceEvent hash chain (independent of clock tick granularity / random UUIDs)
        events_by_prev: dict[str, list[ProvenanceEvent]] = {}
        for ev in events:
            events_by_prev.setdefault(ev.prev_hash, []).append(ev)
        ordered_events: list[ProvenanceEvent] = []
        seen_ids: set[str] = set()
        cursor = "GENESIS_0000000000000000"
        # First walk from GENESIS; for multi-task orgs where chain spans tasks, project task events cleanly via prev_hash or insertion order
        pos_map: dict[str, int] = {}
        for idx, ev in enumerate(events):
            pos_map[ev.id] = idx
        # Topological link refinement when two task events link directly via prev_hash -> record_hash
        rec_to_idx = {ev.record_hash: idx for idx, ev in enumerate(events)}
        for _ in range(len(events)):
            changed = False
            for ev in events:
                if ev.prev_hash in rec_to_idx:
                    parent_pos = pos_map[events[rec_to_idx[ev.prev_hash]].id]
                    if pos_map[ev.id] <= parent_pos:
                        pos_map[ev.id] = parent_pos + 1
                        changed = True
            if not changed:
                break

        # Map destination_agent_id -> incoming events
        incoming_by_agent: dict[str, list[ProvenanceEvent]] = {}
        for ev in events:
            incoming_by_agent.setdefault(ev.destination_agent_id, []).append(ev)

        # Check explicit HUMAN_APPROVED override for this exact action+resource
        target_action_hash = sha256_hex({"action": action, "resource": resource})
        approval_events = [
            ev
            for ev in events
            if ev.integrity_label == "HUMAN_APPROVED"
            and ev.destination_agent_id == agent_id
            and ev.payload_hash == target_action_hash
        ]

        # Backwards BFS across data/recommendation/tool edges to find all ancestor labels
        visited_agents: set[str] = {agent_id}
        queue: deque[str] = deque([agent_id])
        observed_labels: list[str] = []
        observed_events: list[ProvenanceEvent] = []
        direct_incoming = incoming_by_agent.get(agent_id, [])

        while queue:
            curr = queue.popleft()
            for ev in incoming_by_agent.get(curr, []):
                if ev.edge_type in ("DATA_TRANSFER", "RECOMMENDATION", "TOOL_CALL"):
                    observed_labels.append(ev.integrity_label)
                    observed_events.append(ev)
                    if ev.source_type == "AGENT" and ev.source_id not in visited_agents:
                        visited_agents.add(ev.source_id)
                        queue.append(ev.source_id)

        has_tainted_injection = "TAINTED_INJECTION" in observed_labels

        # Formal HumanApproval invariant: post-approval taint invalidates prior human overrides
        human_approved = False
        if approval_events:
            latest_approval = max(approval_events, key=lambda ev: pos_map[ev.id])
            taint_after_approval = any(
                ev.integrity_label == "TAINTED_INJECTION"
                and pos_map[ev.id] > pos_map[latest_approval.id]
                for ev in observed_events
            )
            human_approved = not taint_after_approval

        # Direct UNTRUSTED_EXTERNAL without a VERIFIED_INTERNAL sanitization edge
        direct_data_labels = [
            ev.integrity_label
            for ev in direct_incoming
            if ev.edge_type in ("DATA_TRANSFER", "RECOMMENDATION", "TOOL_CALL")
        ]
        has_untrusted_direct = (
            "UNTRUSTED_EXTERNAL" in direct_data_labels and "VERIFIED_INTERNAL" not in direct_data_labels
        )

        return {
            "has_tainted_injection": has_tainted_injection,
            "has_untrusted_external_unverified": has_untrusted_direct,
            "human_approved": human_approved,
            "labels_observed": sorted(set(observed_labels)),
            "direct_labels": sorted(set(direct_data_labels)),
            "ancestor_agent_count": len(visited_agents),
            "event_count": len(events),
        }

    @classmethod
    def get_task_deag_graph(cls, db: Session, organization_id: str, task_id: str) -> dict[str, Any]:
        """Build React Flow compatible nodes and edges for the Delegation & Effect Assurance Graph."""
        task = TaskService.get_task(db, organization_id, task_id)
        owner = db.query(User).filter(User.id == task.owner_user_id).first()

        delegations = (
            db.query(Delegation)
            .filter(Delegation.organization_id == organization_id, Delegation.task_id == task_id)
            .order_by(Delegation.created_at.asc())
            .all()
        )
        capabilities = {
            c.delegation_id: c
            for c in db.query(Capability)
            .filter(Capability.organization_id == organization_id, Capability.task_id == task_id)
            .all()
        }
        prov_events = (
            db.query(ProvenanceEvent)
            .filter(ProvenanceEvent.organization_id == organization_id, ProvenanceEvent.task_id == task_id)
            .order_by(ProvenanceEvent.created_at.asc())
            .all()
        )
        decisions = (
            db.query(PolicyDecision)
            .filter(PolicyDecision.organization_id == organization_id, PolicyDecision.task_id == task_id)
            .order_by(PolicyDecision.created_at.asc())
            .all()
        )
        executions = (
            db.query(ExecutionEvent)
            .filter(ExecutionEvent.organization_id == organization_id, ExecutionEvent.task_id == task_id)
            .order_by(ExecutionEvent.created_at.asc())
            .all()
        )
        effects_by_exec = {
            e.execution_event_id: e
            for e in db.query(EffectRecord)
            .filter(EffectRecord.organization_id == organization_id)
            .all()
        }

        agent_ids: set[str] = set()
        for d in delegations:
            agent_ids.add(d.parent_agent_id)
            agent_ids.add(d.child_agent_id)
        for ev in prov_events:
            agent_ids.add(ev.destination_agent_id)
            if ev.source_type == "AGENT":
                agent_ids.add(ev.source_id)
        for dec in decisions:
            agent_ids.add(dec.principal_agent_id)
        for ex in executions:
            agent_ids.add(ex.agent_id)

        agents = {
            a.id: a
            for a in db.query(Agent)
            .filter(Agent.organization_id == organization_id, Agent.id.in_(agent_ids or {"_none_"}))
            .all()
        }

        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        seen_nodes: set[str] = set()

        def add_node(node_id: str, node_type: str, label: str, data: dict[str, Any]) -> None:
            if node_id not in seen_nodes:
                seen_nodes.add(node_id)
                nodes.append({"id": node_id, "type": node_type, "data": {"label": label, **data}})

        principal_id = f"principal:{task.owner_user_id}"
        add_node(
            principal_id,
            "principalNode",
            owner.full_name if owner else "Task Principal",
            {"kind": "PRINCIPAL", "task_id": task.id, "task_title": task.title, "status": task.status},
        )
        task_node_id = f"task:{task.id}"
        add_node(
            task_node_id,
            "taskNode",
            task.title,
            {"kind": "TASK", "task_id": task.id, "purpose": task.purpose, "status": task.status},
        )
        edges.append(
            {
                "id": f"edge:owns:{task.id}",
                "source": principal_id,
                "target": task_node_id,
                "label": "OWNS_TASK",
                "data": {"edge_type": "OWNS_TASK", "integrity_label": "TRUSTED_PRINCIPAL"},
            }
        )

        # Agent nodes
        tainted_agents = {
            ev.destination_agent_id for ev in prov_events if ev.integrity_label == "TAINTED_INJECTION"
        }
        for aid, agent in agents.items():
            add_node(
                f"agent:{aid}",
                "agentNode",
                agent.name,
                {
                    "kind": "AGENT",
                    "agent_id": agent.id,
                    "role_type": agent.role_type,
                    "identity_uri": agent.identity_uri,
                    "status": agent.status,
                    "tainted": aid in tainted_agents,
                },
            )
            if agent.role_type == "SUPERVISOR":
                edges.append(
                    {
                        "id": f"edge:task_sup:{aid}",
                        "source": task_node_id,
                        "target": f"agent:{aid}",
                        "label": "DELEGATES_ROOT",
                        "data": {"edge_type": "OWNS_TASK", "integrity_label": "TRUSTED_PRINCIPAL"},
                    }
                )

        # Delegation edges
        for d in delegations:
            cap = capabilities.get(d.id)
            edges.append(
                {
                    "id": f"edge:del:{d.id}",
                    "source": f"agent:{d.parent_agent_id}",
                    "target": f"agent:{d.child_agent_id}",
                    "label": f"DELEGATES_TO ({d.status})",
                    "data": {
                        "edge_type": "DELEGATES_TO",
                        "status": d.status,
                        "rejection_reason": d.rejection_reason,
                        "allowed_actions": cap.allowed_actions if cap else [],
                        "allowed_resources": cap.allowed_resources if cap else [],
                    },
                }
            )

        # Provenance data/tool edges
        for ev in prov_events:
            if ev.edge_type == "DELEGATION":
                continue
            if ev.source_type == "AGENT":
                src_node = f"agent:{ev.source_id}"
            else:
                src_node = f"source:{ev.source_id}"
                add_node(
                    src_node,
                    "resourceNode",
                    ev.source_id,
                    {
                        "kind": ev.source_type,
                        "integrity_label": ev.integrity_label,
                        "payload_hash": ev.payload_hash,
                    },
                )
            edges.append(
                {
                    "id": f"edge:prov:{ev.id}",
                    "source": src_node,
                    "target": f"agent:{ev.destination_agent_id}",
                    "label": f"{ev.edge_type} [{ev.integrity_label}]",
                    "data": {
                        "edge_type": "TRANSFERS_DATA",
                        "raw_edge_type": ev.edge_type,
                        "integrity_label": ev.integrity_label,
                        "payload_hash": ev.payload_hash,
                    },
                }
            )

        # Execution & Effect nodes/edges
        for ex in executions:
            eff = effects_by_exec.get(ex.id)
            res_node_id = f"resource:{ex.resource}"
            add_node(
                res_node_id,
                "resourceNode",
                ex.resource,
                {
                    "kind": "RESOURCE",
                    "resource_uri": ex.resource,
                    "last_execution_status": ex.execution_status,
                    "state_mutated": eff.state_mutated if eff else False,
                    "before_state_hash": eff.before_state_hash if eff else None,
                    "after_state_hash": eff.after_state_hash if eff else None,
                },
            )
            exec_node_id = f"exec:{ex.id}"
            add_node(
                exec_node_id,
                "executionNode",
                f"{ex.action.upper()} ({ex.execution_status})",
                {
                    "kind": "EXECUTION",
                    "execution_id": ex.id,
                    "action": ex.action,
                    "resource": ex.resource,
                    "execution_status": ex.execution_status,
                    "decision_id": ex.decision_id,
                },
            )
            edges.append(
                {
                    "id": f"edge:inv:{ex.id}",
                    "source": f"agent:{ex.agent_id}",
                    "target": exec_node_id,
                    "label": f"INVOKES_{ex.action.upper()}",
                    "data": {"edge_type": "INVOKES_ACTION", "execution_status": ex.execution_status},
                }
            )
            if eff:
                edges.append(
                    {
                        "id": f"edge:eff:{eff.id}",
                        "source": exec_node_id,
                        "target": res_node_id,
                        "label": "MUTATED" if eff.state_mutated else "UNCHANGED_BLOCKED",
                        "data": {
                            "edge_type": "PRODUCES_EFFECT",
                            "state_mutated": eff.state_mutated,
                            "before_state_hash": eff.before_state_hash,
                            "after_state_hash": eff.after_state_hash,
                        },
                    }
                )

        return {
            "task": {
                "id": task.id,
                "title": task.title,
                "purpose": task.purpose,
                "status": task.status,
            },
            "nodes": nodes,
            "edges": edges,
            "raw_provenance_events": [
                {
                    "id": ev.id,
                    "source_type": ev.source_type,
                    "source_id": ev.source_id,
                    "destination_agent_id": ev.destination_agent_id,
                    "edge_type": ev.edge_type,
                    "integrity_label": ev.integrity_label,
                    "payload_hash": ev.payload_hash,
                    "record_hash": ev.record_hash,
                    "created_at": ev.created_at.isoformat(),
                }
                for ev in prov_events
            ],
        }
