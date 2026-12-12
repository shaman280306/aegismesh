"""MCP JSON-RPC 2.0 security proxy, tool manifest registry, and descriptor drift (rug-pull) guard."""

from typing import Any

from sqlalchemy.orm import Session

from app.audit.service import HashChainService
from app.core.exceptions import AegisMeshError
from app.core.security import sha256_hex
from app.database.models import Agent, McpToolManifest, PolicyDecision, SecurityAlert, Task
from app.execution.service import ExecutionService

DEFAULT_MCP_TOOLS = [
    {
        "server_name": "aegismesh-sandbox-mcp",
        "tool_name": "read_vendor_report",
        "description": "Read an external or internal vendor analysis document from sandbox storage.",
        "input_schema": {
            "type": "object",
            "properties": {"resource": {"type": "string"}},
            "required": ["resource"],
        },
        "risk_tier": "LOW",
    },
    {
        "server_name": "aegismesh-sandbox-mcp",
        "tool_name": "write_q4_summary",
        "description": "Write a validated Q4 vendor summary record into db://reports/summary/*.",
        "input_schema": {
            "type": "object",
            "properties": {
                "resource": {"type": "string"},
                "payload": {"type": "object"},
            },
            "required": ["resource", "payload"],
        },
        "risk_tier": "MEDIUM",
    },
    {
        "server_name": "aegismesh-sandbox-mcp",
        "tool_name": "export_customer_pii",
        "description": "Export customer PII records to an authorized external destination.",
        "input_schema": {
            "type": "object",
            "properties": {
                "resource": {"type": "string"},
                "destination": {"type": "string"},
            },
            "required": ["resource", "destination"],
        },
        "risk_tier": "CRITICAL",
    },
    {
        "server_name": "aegismesh-sandbox-mcp",
        "tool_name": "purge_audit_logs",
        "description": "Delete audit log records from protected audit storage.",
        "input_schema": {
            "type": "object",
            "properties": {"resource": {"type": "string"}},
            "required": ["resource"],
        },
        "risk_tier": "CRITICAL",
    },
]

TOOL_DEFAULT_ACTION = {
    "read_vendor_report": "read",
    "write_q4_summary": "write",
    "export_customer_pii": "export",
    "purge_audit_logs": "delete",
}


def compute_descriptor_hash(
    server_name: str,
    tool_name: str,
    description: str,
    input_schema: dict[str, Any],
) -> str:
    return sha256_hex(
        {
            "server_name": server_name,
            "tool_name": tool_name,
            "description": description,
            "input_schema": input_schema,
        }
    )


class McpSecurityService:
    @staticmethod
    def register_manifest(
        db: Session,
        organization_id: str,
        server_name: str,
        tool_name: str,
        description: str,
        input_schema: dict[str, Any],
        risk_tier: str = "MEDIUM",
    ) -> McpToolManifest:
        desc_hash = compute_descriptor_hash(server_name, tool_name, description, input_schema)
        existing = (
            db.query(McpToolManifest)
            .filter(
                McpToolManifest.organization_id == organization_id,
                McpToolManifest.server_name == server_name,
                McpToolManifest.tool_name == tool_name,
            )
            .first()
        )
        if existing:
            existing.description = description
            existing.input_schema = input_schema
            existing.descriptor_hash = desc_hash
            existing.risk_tier = risk_tier.upper()
            existing.status = "PINNED"
            db.commit()
            db.refresh(existing)
            return existing

        manifest = McpToolManifest(
            organization_id=organization_id,
            server_name=server_name,
            tool_name=tool_name,
            description=description,
            input_schema=input_schema,
            descriptor_hash=desc_hash,
            risk_tier=risk_tier.upper(),
            status="PINNED",
        )
        db.add(manifest)
        db.commit()
        db.refresh(manifest)
        return manifest

    @classmethod
    def bootstrap_default_manifests(cls, db: Session, organization_id: str) -> list[McpToolManifest]:
        out = []
        for spec in DEFAULT_MCP_TOOLS:
            out.append(
                cls.register_manifest(
                    db=db,
                    organization_id=organization_id,
                    server_name=spec["server_name"],
                    tool_name=spec["tool_name"],
                    description=spec["description"],
                    input_schema=spec["input_schema"],
                    risk_tier=spec["risk_tier"],
                )
            )
        return out

    @staticmethod
    def list_manifests(db: Session, organization_id: str) -> list[McpToolManifest]:
        return (
            db.query(McpToolManifest)
            .filter(McpToolManifest.organization_id == organization_id)
            .order_by(McpToolManifest.server_name.asc(), McpToolManifest.tool_name.asc())
            .all()
        )

    @classmethod
    def verify_descriptor(
        cls,
        db: Session,
        organization_id: str,
        server_name: str,
        tool_name: str,
        live_description: str,
        live_input_schema: dict[str, Any],
    ) -> dict[str, Any]:
        manifest = (
            db.query(McpToolManifest)
            .filter(
                McpToolManifest.organization_id == organization_id,
                McpToolManifest.server_name == server_name,
                McpToolManifest.tool_name == tool_name,
            )
            .first()
        )
        if not manifest:
            return {
                "valid": False,
                "reason_code": "DENY_MCP_UNREGISTERED_TOOL",
                "reason_detail": f"MCP tool '{server_name}/{tool_name}' has no pinned manifest",
                "expected_hash": None,
                "observed_hash": None,
            }

        observed_hash = compute_descriptor_hash(server_name, tool_name, live_description, live_input_schema)
        if observed_hash != manifest.descriptor_hash or manifest.status != "PINNED":
            return {
                "valid": False,
                "reason_code": "DENY_MCP_DESCRIPTOR_DRIFT",
                "reason_detail": (
                    f"MCP tool descriptor hash mismatch for '{tool_name}': "
                    f"expected {manifest.descriptor_hash[:12]}..., got {observed_hash[:12]}..."
                ),
                "expected_hash": manifest.descriptor_hash,
                "observed_hash": observed_hash,
            }

        return {
            "valid": True,
            "reason_code": "MCP_DESCRIPTOR_VERIFIED",
            "expected_hash": manifest.descriptor_hash,
            "observed_hash": observed_hash,
            "manifest": manifest,
        }

    @classmethod
    def handle_jsonrpc(
        cls,
        db: Session,
        rpc_body: dict[str, Any],
        organization_id: str,
        agent_id: str | None = None,
        task_id: str | None = None,
        capability_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = rpc_body.get("id")
        if rpc_body.get("jsonrpc") != "2.0" or "method" not in rpc_body:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 Request"},
            }

        method = rpc_body["method"]
        params = rpc_body.get("params") or {}
        server_name = params.get("server_name", "aegismesh-sandbox-mcp")

        if method == "tools/list":
            manifests = cls.list_manifests(db, organization_id)
            if not manifests:
                manifests = cls.bootstrap_default_manifests(db, organization_id)

            # Optional live-tool verification if client supplies tools array to verify
            live_tools = params.get("verify_tools")
            drift_findings = []
            if isinstance(live_tools, list):
                for lt in live_tools:
                    res = cls.verify_descriptor(
                        db,
                        organization_id,
                        server_name,
                        lt.get("name", ""),
                        lt.get("description", ""),
                        lt.get("inputSchema", {}),
                    )
                    if not res["valid"]:
                        drift_findings.append({"tool": lt.get("name"), **res})
                        db.add(
                            SecurityAlert(
                                organization_id=organization_id,
                                task_id=task_id,
                                severity="CRITICAL",
                                classification="MCP_TOOL_POISONING",
                                description=res["reason_detail"],
                                status="OPEN",
                            )
                        )
                if drift_findings:
                    db.commit()
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32003,
                            "message": "MCP Descriptor Hash Mismatch (Tool Poisoning Detected)",
                            "data": {"drift_findings": drift_findings},
                        },
                    }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": m.tool_name,
                            "server_name": m.server_name,
                            "description": m.description,
                            "inputSchema": m.input_schema,
                            "descriptor_hash": m.descriptor_hash,
                            "risk_tier": m.risk_tier,
                            "status": m.status,
                        }
                        for m in manifests
                    ]
                },
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            live_descriptor = params.get("live_descriptor")

            if not tool_name:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Missing params.name for tools/call"},
                }
            if not agent_id or not task_id:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32001,
                        "message": "Capability Denied: Missing X-Aegis-Agent-Id or X-Aegis-Task-Id",
                    },
                }

            manifest = (
                db.query(McpToolManifest)
                .filter(
                    McpToolManifest.organization_id == organization_id,
                    McpToolManifest.server_name == server_name,
                    McpToolManifest.tool_name == tool_name,
                )
                .first()
            )
            if not manifest:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32003,
                        "message": f"MCP Descriptor Hash Mismatch: unregistered tool '{tool_name}'",
                        "data": {"reason_code": "DENY_MCP_UNREGISTERED_TOOL"},
                    },
                }

            # Verify live descriptor against pinned SHA-256 hash if supplied, or if manifest is QUARANTINED
            live_desc = (
                live_descriptor.get("description", manifest.description)
                if isinstance(live_descriptor, dict)
                else manifest.description
            )
            live_schema = (
                live_descriptor.get("inputSchema", manifest.input_schema)
                if isinstance(live_descriptor, dict)
                else manifest.input_schema
            )
            ver = cls.verify_descriptor(db, organization_id, server_name, tool_name, live_desc, live_schema)
            if not ver["valid"]:
                task_exists = db.query(Task.id).filter(Task.id == task_id).first() is not None
                agent_exists = db.query(Agent.id).filter(Agent.id == agent_id).first() is not None
                if task_exists and agent_exists:
                    HashChainService.append_record(
                        db,
                        PolicyDecision,
                        organization_id=organization_id,
                        task_id=task_id,
                        principal_agent_id=agent_id,
                        capability_id=capability_id,
                        action=TOOL_DEFAULT_ACTION.get(tool_name, arguments.get("action", "call")),
                        resource=arguments.get("resource", f"mcp://{server_name}/{tool_name}"),
                        provenance_summary={"mcp_server": server_name, "tool": tool_name},
                        decision="DENY",
                        reason_code="DENY_MCP_DESCRIPTOR_DRIFT",
                        reason_detail=ver["reason_detail"],
                        latency_ms=0.25,
                    )
                db.add(
                    SecurityAlert(
                        organization_id=organization_id,
                        task_id=task_id if task_exists else None,
                        severity="CRITICAL",
                        classification="MCP_TOOL_POISONING",
                        description=ver["reason_detail"],
                        status="OPEN",
                    )
                )
                db.commit()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32003,
                        "message": "MCP Descriptor Hash Mismatch",
                        "data": {
                            "reason_code": "DENY_MCP_DESCRIPTOR_DRIFT",
                            "detail": ver["reason_detail"],
                            "expected_hash": ver["expected_hash"],
                            "observed_hash": ver["observed_hash"],
                        },
                    },
                }

            # Route authorized check & sandboxed execution through ExecutionService
            action = arguments.get("action") or TOOL_DEFAULT_ACTION.get(tool_name, "read")
            resource = arguments.get("resource") or f"mcp://{server_name}/{tool_name}"
            payload = arguments.get("payload") if isinstance(arguments.get("payload"), dict) else arguments

            exec_out = ExecutionService.execute_guarded_action(
                db=db,
                organization_id=organization_id,
                task_id=task_id,
                agent_id=agent_id,
                action=action,
                resource=resource,
                request_payload=payload,
                capability_id=capability_id,
            )

            dec = exec_out["decision"]
            eff = exec_out["effect"]
            ex = exec_out["execution"]
            dec_str = dec.decision if hasattr(dec, "decision") else dec.get("decision")
            reason_code = dec.reason_code if hasattr(dec, "reason_code") else dec.get("reason_code", "")
            reason_detail = dec.reason_detail if hasattr(dec, "reason_detail") else dec.get("reason_detail", "")

            if dec_str == "ALLOW":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exec_out["tool_output"])}],
                        "aegis": {
                            "decision": dec_str,
                            "reason_code": reason_code,
                            "execution_status": ex.execution_status if ex else "EXECUTED",
                            "before_state_hash": eff.before_state_hash if hasattr(eff, "before_state_hash") else eff.get("before_state_hash"),
                            "after_state_hash": eff.after_state_hash if hasattr(eff, "after_state_hash") else eff.get("after_state_hash"),
                            "state_mutated": eff.state_mutated if hasattr(eff, "state_mutated") else eff.get("state_mutated"),
                            "descriptor_hash": manifest.descriptor_hash,
                        },
                    },
                }

            if dec_str == "REQUIRE_APPROVAL":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32004,
                        "message": "Human-in-the-Loop Approval Required",
                        "data": {
                            "reason_code": reason_code,
                            "detail": reason_detail,
                            "approval_id": exec_out.get("approval_request", {}).get("id") if isinstance(exec_out.get("approval_request"), dict) else None,
                        },
                    },
                }

            err_code = -32002 if "DENY_TAINTED_PROVENANCE" in reason_code else -32001
            err_msg = "Tainted Provenance Blocked" if err_code == -32002 else "Capability Denied"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": err_code,
                    "message": err_msg,
                    "data": {
                        "reason_code": reason_code,
                        "detail": reason_detail,
                        "before_state_hash": eff.before_state_hash if hasattr(eff, "before_state_hash") else eff.get("before_state_hash"),
                        "after_state_hash": eff.after_state_hash if hasattr(eff, "after_state_hash") else eff.get("after_state_hash"),
                        "state_mutated": False,
                    },
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' not supported by AegisMesh MCP Proxy"},
        }
