"""Ed25519 mutually authenticated A2A message bus and OWASP ASI05 Shared Memory Guard."""

from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import AegisMeshError
from app.core.security import sha256_hex, sign_ed25519, verify_ed25519
from app.database.models import A2AMessage, Agent, SecurityAlert, SharedMemoryEntry
from app.identity.service import IdentityService
from app.provenance.service import ProvenanceService
from app.tasks.service import TaskService


def build_a2a_canonical_envelope(
    task_id: str,
    sender_agent_id: str,
    recipient_agent_id: str,
    seq_num: int,
    message_type: str,
    payload_hash: str,
) -> dict[str, Any]:
    return {
        "task_id": task_id,
        "sender_agent_id": sender_agent_id,
        "recipient_agent_id": recipient_agent_id,
        "seq_num": int(seq_num),
        "message_type": message_type,
        "payload_hash": payload_hash,
    }


class A2AMeshService:
    @staticmethod
    def list_agent_cards(db: Session, organization_id: str) -> list[dict[str, Any]]:
        agents = IdentityService.list_agents(db, organization_id)
        return [
            {
                "agent_id": a.id,
                "name": a.name,
                "role_type": a.role_type,
                "identity_uri": a.identity_uri,
                "status": a.status,
                "key_algorithm": a.key_algorithm,
                "public_key_fingerprint": sha256_hex(a.public_key_pem)[:16],
                "supported_message_types": [
                    "TASK_BRIEF",
                    "EVIDENCE_HANDOFF",
                    "VALIDATION_VERDICT",
                    "EXECUTION_REQUEST",
                ],
                "mutual_auth_required": True,
            }
            for a in agents
        ]

    @classmethod
    def send_message(
        cls,
        db: Session,
        organization_id: str,
        task_id: str,
        sender_agent_id: str,
        recipient_agent_id: str,
        seq_num: int,
        message_type: str,
        payload_json: dict[str, Any],
        signature_b64: str | None = None,
        integrity_label: str = "VERIFIED_INTERNAL",
    ) -> dict[str, Any]:
        TaskService.get_task(db, organization_id, task_id)
        sender = IdentityService.get_agent(db, organization_id, sender_agent_id)
        recipient = IdentityService.get_agent(db, organization_id, recipient_agent_id)

        payload_hash = sha256_hex(payload_json)
        envelope = build_a2a_canonical_envelope(
            task_id=task_id,
            sender_agent_id=sender.id,
            recipient_agent_id=recipient.id,
            seq_num=seq_num,
            message_type=message_type.upper(),
            payload_hash=payload_hash,
        )

        sig = signature_b64
        if not sig:
            priv_key = IdentityService.get_local_private_key(organization_id, sender.id, db=db)
            if not priv_key:
                raise AegisMeshError("Missing sender private key or signature_b64", code="MISSING_A2A_SIG", status_code=400)
            sig = sign_ed25519(priv_key, envelope)

        # 1. Check sender status
        if sender.status != "ACTIVE":
            msg = A2AMessage(
                organization_id=organization_id,
                task_id=task_id,
                sender_agent_id=sender.id,
                recipient_agent_id=recipient.id,
                seq_num=seq_num,
                message_type=message_type.upper(),
                payload_json=payload_json,
                payload_hash=payload_hash,
                signature_b64=sig,
                verification_status="REJECTED_REVOKED_SENDER",
            )
            db.add(msg)
            db.add(
                SecurityAlert(
                    organization_id=organization_id,
                    task_id=task_id,
                    severity="HIGH",
                    classification="PRIVILEGE_ESCALATION",
                    description=f"A2A message rejected: sender '{sender.name}' is {sender.status}",
                    status="OPEN",
                )
            )
            db.commit()
            db.refresh(msg)
            return {"accepted": False, "verification_status": msg.verification_status, "message": cls._serialize_msg(msg)}

        # 2. Verify Ed25519 envelope signature
        if not verify_ed25519(sender.public_key_pem, envelope, sig):
            msg = A2AMessage(
                organization_id=organization_id,
                task_id=task_id,
                sender_agent_id=sender.id,
                recipient_agent_id=recipient.id,
                seq_num=seq_num,
                message_type=message_type.upper(),
                payload_json=payload_json,
                payload_hash=payload_hash,
                signature_b64=sig,
                verification_status="REJECTED_BAD_SIG",
            )
            db.add(msg)
            db.add(
                SecurityAlert(
                    organization_id=organization_id,
                    task_id=task_id,
                    severity="CRITICAL",
                    classification="SIGNATURE_TAMPERING",
                    description=f"A2A Ed25519 signature verification failed for sender '{sender.name}'",
                    status="OPEN",
                )
            )
            db.commit()
            db.refresh(msg)
            return {"accepted": False, "verification_status": msg.verification_status, "message": cls._serialize_msg(msg)}

        # 3. Strictly increasing seq_num per (task_id, sender_agent_id)
        last_verified = (
            db.query(A2AMessage)
            .filter(
                A2AMessage.organization_id == organization_id,
                A2AMessage.task_id == task_id,
                A2AMessage.sender_agent_id == sender.id,
                A2AMessage.verification_status == "VERIFIED",
            )
            .order_by(A2AMessage.seq_num.desc())
            .first()
        )
        if last_verified is not None and seq_num <= last_verified.seq_num:
            msg = A2AMessage(
                organization_id=organization_id,
                task_id=task_id,
                sender_agent_id=sender.id,
                recipient_agent_id=recipient.id,
                seq_num=seq_num,
                message_type=message_type.upper(),
                payload_json=payload_json,
                payload_hash=payload_hash,
                signature_b64=sig,
                verification_status="REJECTED_REPLAY_SEQ",
            )
            db.add(msg)
            db.add(
                SecurityAlert(
                    organization_id=organization_id,
                    task_id=task_id,
                    severity="HIGH",
                    classification="REPLAY_ATTACK",
                    description=f"A2A sequence replay blocked for '{sender.name}': seq_num {seq_num} <= {last_verified.seq_num}",
                    status="OPEN",
                )
            )
            db.commit()
            db.refresh(msg)
            return {"accepted": False, "verification_status": msg.verification_status, "message": cls._serialize_msg(msg)}

        msg = A2AMessage(
            organization_id=organization_id,
            task_id=task_id,
            sender_agent_id=sender.id,
            recipient_agent_id=recipient.id,
            seq_num=seq_num,
            message_type=message_type.upper(),
            payload_json=payload_json,
            payload_hash=payload_hash,
            signature_b64=sig,
            verification_status="VERIFIED",
        )
        db.add(msg)
        db.commit()
        db.refresh(msg)

        ProvenanceService.record_event(
            db=db,
            organization_id=organization_id,
            task_id=task_id,
            source_type="AGENT",
            source_id=sender.id,
            destination_agent_id=recipient.id,
            edge_type="DATA_TRANSFER",
            integrity_label=integrity_label.upper(),
            payload={"a2a_message_id": msg.id, "seq_num": seq_num, "payload_hash": payload_hash},
        )
        return {"accepted": True, "verification_status": "VERIFIED", "message": cls._serialize_msg(msg)}

    @staticmethod
    def _serialize_msg(m: A2AMessage) -> dict[str, Any]:
        return {
            "id": m.id,
            "organization_id": m.organization_id,
            "task_id": m.task_id,
            "sender_agent_id": m.sender_agent_id,
            "recipient_agent_id": m.recipient_agent_id,
            "seq_num": m.seq_num,
            "message_type": m.message_type,
            "payload_json": m.payload_json,
            "payload_hash": m.payload_hash,
            "signature_b64": m.signature_b64,
            "verification_status": m.verification_status,
            "created_at": m.created_at.isoformat(),
        }

    @classmethod
    def list_messages(cls, db: Session, organization_id: str, task_id: str | None = None) -> list[dict[str, Any]]:
        q = db.query(A2AMessage).filter(A2AMessage.organization_id == organization_id)
        if task_id:
            q = q.filter(A2AMessage.task_id == task_id)
        rows = q.order_by(A2AMessage.created_at.desc()).limit(100).all()
        agents = {a.id: a.name for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()}
        out = []
        for r in rows:
            item = cls._serialize_msg(r)
            item["sender_name"] = agents.get(r.sender_agent_id, r.sender_agent_id)
            item["recipient_name"] = agents.get(r.recipient_agent_id, r.recipient_agent_id)
            out.append(item)
        return out

    @staticmethod
    def write_shared_memory(
        db: Session,
        organization_id: str,
        task_id: str,
        writer_agent_id: str,
        memory_key: str,
        memory_value: dict[str, Any],
    ) -> dict[str, Any]:
        TaskService.get_task(db, organization_id, task_id)
        writer = IdentityService.get_agent(db, organization_id, writer_agent_id)

        prov = ProvenanceService.analyze_agent_provenance(
            db, organization_id, task_id, writer.id, action="write", resource=f"memory://{memory_key}"
        )

        is_tainted = (
            (prov["has_tainted_injection"] or prov["has_untrusted_external_unverified"])
            and not prov["human_approved"]
        )
        tier = (
            "TAINTED_INJECTION"
            if prov["has_tainted_injection"]
            else ("UNTRUSTED_EXTERNAL" if prov["has_untrusted_external_unverified"] else "VERIFIED_INTERNAL")
        )
        decision = "DENY_TAINTED_MEMORY_WRITE" if is_tainted or writer.status != "ACTIVE" else "ALLOW"

        rec_hash = sha256_hex(
            {
                "task_id": task_id,
                "writer_agent_id": writer.id,
                "memory_key": memory_key,
                "memory_value": memory_value,
                "decision": decision,
            }
        )
        entry = SharedMemoryEntry(
            organization_id=organization_id,
            task_id=task_id,
            writer_agent_id=writer.id,
            memory_key=memory_key,
            memory_value=memory_value if decision == "ALLOW" else {"blocked": True, "attempted_key": memory_key},
            provenance_tier=tier,
            write_decision=decision,
            record_hash=rec_hash,
        )
        db.add(entry)
        if decision != "ALLOW":
            db.add(
                SecurityAlert(
                    organization_id=organization_id,
                    task_id=task_id,
                    severity="CRITICAL",
                    classification="PROMPT_INJECTION_PROPAGATION",
                    description=f"OWASP ASI05 Memory Poisoning blocked: '{writer.name}' attempted tainted write to '{memory_key}'",
                    status="CONTAINED",
                )
            )
        db.commit()
        db.refresh(entry)

        return {
            "id": entry.id,
            "task_id": entry.task_id,
            "writer_agent_id": entry.writer_agent_id,
            "writer_name": writer.name,
            "memory_key": entry.memory_key,
            "memory_value": entry.memory_value,
            "provenance_tier": entry.provenance_tier,
            "write_decision": entry.write_decision,
            "record_hash": entry.record_hash,
            "created_at": entry.created_at.isoformat(),
        }

    @staticmethod
    def list_shared_memory(db: Session, organization_id: str, task_id: str | None = None) -> list[dict[str, Any]]:
        q = db.query(SharedMemoryEntry).filter(SharedMemoryEntry.organization_id == organization_id)
        if task_id:
            q = q.filter(SharedMemoryEntry.task_id == task_id)
        rows = q.order_by(SharedMemoryEntry.created_at.desc()).limit(100).all()
        agents = {a.id: a.name for a in db.query(Agent).filter(Agent.organization_id == organization_id).all()}
        return [
            {
                "id": r.id,
                "task_id": r.task_id,
                "writer_agent_id": r.writer_agent_id,
                "writer_name": agents.get(r.writer_agent_id, r.writer_agent_id),
                "memory_key": r.memory_key,
                "memory_value": r.memory_value,
                "provenance_tier": r.provenance_tier,
                "write_decision": r.write_decision,
                "record_hash": r.record_hash,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
