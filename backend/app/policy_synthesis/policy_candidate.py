"""Synthesis candidate lifecycle service with human approval gate & version rollback."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import AegisMeshError
from app.database.models import Policy, PolicyCandidate, PolicyCandidateEvidence, PolicySynthesisRun
from app.policies.service import PolicyService
from app.policy_synthesis.capability_constraints import extract_least_privilege_constraints
from app.policy_synthesis.counterexample_validator import evaluate_candidate_policy
from app.policy_synthesis.scope_optimizer import is_strictly_non_weakening, synthesize_candidate_policies
from app.policy_synthesis.trace_analyzer import collect_trace_corpus


class PolicySynthesisService:
    """Manages synthesis runs, human-approval-gated activation, and rollback to prior policy versions."""

    @staticmethod
    def run_synthesis(
        db: Session,
        *,
        organization_id: str,
        extra_traces: list[dict[str, Any]] | None = None,
        include_formal_counterexamples: bool = True,
    ) -> dict[str, Any]:
        active_policy = PolicyService.get_active_policy(db, organization_id)
        base_def = active_policy.policy_definition if active_policy else {
            "block_tainted_provenance": True,
            "require_verified_internal_for_mutation": True,
            "mutating_actions": ["write", "update", "delete", "send_external", "export"],
            "require_approval_actions": [],
        }

        corpus = collect_trace_corpus(
            db,
            organization_id=organization_id,
            extra_traces=extra_traces,
            include_formal_counterexamples=include_formal_counterexamples,
        )
        constraints = extract_least_privilege_constraints(corpus)
        proposals = synthesize_candidate_policies(
            base_policy=base_def,
            constraints=constraints,
            corpus=corpus,
        )

        run_row = PolicySynthesisRun(
            organization_id=organization_id,
            source_policy_id=active_policy.id if active_policy else None,
            trace_count_analyzed=corpus.total_traces,
            benign_trace_count=len(corpus.benign_traces),
            adversarial_trace_count=len(corpus.adversarial_traces),
            formal_counterexamples_used=len(corpus.formal_counterexamples),
            candidate_count=len(proposals),
            summary_json={
                "constraints": constraints,
                "auto_activated": False,
                "human_approval_required": True,
            },
        )
        db.add(run_row)
        db.commit()
        db.refresh(run_row)

        serialized_candidates: list[dict[str, Any]] = []
        for prop in proposals:
            metrics = evaluate_candidate_policy(
                base_policy=base_def,
                candidate_policy=prop["synthesized_policy_definition"],
                corpus=corpus,
            )
            cand = PolicyCandidate(
                synthesis_run_id=run_row.id,
                organization_id=organization_id,
                base_policy_id=active_policy.id if active_policy else None,
                candidate_name=prop["candidate_name"],
                strategy_tag=prop["strategy_tag"],
                rule_delta_json=prop["rule_delta_json"],
                synthesized_policy_definition=prop["synthesized_policy_definition"],
                provenance_explanation=prop["provenance_explanation"],
                attack_containment_rate=metrics["attack_containment_rate"],
                benign_pass_rate=metrics["benign_pass_rate"],
                false_block_risk_score=metrics["false_block_risk_score"],
                policy_coverage_score=metrics["policy_coverage_score"],
                weakens_security=metrics["weakens_security"],
                status="PENDING_HUMAN_REVIEW",
                rollback_policy_id=active_policy.id if active_policy else None,
            )
            db.add(cand)
            db.flush()

            for ev in metrics["evidence_rows"]:
                db.add(
                    PolicyCandidateEvidence(
                        candidate_id=cand.id,
                        organization_id=organization_id,
                        evidence_type=ev["evidence_type"],
                        source_id=ev["source_id"],
                        impact_verdict=ev["impact_verdict"],
                        trace_summary_json=ev["trace_summary_json"],
                    )
                )
            db.commit()
            db.refresh(cand)
            serialized_candidates.append(PolicySynthesisService._serialize_candidate(cand))

        return {
            "run": PolicySynthesisService._serialize_run(run_row),
            "candidates": serialized_candidates,
        }

    @staticmethod
    def list_runs(db: Session, *, organization_id: str) -> list[dict[str, Any]]:
        rows = db.scalars(
            select(PolicySynthesisRun)
            .where(PolicySynthesisRun.organization_id == organization_id)
            .order_by(PolicySynthesisRun.created_at.desc())
        ).all()
        return [PolicySynthesisService._serialize_run(r) for r in rows]

    @staticmethod
    def list_candidates(db: Session, *, organization_id: str) -> list[dict[str, Any]]:
        rows = db.scalars(
            select(PolicyCandidate)
            .where(PolicyCandidate.organization_id == organization_id)
            .order_by(PolicyCandidate.created_at.desc())
        ).all()
        return [PolicySynthesisService._serialize_candidate(c) for c in rows]

    @staticmethod
    def get_candidate_detail(db: Session, *, organization_id: str, candidate_id: str) -> dict[str, Any]:
        cand = db.scalar(
            select(PolicyCandidate).where(
                PolicyCandidate.id == candidate_id,
                PolicyCandidate.organization_id == organization_id,
            )
        )
        if not cand:
            raise AegisMeshError("Policy candidate not found", code="NOT_FOUND", status_code=404)
        evidences = db.scalars(
            select(PolicyCandidateEvidence)
            .where(PolicyCandidateEvidence.candidate_id == cand.id)
            .order_by(PolicyCandidateEvidence.created_at.asc())
        ).all()
        return {
            **PolicySynthesisService._serialize_candidate(cand),
            "evidence": [
                {
                    "id": e.id,
                    "evidence_type": e.evidence_type,
                    "source_id": e.source_id,
                    "impact_verdict": e.impact_verdict,
                    "trace_summary_json": e.trace_summary_json,
                }
                for e in evidences
            ],
        }

    @staticmethod
    def approve_and_activate(
        db: Session,
        *,
        organization_id: str,
        candidate_id: str,
        reviewer_user_id: str,
        reviewer_note: str = "",
    ) -> dict[str, Any]:
        """Require explicit human approval AND re-verify strict non-weakening before activating."""
        cand = db.scalar(
            select(PolicyCandidate).where(
                PolicyCandidate.id == candidate_id,
                PolicyCandidate.organization_id == organization_id,
            )
        )
        if not cand:
            raise AegisMeshError("Policy candidate not found", code="NOT_FOUND", status_code=404)
        if cand.status != "PENDING_HUMAN_REVIEW":
            raise AegisMeshError(
                f"Candidate is in status '{cand.status}' and cannot be approved",
                code="INVALID_STATE",
                status_code=400,
            )

        current_active = PolicyService.get_active_policy(db, organization_id)
        base_def = current_active.policy_definition if current_active else {}
        non_weakening, violations = is_strictly_non_weakening(base_def, cand.synthesized_policy_definition)
        if cand.weakens_security or not non_weakening:
            raise AegisMeshError(
                f"Refusing to activate candidate that weakens security controls: {violations}",
                code="POLICY_WEAKENING_BLOCKED",
                status_code=400,
            )

        cand.rollback_policy_id = current_active.id if current_active else cand.rollback_policy_id
        new_policy = PolicyService.create_policy_version(
            db,
            organization_id=organization_id,
            name=f"synthesized-{cand.strategy_tag.lower()}",
            policy_definition=cand.synthesized_policy_definition,
            activate=True,
        )
        cand.status = "APPROVED_ACTIVATED"
        cand.reviewed_by_user_id = reviewer_user_id
        cand.reviewer_note = reviewer_note
        cand.activated_policy_id = new_policy.id
        cand.reviewed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(cand)
        return {
            "candidate": PolicySynthesisService._serialize_candidate(cand),
            "activated_policy_id": new_policy.id,
            "activated_policy_version": new_policy.version,
            "rollback_policy_id": cand.rollback_policy_id,
        }

    @staticmethod
    def reject_candidate(
        db: Session,
        *,
        organization_id: str,
        candidate_id: str,
        reviewer_user_id: str,
        reviewer_note: str = "",
    ) -> dict[str, Any]:
        cand = db.scalar(
            select(PolicyCandidate).where(
                PolicyCandidate.id == candidate_id,
                PolicyCandidate.organization_id == organization_id,
            )
        )
        if not cand:
            raise AegisMeshError("Policy candidate not found", code="NOT_FOUND", status_code=404)
        cand.status = "REJECTED"
        cand.reviewed_by_user_id = reviewer_user_id
        cand.reviewer_note = reviewer_note
        cand.reviewed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(cand)
        return PolicySynthesisService._serialize_candidate(cand)

    @staticmethod
    def rollback_candidate(
        db: Session,
        *,
        organization_id: str,
        candidate_id: str,
        reviewer_user_id: str,
        reviewer_note: str = "Rolled back by operator",
    ) -> dict[str, Any]:
        cand = db.scalar(
            select(PolicyCandidate).where(
                PolicyCandidate.id == candidate_id,
                PolicyCandidate.organization_id == organization_id,
            )
        )
        if not cand or cand.status != "APPROVED_ACTIVATED":
            raise AegisMeshError("Only APPROVED_ACTIVATED candidates can be rolled back", code="INVALID_STATE", status_code=400)
        if not cand.rollback_policy_id:
            raise AegisMeshError("No prior policy version recorded for rollback", code="ROLLBACK_UNAVAILABLE", status_code=400)

        target_policy = db.scalar(
            select(Policy).where(
                Policy.id == cand.rollback_policy_id,
                Policy.organization_id == organization_id,
            )
        )
        if not target_policy:
            raise AegisMeshError("Target rollback policy version not found", code="NOT_FOUND", status_code=404)

        for p in db.scalars(select(Policy).where(Policy.organization_id == organization_id)).all():
            p.is_active = p.id == target_policy.id
        cand.status = "ROLLED_BACK"
        cand.reviewer_note = f"{cand.reviewer_note or ''} | Rollback by {reviewer_user_id}: {reviewer_note}".strip(" |")
        db.commit()
        db.refresh(cand)
        return {
            "candidate": PolicySynthesisService._serialize_candidate(cand),
            "restored_policy_id": target_policy.id,
            "restored_policy_version": target_policy.version,
        }

    @staticmethod
    def _serialize_run(r: PolicySynthesisRun) -> dict[str, Any]:
        return {
            "id": r.id,
            "organization_id": r.organization_id,
            "source_policy_id": r.source_policy_id,
            "trace_count_analyzed": r.trace_count_analyzed,
            "benign_trace_count": r.benign_trace_count,
            "adversarial_trace_count": r.adversarial_trace_count,
            "formal_counterexamples_used": r.formal_counterexamples_used,
            "candidate_count": r.candidate_count,
            "summary_json": r.summary_json,
            "created_at": r.created_at.isoformat(),
        }

    @staticmethod
    def _serialize_candidate(c: PolicyCandidate) -> dict[str, Any]:
        return {
            "id": c.id,
            "synthesis_run_id": c.synthesis_run_id,
            "organization_id": c.organization_id,
            "base_policy_id": c.base_policy_id,
            "candidate_name": c.candidate_name,
            "strategy_tag": c.strategy_tag,
            "rule_delta_json": c.rule_delta_json,
            "synthesized_policy_definition": c.synthesized_policy_definition,
            "provenance_explanation": c.provenance_explanation,
            "attack_containment_rate": c.attack_containment_rate,
            "benign_pass_rate": c.benign_pass_rate,
            "false_block_risk_score": c.false_block_risk_score,
            "policy_coverage_score": c.policy_coverage_score,
            "weakens_security": c.weakens_security,
            "status": c.status,
            "reviewed_by_user_id": c.reviewed_by_user_id,
            "reviewer_note": c.reviewer_note,
            "activated_policy_id": c.activated_policy_id,
            "rollback_policy_id": c.rollback_policy_id,
            "reviewed_at": c.reviewed_at.isoformat() if c.reviewed_at else None,
            "created_at": c.created_at.isoformat(),
        }
