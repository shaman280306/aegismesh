"""Security alert listing and triage endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.alerts.service import AlertService
from app.core.authz import CurrentActor, assert_org_access, get_current_actor, require_role
from app.database.session import get_db

router = APIRouter(prefix="/alerts", tags=["alerts"])


class UpdateAlertRequest(BaseModel):
    organization_id: str
    status: str


def _serialize_alert(a: Any) -> dict[str, Any]:
    return {
        "id": a.id,
        "organization_id": a.organization_id,
        "task_id": a.task_id,
        "event_id": a.event_id,
        "severity": a.severity,
        "classification": a.classification,
        "description": a.description,
        "ml_anomaly_score": a.ml_anomaly_score,
        "status": a.status,
        "created_at": a.created_at.isoformat(),
    }


@router.get("")
def list_alerts(
    organization_id: str = Query(...),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    actor: CurrentActor = Depends(get_current_actor),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    assert_org_access(actor, organization_id)
    return [_serialize_alert(a) for a in AlertService.list_alerts(db, organization_id, severity=severity, status=status)]


@router.patch("/{alert_id}")
def update_alert(
    alert_id: str,
    body: UpdateAlertRequest,
    actor: CurrentActor = Depends(require_role("OWNER", "ADMIN", "RESEARCHER")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    assert_org_access(actor, body.organization_id)
    return _serialize_alert(AlertService.update_alert_status(db, body.organization_id, alert_id, body.status))
