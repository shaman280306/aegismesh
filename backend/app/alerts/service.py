"""Security alert listing and triage management."""

from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError, TenantIsolationError
from app.database.models import SecurityAlert


class AlertService:
    @staticmethod
    def list_alerts(
        db: Session,
        organization_id: str,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[SecurityAlert]:
        query = db.query(SecurityAlert).filter(SecurityAlert.organization_id == organization_id)
        if severity:
            query = query.filter(SecurityAlert.severity == severity.upper())
        if status:
            query = query.filter(SecurityAlert.status == status.upper())
        return query.order_by(SecurityAlert.created_at.desc()).all()

    @staticmethod
    def update_alert_status(
        db: Session,
        organization_id: str,
        alert_id: str,
        status: str,
    ) -> SecurityAlert:
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
        if not alert:
            raise ResourceNotFoundError(f"SecurityAlert {alert_id} not found")
        if alert.organization_id != organization_id:
            raise TenantIsolationError("Cross-tenant access to alert denied")
        alert.status = status.upper()
        db.commit()
        db.refresh(alert)
        return alert
