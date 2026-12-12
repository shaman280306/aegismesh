"""Task creation, principal ownership verification, and status lifecycle."""

from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError, TenantIsolationError
from app.database.models import Membership, Task, User


class TaskService:
    @staticmethod
    def create_task(
        db: Session,
        organization_id: str,
        owner_user_id: str,
        title: str,
        purpose: str,
    ) -> Task:
        user = db.query(User).filter(User.id == owner_user_id).first()
        if not user:
            raise ResourceNotFoundError(f"Owner user {owner_user_id} not found")
        membership = (
            db.query(Membership)
            .filter(Membership.user_id == owner_user_id, Membership.organization_id == organization_id)
            .first()
        )
        if not membership:
            raise TenantIsolationError("Task owner user does not belong to target organization")

        task = Task(
            organization_id=organization_id,
            owner_user_id=owner_user_id,
            title=title,
            purpose=purpose,
            status="OPEN",
        )
        db.add(task)
        db.commit()
        db.refresh(task)
        return task

    @staticmethod
    def get_task(db: Session, organization_id: str, task_id: str) -> Task:
        task = db.query(Task).filter(Task.id == task_id).first()
        if not task:
            raise ResourceNotFoundError(f"Task {task_id} not found")
        if task.organization_id != organization_id:
            raise TenantIsolationError("Cross-tenant access to task denied")
        return task

    @staticmethod
    def list_tasks(db: Session, organization_id: str) -> list[Task]:
        return (
            db.query(Task)
            .filter(Task.organization_id == organization_id)
            .order_by(Task.created_at.desc())
            .all()
        )

    @classmethod
    def update_status(cls, db: Session, organization_id: str, task_id: str, status: str) -> Task:
        task = cls.get_task(db, organization_id, task_id)
        task.status = status
        db.commit()
        db.refresh(task)
        return task
