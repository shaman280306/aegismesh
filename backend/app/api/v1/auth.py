"""Auth and local demo workspace bootstrap endpoints."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.organizations.service import OrganizationService

router = APIRouter(prefix="/auth", tags=["auth"])


class BootstrapRequest(BaseModel):
    org_name: str = "AegisMesh Research Lab"
    org_slug: str = "aegismesh-demo"
    user_email: str = "researcher@aegismesh.local"
    user_name: str = "Principal Security Researcher"


@router.post("/bootstrap")
def bootstrap_demo(body: BootstrapRequest | None = None, db: Session = Depends(get_db)) -> dict:
    req = body or BootstrapRequest()
    return OrganizationService.bootstrap_demo_workspace(
        db=db,
        org_name=req.org_name,
        org_slug=req.org_slug,
        user_email=req.user_email,
        user_name=req.user_name,
    )
