"""CPU-first behavioral ML anomaly detection endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.analytics.service import BehavioralAnomalyService
from app.database.session import get_db

router = APIRouter(prefix="/analytics", tags=["analytics"])


class TrainBaselineRequest(BaseModel):
    organization_id: str


@router.post("/train-baseline")
def train_baseline(body: TrainBaselineRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    return BehavioralAnomalyService.train_and_evaluate(db, body.organization_id)


@router.get("/anomalies")
def get_anomalies(organization_id: str = Query(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    return BehavioralAnomalyService.get_anomalies(db, organization_id)
