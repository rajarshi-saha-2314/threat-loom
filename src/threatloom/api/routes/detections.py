"""Run detection from the API with the registry's production models (admins only).

The models are loaded from MLflow (`models:/<name>@production`) on first use and kept in
memory; `POST /detections/reload` picks up a newly promoted version without a restart.
"""

from datetime import datetime, timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, model_validator

from threatloom.agents.detection.scoring import DetectionModels
from threatloom.api.deps import Admin, Viewer
from threatloom.jobs.detect import run_detection

router = APIRouter(tags=["detections"])
MAX_RANGE = timedelta(days=31)


async def get_models(request: Request, reload: bool = False) -> DetectionModels:
    state = request.app.state
    if reload or getattr(state, "detection_models", None) is None:
        try:
            state.detection_models = state.detection_models_loader()
        except Exception as exc:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE, f"Could not load production models: {exc}"
            ) from exc
    models: DetectionModels = state.detection_models
    return models


class ModelInfo(BaseModel):
    name: str
    version: str
    threshold: float


@router.get("/models", response_model=list[ModelInfo])
async def production_models(request: Request, _: Viewer) -> list[ModelInfo]:
    models = await get_models(request)
    return [
        ModelInfo(name=d.name, version=d.version, threshold=round(d.threshold, 6))
        for d in (models.isoforest, models.xgboost)
    ]


@router.post("/detections/reload", response_model=list[ModelInfo])
async def reload_models(request: Request, _: Admin) -> list[ModelInfo]:
    await get_models(request, reload=True)
    return await production_models(request, _)


class DetectionRequest(BaseModel):
    since: datetime
    until: datetime

    @model_validator(mode="after")
    def _bounded(self) -> "DetectionRequest":
        if not self.since < self.until <= self.since + MAX_RANGE:
            raise ValueError("until must be after since, and at most 31 days later")
        return self


@router.post("/detections/run")
async def run(body: DetectionRequest, request: Request, _: Admin) -> dict[str, Any]:
    models = await get_models(request)
    stats = await run_detection(request.app.state.sessionmaker, models, body.since, body.until)
    return stats.__dict__
