"""AI Threat Reasoning & Explanation Routes."""

from fastapi import APIRouter
from app.models.schemas import ExplainRequest, ExplainResponse
from app.services.gemini_service import gemini_service

router = APIRouter(prefix="/ai", tags=["AI Reasoning"])


@router.post("/explain", response_model=ExplainResponse)
async def explain_anomalous_incident(payload: ExplainRequest):
    """Directly generates a structured natural-language incident brief for an anomaly.
    
    If Gemini API is unavailable or unconfigured, deterministically returns a structured local fallback.
    """
    result = await gemini_service.explain_incident(
        user_id=payload.user_id,
        date=payload.date,
        anomaly_score=payload.anomaly_score,
        features=payload.features,
        deviations=payload.deviations,
        model_version=payload.model_version or "v1.0-primary-20feat",
    )
    return ExplainResponse(**result)
