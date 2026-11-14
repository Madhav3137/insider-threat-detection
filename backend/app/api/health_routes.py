"""Health Check Routes."""

from fastapi import APIRouter
from app.core.config import settings
from app.models.schemas import HealthResponse
from app.db.database import db_manager
from app.services.detection_service import detection_service
from app.services.gemini_service import gemini_service

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse)
async def check_health():
    """Checks the health and component readiness of the backend system.
    
    Returns status of Isolation Forest model, MongoDB connection, and Gemini AI.
    """
    db_connected = await db_manager.ping()
    gemini_ready = gemini_service.is_configured()
    return HealthResponse(
        status="healthy",
        ml_model=detection_service.is_ready,
        mongodb=db_connected,
        gemini=gemini_ready,
        gemini_configured=gemini_ready,
        version=settings.VERSION,
    )
