"""Machine Learning & Detection Routes."""

from fastapi import APIRouter, HTTPException, status, Depends
from app.models.schemas import (
    ModelInfoResponse,
    DetectionPredictRequest,
    DetectionPredictResponse,
)
from app.services.detection_service import detection_service
from app.api.deps import get_current_user

router = APIRouter(tags=["ML & Detection"])


@router.get("/model/info", response_model=ModelInfoResponse)
async def get_model_info(current_user: dict = Depends(get_current_user)):
    """Returns metadata, hyperparameter configuration, and feature dictionary for the Isolation Forest."""
    if not detection_service.is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Isolation Forest model artifacts are not available.",
        )
    return detection_service.get_model_info()


@router.post("/detection/predict", response_model=DetectionPredictResponse)
async def predict_anomaly(
    payload: DetectionPredictRequest,
    current_user: dict = Depends(get_current_user),
):
    """Scores a single user-day against the Isolation Forest behavioral baseline.
    
    Returns normalized anomaly severity score (0-100), binary classification flag,
    assigned severity tier, and top behavioral deviations.
    """
    if not detection_service.is_ready:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Isolation Forest model is not ready for inference.",
        )
    try:
        result = detection_service.predict_user_day(
            user_id=payload.user_id,
            date=payload.date,
            features=payload.features,
        )
        return DetectionPredictResponse(**result)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Inference error: {str(e)}",
        )
