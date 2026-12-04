"""Insider Threat Alert Management Routes."""

from typing import Optional
from fastapi import APIRouter, HTTPException, Query, status, Depends

from app.models.schemas import (
    AlertSchema,
    AlertListResponse,
    AlertStatusUpdate,
    AlertStatsResponse,
    ExplainResponse,
    CaseSchema,
    CaseFromAlertRequest,
)
from app.services.alert_service import alert_service
from app.services.case_service import case_service
from app.db.repositories import DatabaseNotAvailableException
from app.api.deps import get_current_user, require_roles

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status (OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE)"),
    severity: Optional[str] = Query(None, description="Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)"),
    user_id: Optional[str] = Query(None, description="Filter by user ID prefix"),
    start_date: Optional[str] = Query(None, description="Filter by minimum date (YYYY-MM-DD)"),
    end_date: Optional[str] = Query(None, description="Filter by maximum date (YYYY-MM-DD)"),
    is_anomaly: Optional[bool] = Query(None, description="Filter by Isolation Forest anomaly flag (true=anomalies, false=informational observations)"),
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(20, ge=1, le=100, description="Items per page"),
    current_user: dict = Depends(get_current_user),
):
    """Retrieves paginated insider threat anomaly alerts with multi-attribute filtering."""
    try:
        result = await alert_service.get_alerts(
            status=status_filter,
            severity=severity,
            user_id=user_id,
            start_date=start_date,
            end_date=end_date,
            is_anomaly=is_anomaly,
            page=page,
            limit=limit,
        )
        return AlertListResponse(**result)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service is unavailable. Cannot retrieve alerts.",
        )


@router.get("/stats", response_model=AlertStatsResponse)
async def get_alert_statistics(current_user: dict = Depends(get_current_user)):
    """Returns aggregated alert counts by status, severity, and temporal frequency."""
    try:
        stats = await alert_service.get_alert_stats()
        return AlertStatsResponse(**stats)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service is unavailable. Cannot retrieve alert statistics.",
        )


@router.get("/{alert_id}", response_model=AlertSchema)
async def get_alert_detail(alert_id: str, current_user: dict = Depends(get_current_user)):
    """Retrieves full telemetry, deviations, and AI incident brief for a specific alert."""
    try:
        alert = await alert_service.get_alert_by_id(alert_id)
        if not alert:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert '{alert_id}' not found.",
            )
        return AlertSchema(**alert)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service is unavailable. Cannot retrieve alert.",
        )


@router.patch("/{alert_id}/status", response_model=AlertSchema)
async def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Updates the investigative status of an alert (OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE).
    
    Requires ADMIN or ANALYST privileges. VIEWER is denied.
    """
    try:
        updated = await alert_service.update_alert_status(alert_id, payload.status)
        if not updated:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert '{alert_id}' not found.",
            )
        return AlertSchema(**updated)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service is unavailable. Cannot update alert status.",
        )


@router.post("/{alert_id}/explain", response_model=ExplainResponse)
async def explain_alert_incident(
    alert_id: str,
    regenerate: bool = False,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Generates an AI incident brief for an existing alert using Gemini, persists the brief, and returns it.
    
    Pass `?regenerate=true` to bypass cached briefs and request a fresh explanation.
    Requires ADMIN or ANALYST privileges. VIEWER is denied.
    """
    try:
        result = await alert_service.explain_alert(alert_id, regenerate=regenerate)
        if not result.get("success"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=result.get("error", "Alert not found"),
            )
        return ExplainResponse(**result)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service is unavailable. Cannot process incident explanation.",
        )


@router.post("/{alert_id}/case", response_model=CaseSchema, status_code=status.HTTP_201_CREATED)
async def create_case_from_alert_endpoint(
    alert_id: str,
    payload: Optional[CaseFromAlertRequest] = None,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Escalates an anomaly alert into an incident investigation case."""
    req = payload or CaseFromAlertRequest()
    try:
        case = await case_service.create_case_from_alert(alert_id, req, current_user)
        return CaseSchema(**case)
    except ValueError as e:
        if "already linked to active case" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service is unavailable. Cannot create case from alert.",
        )
