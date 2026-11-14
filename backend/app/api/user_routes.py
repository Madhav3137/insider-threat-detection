"""User Behavioral Analytics and Administration API Routes.

Provides endpoints for longitudinal behavioral profiling, statistical baselines,
feature deviations, risk trends, and security event timelines.
Preserves platform user administration for the ADMIN role.
"""

import logging
from typing import List, Optional, Any, Dict, Union
from fastapi import APIRouter, HTTPException, Query, status, Depends, Request

from app.models.schemas import (
    UserResponse,
    UserRoleUpdate,
    UserStatusUpdate,
    UserAnalyticsItem,
    UserAnalyticsListResponse,
    UserProfileSummary,
    UserBaselineResponse,
    UserFeatureDeviationsResponse,
    UserRiskTrendResponse,
    UserTimelineResponse,
    AlertListResponse,
)
from app.db.repositories import user_repository, DatabaseNotAvailableException
from app.services.user_analytics_service import user_analytics_service
from app.api.deps import get_current_user, require_roles

logger = logging.getLogger("insider_threat.user_routes")

router = APIRouter(prefix="/users", tags=["User Behavioral Analytics & Administration"])


# -----------------------------------------------------------------------------
# User Analytics List & User Administration
# -----------------------------------------------------------------------------

@router.get("", response_model=Union[UserAnalyticsListResponse, List[UserResponse]])
async def list_users_or_analytics(
    search: Optional[str] = Query(None, description="Search user ID prefix or substring"),
    risk_level: Optional[str] = Query(None, description="Filter by risk tier (LOW, MEDIUM, HIGH, CRITICAL)"),
    source: Optional[str] = Query(None, description="Filter telemetry source (CERT, SIMULATED, ALL)"),
    sort_by: Optional[str] = Query(None, description="Field to sort by (risk_score, anomaly_count, latest_anomaly, user_id, total_alerts)"),
    sort_order: str = Query("desc", description="Sort order: asc or desc"),
    page: Optional[int] = Query(None, ge=1, description="Page number"),
    limit: Optional[int] = Query(None, ge=1, le=100, description="Items per page"),
    type: Optional[str] = Query(None, description="Set to 'admin' or 'analytics'"),
    current_user: dict = Depends(get_current_user),
):
    """Retrieves either platform admin users (ADMIN only) or user behavioral analytics (ADMIN, ANALYST, VIEWER).
    
    When analytics query parameters (page, limit, search, risk_level, source, type='analytics')
    are provided, returns the user behavioral analytics directory.
    When invoked without analytics parameters by ADMIN, returns platform operators.
    Non-admin access without analytics parameters returns 403 Forbidden.
    """
    has_analytics_params = any([
        page is not None,
        limit is not None,
        search is not None,
        risk_level is not None,
        source is not None,
        sort_by is not None,
        type == "analytics",
    ])

    # If no analytics params are supplied and type is not 'analytics', treat as user management
    if not has_analytics_params and type != "analytics":
        user_role = (current_user.get("role") or "").upper()
        if user_role != "ADMIN":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied. Required role: ADMIN.",
            )
        try:
            users = await user_repository.list_users()
            return [UserResponse(**u) for u in users]
        except DatabaseNotAvailableException:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database service unavailable.",
            )

    # User Behavioral Analytics directory (ADMIN, ANALYST, VIEWER permitted)
    try:
        data = await user_analytics_service.get_user_analytics_list(
            search=search,
            risk_level=risk_level,
            source=source or "CERT",
            sort_by=sort_by or "risk_score",
            sort_order=sort_order or "desc",
            page=page or 1,
            limit=limit or 20,
        )
        return UserAnalyticsListResponse(**data)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/analytics", response_model=UserAnalyticsListResponse)
async def get_user_analytics_directory(
    search: Optional[str] = Query(None, description="Search user ID prefix or substring"),
    risk_level: Optional[str] = Query(None, description="Filter by risk tier (LOW, MEDIUM, HIGH, CRITICAL)"),
    source: Optional[str] = Query("CERT", description="Filter telemetry source (CERT, SIMULATED, ALL)"),
    sort_by: str = Query("risk_score", description="Field to sort by"),
    sort_order: str = Query("desc", description="Sort order: asc or desc"),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    """Direct alias endpoint for user behavioral analytics directory."""
    try:
        data = await user_analytics_service.get_user_analytics_list(
            search=search,
            risk_level=risk_level,
            source=source,
            sort_by=sort_by,
            sort_order=sort_order,
            page=page,
            limit=limit,
        )
        return UserAnalyticsListResponse(**data)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


# -----------------------------------------------------------------------------
# Longitudinal Behavioral Profiling & Investigations
# -----------------------------------------------------------------------------

@router.get("/{user_id}", response_model=UserProfileSummary)
async def get_user_profile(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Retrieves longitudinal risk profile and summary metrics for an employee."""
    try:
        profile = await user_analytics_service.get_user_profile(user_id)
        return UserProfileSummary(**profile)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/{user_id}/behavior", response_model=UserBaselineResponse)
async def get_user_behavior_baseline(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Calculates statistical baseline distribution across the 20 production features for this employee."""
    try:
        result = await user_analytics_service.get_user_baseline(user_id)
        return UserBaselineResponse(**result)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/{user_id}/alerts", response_model=AlertListResponse)
async def get_user_related_alerts(
    user_id: str,
    severity: Optional[str] = Query(None, description="Filter by severity tier"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    source: Optional[str] = Query(None, description="Filter by source"),
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    """Retrieves all security anomaly alerts associated with this employee."""
    try:
        alerts_data = await user_analytics_service.get_user_alerts(
            user_id=user_id,
            severity=severity,
            status=status_filter,
            source=source,
            page=page,
            limit=limit,
        )
        return AlertListResponse(**alerts_data)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/{user_id}/timeline", response_model=UserTimelineResponse)
async def get_user_timeline(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Generates chronological timeline of security alerts and notable behavioral milestones."""
    try:
        data = await user_analytics_service.get_user_timeline(user_id)
        return UserTimelineResponse(**data)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/{user_id}/risk-trend", response_model=UserRiskTrendResponse)
async def get_user_risk_trend(
    user_id: str,
    window: str = Query("all", description="Time window: 7d, 30d, 90d, 180d, or all"),
    current_user: dict = Depends(get_current_user),
):
    """Retrieves longitudinal observation series showing anomaly scores and behavioral features over time."""
    try:
        data = await user_analytics_service.get_user_risk_trend(user_id, window=window)
        return UserRiskTrendResponse(**data)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/{user_id}/feature-deviations", response_model=UserFeatureDeviationsResponse)
async def get_user_feature_deviations(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Calculates statistical z-scores and deviation rankings against user's historical baseline."""
    try:
        data = await user_analytics_service.get_user_feature_deviations(user_id)
        return UserFeatureDeviationsResponse(**data)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


# -----------------------------------------------------------------------------
# Administrative User Management (ADMIN role required)
# -----------------------------------------------------------------------------

@router.patch("/{user_id}/role", response_model=UserResponse)
async def update_user_role(
    user_id: str,
    payload: UserRoleUpdate,
    current_admin: dict = Depends(require_roles(["ADMIN"])),
):
    """Updates the RBAC role for a specific platform operator. Requires ADMIN privileges."""
    try:
        updated = await user_repository.update_role(user_id, payload.role)
        if not updated:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User '{user_id}' not found.",
            )
        return UserResponse(**updated)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.patch("/{user_id}/status", response_model=UserResponse)
async def update_user_status(
    user_id: str,
    payload: UserStatusUpdate,
    current_admin: dict = Depends(require_roles(["ADMIN"])),
):
    """Activates or deactivates a platform user account. Requires ADMIN privileges."""
    try:
        updated = await user_repository.update_status(user_id, payload.is_active)
        if not updated:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User '{user_id}' not found.",
            )
        return UserResponse(**updated)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )
