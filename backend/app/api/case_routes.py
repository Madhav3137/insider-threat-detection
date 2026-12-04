"""FastAPI Endpoints for SOC Case & Incident Management (Phase 13A)."""

from typing import Optional
from fastapi import APIRouter, HTTPException, Query, status, Depends

from app.models.schemas import (
    CaseSchema,
    CaseListResponse,
    CaseStatsResponse,
    CaseCreateRequest,
    CaseFromAlertRequest,
    CaseStatusUpdateRequest,
    CaseAssignRequest,
    CaseNoteCreateRequest,
    CaseResolveRequest,
    CaseReopenRequest,
    CaseInvestigationResponse,
    CaseInvestigateRequest,
    CaseChecklistUpdateRequest,
    CaseChecklistResponse,
)
from app.services.case_service import case_service
from app.services.gemini_service import gemini_service
from app.services.user_analytics_service import user_analytics_service
from app.db.repositories import (
    alert_repository,
    case_brief_repository,
    DatabaseNotAvailableException,
)
from app.api.deps import get_current_user, require_roles

router = APIRouter(prefix="/cases", tags=["Cases"])


@router.post("", response_model=CaseSchema, status_code=status.HTTP_201_CREATED)
async def create_case(
    request: CaseCreateRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Creates a new incident case manually with optional linked alerts."""
    try:
        created = await case_service.create_case(request, current_user)
        return CaseSchema(**created)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot create case.",
        )


@router.get("", response_model=CaseListResponse)
async def list_cases(
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status (OPEN, INVESTIGATING, RESOLVED, CLOSED)"),
    severity: Optional[str] = Query(None, description="Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)"),
    priority: Optional[str] = Query(None, description="Filter by priority (CRITICAL, HIGH, MEDIUM, LOW)"),
    assigned_user_id: Optional[str] = Query(None, description="Filter by assigned analyst user ID"),
    affected_user_id: Optional[str] = Query(None, description="Filter by affected monitored user ID"),
    source: Optional[str] = Query(None, description="Filter by source (CERT, SIMULATOR, MIXED)"),
    search: Optional[str] = Query(None, description="Search keyword in case ID or title"),
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(20, ge=1, le=100, description="Items per page"),
    current_user: dict = Depends(get_current_user),
):
    """Retrieves paginated incident cases with multi-parameter filtering and deterministic sorting."""
    try:
        res = await case_service.list_cases(
            status_filter=status_filter,
            severity=severity,
            priority=priority,
            assigned_user_id=assigned_user_id,
            affected_user_id=affected_user_id,
            source=source,
            search=search,
            page=page,
            limit=limit,
        )
        return CaseListResponse(**res)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot retrieve cases.",
        )


@router.get("/stats", response_model=CaseStatsResponse)
async def get_case_statistics(
    current_user: dict = Depends(get_current_user),
):
    """Returns aggregated case counts by status, severity, and telemetry source."""
    try:
        stats = await case_service.get_case_stats()
        return CaseStatsResponse(**stats)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot retrieve case statistics.",
        )


@router.get("/{case_id}", response_model=CaseSchema)
async def get_case_detail(
    case_id: str,
    populate_alerts: bool = Query(True, description="Whether to include populated related alert summaries"),
    current_user: dict = Depends(get_current_user),
):
    """Retrieves complete case record including audit timeline, notes, and populated alerts."""
    try:
        case = await case_service.get_case_detail(case_id, populate_alerts=populate_alerts)
        if not case:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Case '{case_id}' not found.",
            )
        return CaseSchema(**case)
    except HTTPException:
        raise
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot retrieve case.",
        )


@router.patch("/{case_id}/status", response_model=CaseSchema)
async def update_case_status(
    case_id: str,
    request: CaseStatusUpdateRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Transitions case status along validated state machine paths (OPEN -> INVESTIGATING -> RESOLVED -> CLOSED)."""
    try:
        updated = await case_service.update_status(
            case_id=case_id,
            target_status=request.status,
            operator=current_user,
            reason=request.reason,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot update case status.",
        )


@router.patch("/{case_id}/assign", response_model=CaseSchema)
async def assign_case(
    case_id: str,
    request: CaseAssignRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Assigns an active SOC analyst to the case and records an audit event."""
    try:
        updated = await case_service.assign_case(
            case_id=case_id,
            assigned_user_id=request.assigned_to_user_id,
            operator=current_user,
            notes=request.notes,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower() and "case" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot assign case.",
        )


@router.post("/{case_id}/notes", response_model=CaseSchema)
async def add_case_note(
    case_id: str,
    request: CaseNoteCreateRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Appends an immutable analyst note to the case timeline and history."""
    try:
        updated = await case_service.add_note(
            case_id=case_id,
            text=request.text,
            operator=current_user,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot add note.",
        )


@router.post("/{case_id}/alerts/{alert_id}", response_model=CaseSchema)
async def link_alert_to_case(
    case_id: str,
    alert_id: str,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Links an existing anomaly alert to a case, updating source classification appropriately."""
    try:
        updated = await case_service.link_alert(
            case_id=case_id,
            alert_id=alert_id,
            operator=current_user,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot link alert.",
        )


@router.delete("/{case_id}/alerts/{alert_id}", response_model=CaseSchema)
async def unlink_alert_from_case(
    case_id: str,
    alert_id: str,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Unlinks an alert from a case without deleting the underlying alert."""
    try:
        updated = await case_service.unlink_alert(
            case_id=case_id,
            alert_id=alert_id,
            operator=current_user,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot unlink alert.",
        )


@router.post("/{case_id}/resolve", response_model=CaseSchema)
async def resolve_case(
    case_id: str,
    request: CaseResolveRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Resolves an open or investigating case with an analyst-determined finding classification."""
    try:
        updated = await case_service.resolve_case(
            case_id=case_id,
            resolution_type=request.resolution_type,
            summary=request.summary,
            operator=current_user,
            notes=request.notes,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot resolve case.",
        )


@router.post("/{case_id}/close", response_model=CaseSchema)
async def close_case(
    case_id: str,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Closes a resolved case and records final case closure in the timeline."""
    try:
        updated = await case_service.close_case(
            case_id=case_id,
            operator=current_user,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot close case.",
        )


@router.post("/{case_id}/reopen", response_model=CaseSchema)
async def reopen_case(
    case_id: str,
    request: CaseReopenRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Reopens a resolved or closed case back to INVESTIGATING status with an audit reason."""
    try:
        updated = await case_service.reopen_case(
            case_id=case_id,
            reason=request.reason,
            operator=current_user,
        )
        return CaseSchema(**updated)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MongoDB service unavailable. Cannot reopen case.",
        )


@router.post("/{case_id}/investigate", response_model=CaseInvestigationResponse)
async def investigate_case(
    case_id: str,
    request: Optional[CaseInvestigateRequest] = None,
    force_regenerate: bool = Query(False, description="Bypass cache and generate a fresh AI brief"),
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Generates or retrieves a grounded AI investigation brief for an incident case."""
    try:
        case = await case_service.get_case_detail(case_id, populate_alerts=True)
        if not case:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident case '{case_id}' was not found.",
            )

        # Retrieve full alert objects for all linked alerts
        related_alert_ids = case.get("related_alert_ids", [])
        alerts = []
        for aid in related_alert_ids:
            al = await alert_repository.get_alert_by_id(aid)
            if al:
                alerts.append(al)

        # Extract primary user context
        affected_user_ids = case.get("affected_user_ids", [])
        primary_user_id = affected_user_ids[0] if affected_user_ids else None

        user_profile = None
        baseline = None
        deviations = None

        if primary_user_id:
            try:
                user_profile = await user_analytics_service.get_user_profile(primary_user_id)
            except Exception:
                user_profile = None

            try:
                baseline = await user_analytics_service.get_user_baseline(primary_user_id)
            except Exception:
                baseline = None

            try:
                dev_res = await user_analytics_service.get_user_feature_deviations(primary_user_id)
                deviations = dev_res.get("deviations", [])
            except Exception:
                deviations = None

        force_flag = force_regenerate or (request.force_regenerate if request else False)

        result = await gemini_service.investigate_case(
            case=case,
            alerts=alerts,
            user_profile=user_profile,
            baseline=baseline,
            deviations=deviations,
            force_regenerate=force_flag,
        )
        if not result.get("cached"):
            new_steps = (result.get("brief") or {}).get("recommended_investigation_steps") or []
            await case_service.reconcile_checklist_for_steps(case_id, new_steps)
        return CaseInvestigationResponse(**result)

    except HTTPException:
        raise
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot conduct AI investigation.",
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Investigation generation error: {str(e)}",
        )


@router.get("/{case_id}/investigate", response_model=CaseInvestigationResponse)
async def get_case_investigation(
    case_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Retrieves an existing cached AI investigation brief for a case (accessible to all authenticated roles including VIEWER)."""
    try:
        cached = await case_brief_repository.get_brief_by_case_id(case_id)
        if not cached or not cached.get("brief"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No investigation brief has been generated for case '{case_id}' yet.",
            )
        cached["cached"] = True
        return CaseInvestigationResponse(**cached)
    except HTTPException:
        raise
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot retrieve investigation brief.",
        )


@router.get("/{case_id}/checklist", response_model=CaseChecklistResponse)
async def get_case_checklist(
    case_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Retrieves persisted investigation checklist completion state for a case (ADMIN, ANALYST, VIEWER)."""
    try:
        result = await case_service.get_checklist(case_id)
        return CaseChecklistResponse(**result)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot retrieve case checklist.",
        )


@router.patch("/{case_id}/checklist", response_model=CaseChecklistResponse)
async def update_case_checklist(
    case_id: str,
    request: CaseChecklistUpdateRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Updates and persists completion state for a case investigation checklist item (ADMIN, ANALYST only)."""
    try:
        result = await case_service.update_checklist_step(
            case_id=case_id,
            step_index=request.step_index,
            completed=request.completed,
            operator=current_user,
            step_text=request.step_text,
        )
        return CaseChecklistResponse(**result)
    except ValueError as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot update case checklist.",
        )

