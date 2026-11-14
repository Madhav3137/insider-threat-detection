"""Insider Threat Simulator API Endpoints.

Provides demonstration endpoints for running synthetic threat scenarios,
progressive live telemetry streams, and demo database reset.
Protected by Role-Based Access Control (RBAC): ADMIN and ANALYST allowed; VIEWER denied.
"""

import logging
from typing import List
from fastapi import APIRouter, HTTPException, status, Depends

from app.models.schemas import (
    SimulationRunRequest,
    SimulationRunResponse,
    SimulationLiveResponse,
    SimulationResetResponse,
    SimulationScenarioInfo,
)
from app.services.simulator_service import simulator_service
from app.api.deps import get_current_user, require_roles
from app.db.repositories import DatabaseNotAvailableException

logger = logging.getLogger("insider_threat.simulator_routes")

router = APIRouter(prefix="/simulator", tags=["Threat Simulator"])


@router.get("/scenarios", response_model=List[SimulationScenarioInfo])
async def list_simulation_scenarios(
    current_user: dict = Depends(get_current_user),
):
    """Returns the list of available threat simulation scenarios with descriptions."""
    scenarios = simulator_service.get_available_scenarios()
    return [SimulationScenarioInfo(**s) for s in scenarios]


@router.post("/run", response_model=SimulationRunResponse)
async def run_scenario_simulation(
    payload: SimulationRunRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Runs a single synthetic scenario demonstration through the production Isolation Forest.
    
    Converts synthetic events to the exact 20 production features, runs model inference,
    calculates real anomaly scores, and optionally triggers an alert via AlertService.
    Requires ADMIN or ANALYST privileges. VIEWER receives 403.
    """
    try:
        result = await simulator_service.run_simulation(
            scenario=payload.scenario,
            user_id=payload.user_id,
        )
        return SimulationRunResponse(**result)
    except RuntimeError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Simulation run failure: %s", str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Simulation error: {str(e)}",
        )


@router.post("/run-live", response_model=SimulationLiveResponse)
async def run_live_progressive_simulation(
    payload: SimulationRunRequest,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Runs progressive multi-step simulation demonstrating real-time behavioral deviation accumulation.
    
    Generates progressive event batches (Step 1 -> Step 5), re-computes features,
    scores via Isolation Forest at each step, and creates/updates alerts.
    Requires ADMIN or ANALYST privileges. VIEWER receives 403.
    """
    try:
        result = await simulator_service.run_live_simulation(
            scenario=payload.scenario,
            user_id=payload.user_id,
        )
        return SimulationLiveResponse(**result)
    except RuntimeError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(e),
        )
    except Exception as e:
        logger.error("Live simulation failure: %s", str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Live simulation error: {str(e)}",
        )


@router.post("/reset", response_model=SimulationResetResponse)
async def reset_simulation_records(
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Purges ONLY simulator-generated alerts and incident briefs (is_simulated: true).
    
    Guarantees that production CERT records and real SOC alerts are never deleted.
    Requires ADMIN or ANALYST privileges. VIEWER receives 403.
    """
    try:
        res = await simulator_service.reset_simulation()
        return SimulationResetResponse(**res)
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot reset simulation data.",
        )
    except Exception as e:
        logger.error("Simulation reset failure: %s", str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Reset error: {str(e)}",
        )
