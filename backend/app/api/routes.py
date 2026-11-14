"""Master API Route Aggregator for /api/v1."""

from fastapi import APIRouter

from app.api.health_routes import router as health_router
from app.api.auth_routes import router as auth_router
from app.api.user_routes import router as user_router
from app.api.ml_routes import router as ml_router
from app.api.alert_routes import router as alert_router
from app.api.ai_routes import router as ai_router
from app.api.simulator_routes import router as simulator_router
from app.api.case_routes import router as case_router
from app.api.ingestion_routes import router as ingestion_router
from app.api.websocket_routes import router as websocket_router
from app.api.rag_routes import router as rag_router

api_router = APIRouter()

# Include modular sub-routers
api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(user_router)
api_router.include_router(ml_router)
api_router.include_router(alert_router)
api_router.include_router(case_router)
api_router.include_router(ai_router)
api_router.include_router(simulator_router)
api_router.include_router(ingestion_router)
api_router.include_router(websocket_router)
api_router.include_router(rag_router)


