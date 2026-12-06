"""FastAPI Main Application Entrypoint.

Provides production-ready lifecycle management, CORS configuration,
custom error handling, and modular routing for the Insider Threat Detection Platform.
"""

import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import settings
from app.api.routes import api_router
from app.db.database import db_manager
from app.services.detection_service import detection_service

# Configure standard logging
logging.basicConfig(
    level=logging.INFO if not settings.DEBUG else logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("insider_threat.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown events."""
    logger.info("Initializing %s (v%s)...", settings.PROJECT_NAME, settings.VERSION)

    # 1. Connect to MongoDB (graceful degradation if offline)
    await db_manager.connect(settings.MONGODB_URI, settings.MONGODB_DATABASE)

    # 2. Check Isolation Forest model readiness
    if detection_service.is_ready:
        logger.info("Isolation Forest primary model is active and ready for inference.")
    else:
        logger.warning("Isolation Forest model is not ready. Prediction endpoints will return 503.")

    yield

    # Shutdown
    logger.info("Shutting down application and terminating database connections...")
    await db_manager.close()
    logger.info("Shutdown complete.")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Production-style FastAPI backend for ML Anomaly Detection, Alert Management, and Gemini AI Threat Reasoning.",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# CORS middleware setup - restricted to authorized local dev environments
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Mount API routers under /api/v1
app.include_router(api_router, prefix=settings.API_V1_STR)


# Custom error handlers to prevent exposing internal traces or secrets
@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": True, "status_code": exc.status_code, "detail": exc.detail},
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled exception processing %s %s: %s", request.method, request.url.path, str(exc), exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": True,
            "status_code": 500,
            "detail": "An internal server error occurred. Please contact the security operations team.",
        },
    )


@app.get("/", tags=["Root"])
async def root():
    return {
        "project": settings.PROJECT_NAME,
        "status": "online",
        "version": settings.VERSION,
        "docs_url": "/docs",
        "redoc_url": "/redoc",
        "api_v1": settings.API_V1_STR,
    }


@app.get("/health", tags=["Root"])
async def root_health():
    from app.api.health_routes import check_health
    return await check_health()


if __name__ == "__main__":
    from pathlib import Path
    import uvicorn

    backend_app_dir = str(Path(__file__).resolve().parent)
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        reload_dirs=[backend_app_dir] if settings.DEBUG else None,
        reload_excludes=["*.pyc", "*.pyo", "__pycache__", "*.log"] if settings.DEBUG else None,
    )
