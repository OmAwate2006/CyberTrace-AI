"""
AI-Powered Cyber Attack Investigation and Attack-Path Reconstruction System (CyberTrace AI)
FastAPI Backend Application Entry Point
"""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.core.database import init_db
from app.routers.investigations import router as investigations_router
from app.routers.uploads import router as uploads_router
from app.routers.entities import router as entities_router
from app.routers.events import router as events_router
from app.routers.correlations import router as correlations_router
from app.routers.attack_paths import router as attack_paths_router
from app.routers.ml_inference import router as ml_inference_router
from app.routers.database_browser import router as database_router
from app.routers.pipeline import router as pipeline_router
from app.routers.cases import router as cases_router
from app.services.ml_inference_service import MLArtifactError, MLInferenceService

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    """Create database tables if missing, then warm-load the ML artifacts."""
    init_db()
    try:
        MLInferenceService.get_bundle()
    except MLArtifactError as exc:
        logger.warning("ML artifacts failed startup warm-load: %s", exc)
    yield


# Initialize FastAPI application with project metadata
app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Backend API for automated cybersecurity incident investigation, log correlation, and attack-path reconstruction.",
    version=settings.VERSION,
    lifespan=lifespan,
)

# Enable CORS for React frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    # Also allow the frontend when opened from another computer on the same network.
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API Routers
app.include_router(investigations_router)
app.include_router(uploads_router)
app.include_router(entities_router)
app.include_router(events_router)
app.include_router(correlations_router)
app.include_router(attack_paths_router)
app.include_router(ml_inference_router)
app.include_router(database_router)
app.include_router(pipeline_router)
app.include_router(cases_router)


@app.get("/", tags=["General"])
def read_root():
    """
    Root endpoint returning welcome message and application status.
    """
    return {
        "message": f"Welcome to {settings.PROJECT_NAME} API",
        "status": "operational",
        "version": settings.VERSION,
    }


@app.get("/health", tags=["General"])
def health_check():
    """
    Health check endpoint to verify backend service availability.
    """
    return {
        "status": "healthy",
        "service": "CyberTrace AI Backend",
        "version": settings.VERSION,
    }
