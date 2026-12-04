import os
import logging
from typing import List
from pathlib import Path
from dotenv import load_dotenv

logger = logging.getLogger("insider_threat.config")

# Base Directory of Project
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent

# Load .env file from project root if it exists
load_dotenv(dotenv_path=BASE_DIR / ".env")

DEFAULT_DEV_JWT_SECRET = "sentinel_ai_super_secret_jwt_key_2026_dev_min_32_bytes"
PLACEHOLDER_JWT_SECRETS = {
    DEFAULT_DEV_JWT_SECRET,
    "replace_with_a_secure_random_32_byte_secret_key",
}


class Settings:
    BASE_DIR: Path = BASE_DIR
    PROJECT_NAME: str = "AI-Based Insider Threat Detection & Behavioral Analytics System"
    VERSION: str = "0.1.0"
    API_V1_STR: str = "/api/v1"

    # Environment & Server configuration
    ENVIRONMENT: str
    HOST: str
    PORT: int
    DEBUG: bool

    # CORS
    CORS_ORIGINS: List[str]

    # Database configuration
    MONGODB_URI: str
    MONGODB_DATABASE: str
    DATABASE_NAME: str

    # AI / Gemini API
    GEMINI_API_KEY: str
    GEMINI_MODEL: str

    # JWT Authentication & Security
    JWT_SECRET: str
    JWT_ALGORITHM: str
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int

    # Machine Learning / Paths
    MODELS_DIR: Path = BASE_DIR / "models"
    DATASETS_DIR: Path = BASE_DIR / "datasets"
    ISOLATION_FOREST_MODEL_PATH: Path = MODELS_DIR / "isolation_forest_primary.joblib"
    SCALER_PATH: Path = MODELS_DIR / "scaler.joblib"
    MODEL_METADATA_PATH: Path = MODELS_DIR / "model_metadata.json"

    # Phase 14B: RAG Knowledge Base Configuration
    RAG_MAX_DOCUMENT_SIZE_MB: int
    RAG_CHUNK_SIZE: int
    RAG_CHUNK_OVERLAP: int
    RAG_KNOWLEDGE_DIR: Path = BASE_DIR / "knowledge"
    RAG_VECTOR_STORE_DIR: Path = BASE_DIR / "backend" / "data" / "vector_store"

    def __init__(self) -> None:
        self.ENVIRONMENT = os.getenv("ENVIRONMENT", "development").strip().lower() or "development"
        self.HOST = os.getenv("HOST", "0.0.0.0")
        self.PORT = int(os.getenv("PORT", "8000"))
        self.DEBUG = os.getenv("DEBUG", "false").lower() in ("true", "1", "yes")

        self.CORS_ORIGINS = [
            origin.strip()
            for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
            if origin.strip()
        ]

        self.MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
        self.MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", os.getenv("DATABASE_NAME", "insider_threat"))
        self.DATABASE_NAME = self.MONGODB_DATABASE  # Alias for backward compatibility

        self.GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
        self.GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"

        raw_jwt_secret = os.getenv("JWT_SECRET", "").strip()
        if self.ENVIRONMENT == "production":
            if not raw_jwt_secret or raw_jwt_secret in PLACEHOLDER_JWT_SECRETS:
                raise ValueError(
                    "JWT_SECRET environment variable must be explicitly configured when ENVIRONMENT=production."
                )
            if len(raw_jwt_secret) < 32:
                raise ValueError(
                    "JWT_SECRET must be at least 32 characters long when ENVIRONMENT=production."
                )
            self.JWT_SECRET = raw_jwt_secret
        elif not raw_jwt_secret or raw_jwt_secret in PLACEHOLDER_JWT_SECRETS:
            logger.warning("Using default insecure development JWT secret. Do not use in production.")
            self.JWT_SECRET = raw_jwt_secret or DEFAULT_DEV_JWT_SECRET
        else:
            self.JWT_SECRET = raw_jwt_secret
        self.JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
        self.JWT_ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

        self.RAG_MAX_DOCUMENT_SIZE_MB = int(os.getenv("RAG_MAX_DOCUMENT_SIZE_MB", "10"))
        self.RAG_CHUNK_SIZE = int(os.getenv("RAG_CHUNK_SIZE", "1000"))
        self.RAG_CHUNK_OVERLAP = int(os.getenv("RAG_CHUNK_OVERLAP", "150"))


settings = Settings()

