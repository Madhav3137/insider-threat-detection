import os
from typing import List
from pathlib import Path
from dotenv import load_dotenv

# Base Directory of Project
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent

# Load .env file from project root if it exists
load_dotenv(dotenv_path=BASE_DIR / ".env")

class Settings:
    BASE_DIR: Path = BASE_DIR
    PROJECT_NAME: str = "AI-Based Insider Threat Detection & Behavioral Analytics System"
    VERSION: str = "0.1.0"
    API_V1_STR: str = "/api/v1"
    
    # Server configuration
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    DEBUG: bool = os.getenv("DEBUG", "true").lower() in ("true", "1", "yes")
    
    # CORS
    CORS_ORIGINS: List[str] = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
        if origin.strip()
    ]
    
    # Database configuration
    MONGODB_URI: str = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
    MONGODB_DATABASE: str = os.getenv("MONGODB_DATABASE", os.getenv("DATABASE_NAME", "insider_threat"))
    DATABASE_NAME: str = MONGODB_DATABASE  # Alias for backward compatibility
    
    # AI / Gemini API
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    
    # JWT Authentication & Security
    JWT_SECRET: str = os.getenv("JWT_SECRET", "sentinel_ai_super_secret_jwt_key_2026_dev_min_32_bytes")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    
    # Machine Learning / Paths
    MODELS_DIR: Path = BASE_DIR / "models"
    DATASETS_DIR: Path = BASE_DIR / "datasets"
    ISOLATION_FOREST_MODEL_PATH: Path = MODELS_DIR / "isolation_forest_primary.joblib"
    SCALER_PATH: Path = MODELS_DIR / "scaler.joblib"
    MODEL_METADATA_PATH: Path = MODELS_DIR / "model_metadata.json"

    # Phase 14B: RAG Knowledge Base Configuration
    RAG_MAX_DOCUMENT_SIZE_MB: int = int(os.getenv("RAG_MAX_DOCUMENT_SIZE_MB", "10"))
    RAG_CHUNK_SIZE: int = int(os.getenv("RAG_CHUNK_SIZE", "1000"))
    RAG_CHUNK_OVERLAP: int = int(os.getenv("RAG_CHUNK_OVERLAP", "150"))
    RAG_KNOWLEDGE_DIR: Path = BASE_DIR / "knowledge"
    RAG_VECTOR_STORE_DIR: Path = BASE_DIR / "backend" / "data" / "vector_store"

settings = Settings()

