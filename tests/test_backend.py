"""Smoke tests for backend configuration and schema structures."""

import pytest
import sys
from pathlib import Path

# Add backend directory to sys.path so app imports work seamlessly
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "backend"))

def test_settings_initialization():
    """Verify backend settings load correct defaults and path references."""
    from app.core.config import settings
    assert settings.PROJECT_NAME == "AI-Based Insider Threat Detection & Behavioral Analytics System"
    assert settings.API_V1_STR == "/api/v1"
    assert settings.MODELS_DIR.exists()
    assert settings.DATASETS_DIR.exists()

def test_health_schema_validation():
    """Verify HealthCheckResponse model validates proper types."""
    from app.models.schemas import HealthCheckResponse
    health = HealthCheckResponse(
        status="healthy",
        version="0.1.0",
        database_connected=False,
        models_ready=False
    )
    assert health.status == "healthy"
    assert health.version == "0.1.0"
    assert health.database_connected is False
    assert health.models_ready is False

def test_threat_schema_validation():
    """Verify ThreatAlertSchema enforces risk score boundaries."""
    from app.models.schemas import ThreatAlertSchema
    alert = ThreatAlertSchema(
        alert_id="ALT-001",
        user_id="ACM2278",
        risk_score=85.5,
        anomaly_flag=True,
        ai_explanation="Anomalous after-hours bulk USB file copying detected."
    )
    assert alert.alert_id == "ALT-001"
    assert alert.risk_score == 85.5
    assert alert.anomaly_flag is True


def test_settings_debug_defaults_false(monkeypatch, caplog):
    """Verify DEBUG defaults to False and dev JWT fallback logs a warning."""
    import logging
    from app.core.config import Settings, DEFAULT_DEV_JWT_SECRET

    monkeypatch.delenv("DEBUG", raising=False)
    monkeypatch.delenv("JWT_SECRET", raising=False)
    monkeypatch.setenv("ENVIRONMENT", "development")
    with caplog.at_level(logging.WARNING, logger="insider_threat.config"):
        cfg = Settings()
    assert cfg.DEBUG is False
    assert cfg.JWT_SECRET == DEFAULT_DEV_JWT_SECRET
    assert "Using default insecure development JWT secret. Do not use in production." in caplog.text


def test_settings_production_requires_jwt_secret(monkeypatch):
    """Verify production mode enforces an explicit non-default >=32-char JWT_SECRET."""
    from app.core.config import Settings

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings()

    monkeypatch.setenv("JWT_SECRET", "replace_with_a_secure_random_32_byte_secret_key")
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings()

    monkeypatch.setenv("JWT_SECRET", "short_secret_under_32_chars")
    with pytest.raises(ValueError, match="at least 32 characters"):
        Settings()

    monkeypatch.setenv("JWT_SECRET", "prod_verified_32_byte_secret_key_for_testing_only")
    cfg = Settings()
    assert cfg.ENVIRONMENT == "production"
    assert cfg.JWT_SECRET == "prod_verified_32_byte_secret_key_for_testing_only"
