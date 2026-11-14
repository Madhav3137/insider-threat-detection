"""Unit tests for Gemini Threat Reasoning Service and API Endpoints.

Verifies:
1. Service initialization
2. Valid Gemini response parsing
3. Invalid JSON handling (graceful fallback)
4. Gemini API exception handling (graceful fallback)
5. Missing API key behavior
6. Fallback explanation generation and risk category mapping
7. POST /api/v1/ai/explain FastAPI route
8. Verification that GEMINI_API_KEY is never leaked or exposed
9. Verification that Gemini payload contains strictly structured numerical telemetry, never raw logs
10. In-memory incident explanation caching
"""

import sys
import json
import asyncio
import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

# Ensure imports
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.main import app
from app.services.gemini_service import GeminiThreatExplainer, IncidentBriefSchema


@pytest.fixture
def sample_incident_data():
    return {
        "user_id": "AJF0370",
        "date": "2011-05-16",
        "anomaly_score": 95.3,
        "features": {
            "files_copied": 45,
            "unique_devices": 6,
            "login_count": 7,
            "unique_login_computers": 6,
            "total_events": 205,
        },
        "deviations": [
            {
                "feature": "unique_devices",
                "current_value": 6.0,
                "training_mean": 0.2,
                "std_deviation": 11.31,
                "anomaly_signal": "HIGH",
            },
            {
                "feature": "files_copied",
                "current_value": 45.0,
                "training_mean": 1.36,
                "std_deviation": 9.29,
                "anomaly_signal": "HIGH",
            },
        ],
    }


def test_1_gemini_service_initialization():
    """1. Verify service initializes cleanly with default model and empty cache."""
    service = GeminiThreatExplainer()
    assert service.model_name is not None
    assert isinstance(service._cache, dict)
    assert len(service._cache) == 0


def test_2_valid_gemini_response_parsing(sample_incident_data):
    """2. Verify valid Gemini JSON response is parsed into schema and returns source='gemini'."""
    service = GeminiThreatExplainer()
    mock_brief = {
        "incident_summary": "User AJF0370 demonstrated extreme multi-device roaming and file copy volume.",
        "risk_explanation": "Access across 6 workstations combined with 45 file copies suggests unauthorized collection.",
        "key_indicators": [
            "unique_devices: 6 (+11.31σ)",
            "files_copied: 45 (+9.29σ)",
        ],
        "behavioral_story": "The user authenticated across 6 distinct PCs and transferred files to removable drives.",
        "possible_risk_categories": ["data_exfiltration", "unusual_access"],
        "recommended_investigation_steps": [
            "Review physical workstation badge logs",
            "Audit endpoint USB transfer records",
        ],
        "confidence": "high",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }

    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = json.dumps(mock_brief)
    mock_client.models.generate_content.return_value = mock_response

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        result = asyncio.run(service.explain_incident(
            user_id=sample_incident_data["user_id"],
            date=sample_incident_data["date"],
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "gemini"
    assert result["incident_brief"]["confidence"] == "high"
    assert "data_exfiltration" in result["incident_brief"]["possible_risk_categories"]


def test_3_invalid_json_response_fallback(sample_incident_data):
    """3. Verify malformed Gemini text gracefully falls back to deterministic brief without crash."""
    service = GeminiThreatExplainer()
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = "Error: Model returned invalid text without closing JSON {"
    mock_client.models.generate_content.return_value = mock_response

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        result = asyncio.run(service.explain_incident(
            user_id=sample_incident_data["user_id"],
            date="2011-05-17",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "fallback"
    assert "incident_brief" in result
    assert "data_exfiltration" in result["incident_brief"]["possible_risk_categories"]


def test_3b_none_response_text_fallback(sample_incident_data):
    """3b. Verify Gemini response with None text (e.g. safety blocked) gracefully falls back without AttributeError."""
    service = GeminiThreatExplainer()
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = None
    mock_candidate = MagicMock()
    mock_candidate.finish_reason = "SAFETY"
    mock_candidate.content.parts = []
    mock_response.candidates = [mock_candidate]
    mock_client.models.generate_content.return_value = mock_response

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        result = asyncio.run(service.explain_incident(
            user_id=sample_incident_data["user_id"],
            date="2011-05-17_safety_test",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "fallback"
    assert "incident_brief" in result
    assert "data_exfiltration" in result["incident_brief"]["possible_risk_categories"]


def test_4_gemini_api_failure_fallback(sample_incident_data):
    """4. Verify API network/quota exception falls back cleanly."""
    service = GeminiThreatExplainer()
    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = RuntimeError("429 Resource exhausted: Quota exceeded")

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        result = asyncio.run(service.explain_incident(
            user_id=sample_incident_data["user_id"],
            date="2011-05-18",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "fallback"
    assert result["incident_brief"]["confidence"] == "medium"


def test_5_missing_api_key_fallback(sample_incident_data):
    """5. Verify unconfigured API key returns fallback without network attempts."""
    service = GeminiThreatExplainer()
    with patch.dict("os.environ", {"GEMINI_API_KEY": ""}):
        assert service.is_configured() is False
        result = asyncio.run(service.explain_incident(
            user_id=sample_incident_data["user_id"],
            date="2011-05-19",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "fallback"
    assert "disclaimer" in result["incident_brief"]


def test_6_fallback_explanation_generation(sample_incident_data):
    """6. Verify deterministic fallback generates appropriate risk categories and actions."""
    service = GeminiThreatExplainer()
    brief = service.generate_fallback_brief(
        user_id="DLM0051",
        date="2011-04-02",
        anomaly_score=99.19,
        features={"weekend_login_count": 3, "after_hours_email_count": 18},
        deviations=[
            {"feature": "weekend_login_count", "value": 3, "z_score": 11.1},
            {"feature": "after_hours_email_count", "value": 18, "z_score": 10.78},
        ],
    )
    assert "data_exfiltration" in brief["possible_risk_categories"]
    assert "after_hours_activity" in brief["possible_risk_categories"]
    assert len(brief["recommended_investigation_steps"]) >= 2
    assert "DLM0051" in brief["incident_summary"]


def test_7_api_explain_endpoint(sample_incident_data):
    """7. Verify POST /api/v1/ai/explain HTTP endpoint returns 200 with schema compliance."""
    client = TestClient(app)
    payload = {
        "user_id": sample_incident_data["user_id"],
        "date": sample_incident_data["date"],
        "anomaly_score": sample_incident_data["anomaly_score"],
        "features": sample_incident_data["features"],
        "deviations": sample_incident_data["deviations"],
    }
    response = client.post("/api/v1/ai/explain", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["source"] in ("gemini", "fallback")
    assert "incident_summary" in data["incident_brief"]
    assert "disclaimer" in data["incident_brief"]


def test_8_verification_key_never_exposed(sample_incident_data):
    """8. Verify GEMINI_API_KEY is never leaked in API responses, brief schemas, or exceptions."""
    secret_key = "AIzaSyDUMMY_SECRET_KEY_12345"
    client = TestClient(app)
    with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}):
        payload = {
            "user_id": sample_incident_data["user_id"],
            "date": "2011-05-20",
            "anomaly_score": 88.0,
            "features": {},
            "deviations": [],
        }
        response = client.post("/api/v1/ai/explain", json=payload)
        response_text = response.text
        assert secret_key not in response_text

        # Also check /health endpoint
        health_resp = client.get("/api/v1/health")
        assert secret_key not in health_resp.text
        assert health_resp.json()["gemini_configured"] is True


def test_9_gemini_input_contains_structured_data_only(sample_incident_data):
    """9. Verify the payload sent to Gemini contains ONLY structured metrics, never raw logs or content."""
    service = GeminiThreatExplainer()
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "incident_summary": "Test summary",
        "risk_explanation": "Test risk",
        "key_indicators": ["Dev 1"],
        "behavioral_story": "Story",
        "possible_risk_categories": ["unusual_access"],
        "recommended_investigation_steps": ["Step 1"],
        "confidence": "medium",
        "disclaimer": "Disclaimer",
    })

    captured_prompt = []
    def capture_call(*args, **kwargs):
        captured_prompt.append(kwargs.get("contents", ""))
        return mock_response

    mock_client.models.generate_content.side_effect = capture_call

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        asyncio.run(service.explain_incident(
            user_id=sample_incident_data["user_id"],
            date="2011-05-21",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert len(captured_prompt) == 1
    prompt = captured_prompt[0]
    # Check that structured metrics are present
    assert "AJF0370" in prompt
    assert "unique_devices" in prompt
    assert "95.3" in prompt
    # Check that raw CSV or content strings are NOT present
    assert ".csv" not in prompt
    assert "http://" not in prompt
    assert "@dtaa.com" not in prompt


def test_10_incident_caching(sample_incident_data):
    """10. Verify repeated calls for same user and date return cached results."""
    service = GeminiThreatExplainer()
    with patch.object(service, "is_configured", return_value=False):
        res1 = asyncio.run(service.explain_incident(
            user_id="CACHE_USER",
            date="2011-05-22",
            anomaly_score=80.0,
            features={},
            deviations=[],
        ))
        cache_key = service._get_cache_key("CACHE_USER", "2011-05-22")
        assert cache_key in service._cache

        # Second call returns identical cached dictionary
        res2 = asyncio.run(service.explain_incident(
            user_id="CACHE_USER",
            date="2011-05-22",
            anomaly_score=80.0,
            features={},
            deviations=[],
        ))
        assert res1 is res2
