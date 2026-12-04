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
    """7. Verify POST /api/v1/ai/explain HTTP endpoint returns 200 with schema compliance for authorized users."""
    from app.core.security import create_access_token

    admin_token = create_access_token(
        data={"sub": "USR_1A59625E", "email": "admin@sentinel.ai", "role": "ADMIN"}
    )
    payload = {
        "user_id": sample_incident_data["user_id"],
        "date": sample_incident_data["date"],
        "anomaly_score": sample_incident_data["anomaly_score"],
        "features": sample_incident_data["features"],
        "deviations": sample_incident_data["deviations"],
    }
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/ai/explain",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["source"] in ("gemini", "fallback")
    assert "incident_summary" in data["incident_brief"]
    assert "disclaimer" in data["incident_brief"]


def test_8_verification_key_never_exposed(sample_incident_data):
    """8. Verify GEMINI_API_KEY is never leaked in API responses, brief schemas, or exceptions."""
    from app.core.security import create_access_token

    secret_key = "AIzaSyDUMMY_SECRET_KEY_12345"
    admin_token = create_access_token(
        data={"sub": "USR_1A59625E", "email": "admin@sentinel.ai", "role": "ADMIN"}
    )
    with TestClient(app) as client, patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}):
        payload = {
            "user_id": sample_incident_data["user_id"],
            "date": "2011-05-20",
            "anomaly_score": 88.0,
            "features": {},
            "deviations": [],
        }
        response = client.post(
            "/api/v1/ai/explain",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        response_text = response.text
        assert secret_key not in response_text

        # Also check /health endpoint
        health_resp = client.get("/api/v1/health")
        assert secret_key not in health_resp.text
        assert health_resp.json()["gemini_configured"] is True


def test_19_ai_explain_rbac_unauthenticated_viewer_analyst_admin(sample_incident_data):
    """19. Verify POST /api/v1/ai/explain enforces JWT authentication and ADMIN/ANALYST RBAC."""
    import uuid
    from app.core.security import create_access_token

    admin_token = create_access_token(
        data={"sub": "USR_1A59625E", "email": "admin@sentinel.ai", "role": "ADMIN"}
    )
    tag = uuid.uuid4().hex[:6]

    with TestClient(app) as client:
        # Provision ANALYST user
        r_analyst = client.post(
            "/api/v1/auth/register",
            json={
                "name": "AI Test Analyst",
                "email": f"ai_analyst_{tag}@sentinel.ai",
                "password": "StrongPassword123!",
            },
        )
        assert r_analyst.status_code == 201
        analyst_token = r_analyst.json()["access_token"]

        # Provision VIEWER user (register as ANALYST then demote via ADMIN)
        r_viewer_reg = client.post(
            "/api/v1/auth/register",
            json={
                "name": "AI Test Viewer",
                "email": f"ai_viewer_{tag}@sentinel.ai",
                "password": "StrongPassword123!",
            },
        )
        assert r_viewer_reg.status_code == 201
        viewer_id = r_viewer_reg.json()["user"]["user_id"]
        r_demote = client.patch(
            f"/api/v1/users/{viewer_id}/role",
            json={"role": "VIEWER"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r_demote.status_code == 200
        viewer_login = client.post(
            "/api/v1/auth/login",
            json={
                "email": f"ai_viewer_{tag}@sentinel.ai",
                "password": "StrongPassword123!",
            },
        )
        assert viewer_login.status_code == 200
        viewer_token = viewer_login.json()["access_token"]

        payload = {
            "user_id": sample_incident_data["user_id"],
            "date": f"2011-06-{int(tag[:2], 16) % 28 + 1:02d}",
            "anomaly_score": sample_incident_data["anomaly_score"],
            "features": sample_incident_data["features"],
            "deviations": sample_incident_data["deviations"],
        }

        # 1. Unauthenticated request -> 401
        r_unauth = client.post("/api/v1/ai/explain", json=payload)
        assert r_unauth.status_code == 401

        # 2. Invalid bearer token -> 401
        r_bad_token = client.post(
            "/api/v1/ai/explain",
            json=payload,
            headers={"Authorization": "Bearer invalid.jwt.token"},
        )
        assert r_bad_token.status_code == 401

        # 3. VIEWER role -> 403
        r_viewer = client.post(
            "/api/v1/ai/explain",
            json=payload,
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r_viewer.status_code == 403

        # 4. ANALYST role -> 200 with expected ExplainResponse schema
        r_analyst_ok = client.post(
            "/api/v1/ai/explain",
            json=payload,
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert r_analyst_ok.status_code == 200
        analyst_data = r_analyst_ok.json()
        assert analyst_data["success"] is True
        assert analyst_data["source"] in ("gemini", "fallback", "cached")
        assert "incident_summary" in analyst_data["incident_brief"]

        # 5. ADMIN role -> 200 with expected ExplainResponse schema
        r_admin_ok = client.post(
            "/api/v1/ai/explain",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r_admin_ok.status_code == 200
        admin_data = r_admin_ok.json()
        assert admin_data["success"] is True
        assert admin_data["source"] in ("gemini", "fallback", "cached")
        assert "incident_summary" in admin_data["incident_brief"]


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
    """10. Verify validated Gemini results are cached and deterministic fallbacks are NOT cached."""
    service = GeminiThreatExplainer()
    with patch.object(service, "is_configured", return_value=False):
        fb1 = asyncio.run(service.explain_incident(
            user_id="CACHE_USER",
            date="2011-05-22",
            anomaly_score=80.0,
            features={},
            deviations=[],
        ))
        cache_key = service._get_cache_key(
            "CACHE_USER",
            "2011-05-22",
            anomaly_score=80.0,
            features={},
            deviations=[],
        )
        assert fb1["source"] == "fallback"
        assert cache_key not in service._cache

    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "incident_summary": "Cached Gemini summary",
        "risk_explanation": "Suspicious activity",
        "key_indicators": ["total_events: 205"],
        "behavioral_story": "Observed spike",
        "possible_risk_categories": ["unusual_access"],
        "recommended_investigation_steps": ["Inspect host logs"],
        "confidence": "high",
        "disclaimer": "Advisory only.",
    })
    mock_client.models.generate_content.return_value = mock_response

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        res1 = asyncio.run(service.explain_incident(
            user_id="CACHE_USER",
            date="2011-05-22",
            anomaly_score=80.0,
            features={},
            deviations=[],
        ))
        assert res1["source"] == "gemini"
        assert cache_key in service._cache
        assert mock_client.models.generate_content.call_count == 1

        res2 = asyncio.run(service.explain_incident(
            user_id="CACHE_USER",
            date="2011-05-22",
            anomaly_score=80.0,
            features={},
            deviations=[],
        ))
        assert res2["source"] == "cached"
        assert res2["incident_brief"] == res1["incident_brief"]
        assert mock_client.models.generate_content.call_count == 1


def test_11_cache_hit_source_and_force_regenerate_bypass(sample_incident_data):
    """11. Verify cached Gemini hits are marked 'cached' and force_regenerate=True bypasses cache."""
    service = GeminiThreatExplainer()
    brief_v1 = {
        "incident_summary": "Initial Gemini summary v1",
        "risk_explanation": "Initial risk analysis",
        "key_indicators": ["unique_devices: 6"],
        "behavioral_story": "Story v1",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Step 1"],
        "confidence": "high",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }
    brief_v2 = {
        **brief_v1,
        "incident_summary": "Fresh regenerated Gemini summary v2",
    }

    mock_client = MagicMock()
    resp1 = MagicMock()
    resp1.text = json.dumps(brief_v1)
    resp2 = MagicMock()
    resp2.text = json.dumps(brief_v2)
    mock_client.models.generate_content.side_effect = [
        resp1,
        resp2,
        RuntimeError("Simulated Gemini outage"),
    ]

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        # 1. First generation calls Gemini
        r1 = asyncio.run(service.explain_incident(
            user_id="REGEN_USER",
            date="2011-05-23",
            anomaly_score=91.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))
        assert r1["source"] == "gemini"
        assert r1["incident_brief"]["incident_summary"] == "Initial Gemini summary v1"
        assert mock_client.models.generate_content.call_count == 1

        # 2. Second call without force_regenerate hits cache and returns source='cached' (never 'gemini')
        r2 = asyncio.run(service.explain_incident(
            user_id="REGEN_USER",
            date="2011-05-23",
            anomaly_score=91.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))
        assert r2["source"] == "cached"
        assert r2["incident_brief"]["incident_summary"] == "Initial Gemini summary v1"
        assert mock_client.models.generate_content.call_count == 1

        # 3. force_regenerate=True bypasses cache and calls Gemini again
        r3 = asyncio.run(service.explain_incident(
            user_id="REGEN_USER",
            date="2011-05-23",
            anomaly_score=91.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
            force_regenerate=True,
        ))
        assert r3["source"] == "gemini"
        assert r3["incident_brief"]["incident_summary"] == "Fresh regenerated Gemini summary v2"
        assert mock_client.models.generate_content.call_count == 2

        # 4. force_regenerate=True when Gemini fails falls back locally with source='fallback'
        r4 = asyncio.run(service.explain_incident(
            user_id="REGEN_USER",
            date="2011-05-23",
            anomaly_score=91.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
            force_regenerate=True,
        ))
        assert r4["source"] == "fallback"
        assert mock_client.models.generate_content.call_count == 3


def test_12_retry_on_503_succeeds_with_backoff_and_jitter(sample_incident_data, caplog):
    """12. Verify HTTP 503 UNAVAILABLE retries up to 3 attempts with exponential backoff + jitter and succeeds."""
    import logging
    from google.genai import errors

    service = GeminiThreatExplainer()
    valid_brief = {
        "incident_summary": "Recovered after transient 503 overload",
        "risk_explanation": "Suspicious USB volume",
        "key_indicators": ["unique_devices: 6"],
        "behavioral_story": "User accessed 6 USB devices.",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Verify USB serials"],
        "confidence": "high",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }
    err_503 = errors.ServerError(
        503,
        {"error": {"code": 503, "message": "This model is currently experiencing high demand.", "status": "UNAVAILABLE"}},
    )
    ok_resp = MagicMock()
    ok_resp.text = json.dumps(valid_brief)

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [err_503, err_503, ok_resp]

    sleep_delays = []

    async def fake_sleep(delay):
        sleep_delays.append(delay)

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKeySecret"}), \
         patch("google.genai.Client", return_value=mock_client), \
         patch("app.services.gemini_service.asyncio.sleep", side_effect=fake_sleep), \
         caplog.at_level(logging.INFO, logger="insider_threat.ai"):
        result = asyncio.run(service.explain_incident(
            user_id="RETRY_503_USR",
            date="2011-05-24",
            anomaly_score=92.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "gemini"
    assert result["incident_brief"]["incident_summary"] == "Recovered after transient 503 overload"
    assert mock_client.models.generate_content.call_count == 3
    assert len(sleep_delays) == 2
    assert 0.75 <= sleep_delays[0] <= 1.125
    assert 1.50 <= sleep_delays[1] <= 2.25
    assert sleep_delays[1] > sleep_delays[0]
    assert "attempt 1/3" in caplog.text
    assert "attempt 2/3" in caplog.text
    assert "succeeded" in caplog.text
    assert "AIzaSyValidMockKeySecret" not in caplog.text


def test_13_retry_on_429_succeeds_on_second_attempt(sample_incident_data):
    """13. Verify HTTP 429 rate-limit / RESOURCE_EXHAUSTED error retries and succeeds."""
    from google.genai import errors

    service = GeminiThreatExplainer()
    valid_brief = {
        "incident_summary": "Recovered after transient 429 rate limit",
        "risk_explanation": "Rate-limited retry succeeded",
        "key_indicators": ["files_copied: 45"],
        "behavioral_story": "Elevated file transfers.",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Review DLP logs"],
        "confidence": "medium",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }
    err_429 = errors.ClientError(
        429,
        {"error": {"code": 429, "message": "Quota temporarily exhausted", "status": "RESOURCE_EXHAUSTED"}},
    )
    ok_resp = MagicMock()
    ok_resp.text = json.dumps(valid_brief)

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [err_429, ok_resp]

    sleep_delays = []

    async def fake_sleep(delay):
        sleep_delays.append(delay)

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKeySecret"}), \
         patch("google.genai.Client", return_value=mock_client), \
         patch("app.services.gemini_service.asyncio.sleep", side_effect=fake_sleep):
        result = asyncio.run(service.explain_incident(
            user_id="RETRY_429_USR",
            date="2011-05-25",
            anomaly_score=89.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert result["success"] is True
    assert result["source"] == "gemini"
    assert mock_client.models.generate_content.call_count == 2
    assert len(sleep_delays) == 1


def test_14_exhausted_503_retries_fallback_and_single_persistence(sample_incident_data, caplog):
    """14. Verify 3 failed 503 attempts fall back locally with single DB persistence (no duplicates)."""
    import logging
    from unittest.mock import AsyncMock
    from google.genai import errors
    from app.services.alert_service import AlertService
    from app.services.gemini_service import gemini_service

    err_503 = errors.ServerError(
        503,
        {"error": {"code": 503, "message": "This model is currently experiencing high demand.", "status": "UNAVAILABLE"}},
    )
    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [err_503, err_503, err_503]

    mock_alert_repo = MagicMock()
    mock_alert_repo.get_alert_by_id = AsyncMock(return_value={
        "alert_id": "ALT_RETRY_1",
        "user_id": "EXHAUST_503_USR",
        "date": "2011-05-26",
        "anomaly_score": 94.0,
        "features": sample_incident_data["features"],
        "behavioral_deviations": sample_incident_data["deviations"],
        "model_version": "v1.0-primary-20feat",
    })
    mock_alert_repo.create_or_update_alert = AsyncMock(return_value={})

    mock_brief_repo = MagicMock()
    mock_brief_repo.get_brief = AsyncMock(return_value=None)
    mock_brief_repo.save_brief = AsyncMock(return_value={})

    alert_svc = AlertService(repo=mock_alert_repo, brief_repo=mock_brief_repo)
    cache_key = gemini_service._get_cache_key("EXHAUST_503_USR", "2011-05-26", "v1.0-primary-20feat")
    gemini_service._cache.pop(cache_key, None)

    async def fake_sleep(_delay):
        return None

    try:
        with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKeySecret"}), \
             patch("google.genai.Client", return_value=mock_client), \
             patch("app.services.gemini_service.asyncio.sleep", side_effect=fake_sleep), \
             caplog.at_level(logging.WARNING, logger="insider_threat.ai"):
            res = asyncio.run(alert_svc.explain_alert("ALT_RETRY_1", regenerate=True))
    finally:
        gemini_service._cache.pop(cache_key, None)

    assert res["success"] is True
    assert res["source"] == "fallback"
    assert mock_client.models.generate_content.call_count == 3
    assert mock_brief_repo.save_brief.await_count == 1
    assert mock_alert_repo.create_or_update_alert.await_count == 1
    assert "retries exhausted" in caplog.text.lower()


def test_15_permanent_errors_do_not_retry_and_redact_secrets(sample_incident_data, caplog):
    """15. Verify auth/invalid-key/model-not-found errors skip retries and redact keys from logs."""
    import logging
    from google.genai import errors

    service = GeminiThreatExplainer()
    secret_key = "AIzaSySecretKeyShouldNeverLog"
    err_401 = errors.ClientError(
        401,
        {"error": {"code": 401, "message": f"API key not valid: {secret_key}", "status": "UNAUTHENTICATED"}},
    )
    err_404 = errors.ClientError(
        404,
        {"error": {"code": 404, "message": "models/nonexistent is not found", "status": "NOT_FOUND"}},
    )

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [err_401]
    sleep_mock = MagicMock()

    with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}), \
         patch("google.genai.Client", return_value=mock_client), \
         patch("app.services.gemini_service.asyncio.sleep", side_effect=sleep_mock), \
         caplog.at_level(logging.INFO, logger="insider_threat.ai"):
        r_auth = asyncio.run(service.explain_incident(
            user_id="PERM_401_USR",
            date="2011-05-27",
            anomaly_score=85.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert r_auth["source"] == "fallback"
    assert mock_client.models.generate_content.call_count == 1
    assert sleep_mock.call_count == 0
    assert secret_key not in caplog.text
    assert "[REDACTED_API_KEY]" in caplog.text

    mock_client.models.generate_content.reset_mock()
    mock_client.models.generate_content.side_effect = [err_404]

    with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}), \
         patch("google.genai.Client", return_value=mock_client), \
         patch("app.services.gemini_service.asyncio.sleep", side_effect=sleep_mock):
        r_404 = asyncio.run(service.explain_incident(
            user_id="PERM_404_USR",
            date="2011-05-28",
            anomaly_score=85.0,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert r_404["source"] == "fallback"
    assert mock_client.models.generate_content.call_count == 1
    assert sleep_mock.call_count == 0


def test_16_structured_output_config_and_schema_prompt(sample_incident_data):
    """16. Verify GenerateContentConfig passes response_schema=IncidentBriefSchema and prompt specifies exact fields."""
    service = GeminiThreatExplainer()
    valid_brief = {
        "incident_summary": "EIS0041 exhibited elevated anomalous USB and login activity.",
        "risk_explanation": "Potential unauthorized removable-media data staging.",
        "key_indicators": ["unique_devices: 6", "files_copied: 45"],
        "behavioral_story": "User connected multiple removable devices on 2010-06-15.",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Audit endpoint USB serial logs"],
        "confidence": "HIGH",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.text = json.dumps(valid_brief)
    captured = {}

    def capture_generate(*args, **kwargs):
        captured["contents"] = kwargs.get("contents", "")
        captured["config"] = kwargs.get("config")
        return mock_resp

    mock_client.models.generate_content.side_effect = capture_generate

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = asyncio.run(service.explain_incident(
            user_id="EIS0041",
            date="2010-06-15",
            anomaly_score=91.4,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert res["source"] == "gemini"
    assert res["incident_brief"]["confidence"] == "high"
    cfg = captured["config"]
    assert cfg.response_mime_type == "application/json"
    assert cfg.response_schema is IncidentBriefSchema
    assert "incident_summary" in captured["contents"]
    assert "recommended_investigation_steps" in captured["contents"]


def test_17_markdown_fenced_and_wrapped_json_parsed_safely(sample_incident_data):
    """17. Verify markdown code-fenced and envelope-wrapped Gemini JSON parses cleanly without fabricating facts."""
    service = GeminiThreatExplainer()
    inner_brief = {
        "incident_summary": "Wrapped brief summary for EIS0041",
        "risk_explanation": "Unusual behavioral spike relative to user baseline",
        "key_indicators": ["files_copied: 45"],
        "behavioral_story": "Multiple transfers within a short window.",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Inspect file transfer audit log"],
        "confidence": " Medium ",
        "disclaimer": "Advisory only.",
    }

    mock_client = MagicMock()
    fenced_resp = MagicMock()
    fenced_resp.text = f"Here is the analysis:\n```JSON\n{json.dumps({'incident_brief': inner_brief})}\n```"
    mock_client.models.generate_content.return_value = fenced_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = asyncio.run(service.explain_incident(
            user_id="EIS0041",
            date="2010-06-16",
            anomaly_score=87.5,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert res["source"] == "gemini"
    assert res["incident_brief"]["incident_summary"] == "Wrapped brief summary for EIS0041"
    assert res["incident_brief"]["confidence"] == "medium"


def test_18_mismatched_schema_missing_fields_falls_back_without_fabrication(sample_incident_data, caplog):
    """18. Verify mismatched Gemini schema (e.g. missing all 7 IncidentBriefSchema fields) triggers fallback, never 'gemini'."""
    import logging

    service = GeminiThreatExplainer()
    # Realistic reproduction of unstructured/mismatched Gemini keys causing 7 Pydantic validation errors
    mismatched_payload = {
        "summary": "User EIS0041 showed unusual activity.",
        "analysis": "Elevated anomalous behavior compared to baseline.",
        "recommendations": ["Review endpoint logs"],
    }

    mock_client = MagicMock()
    bad_resp = MagicMock()
    bad_resp.text = json.dumps(mismatched_payload)
    mock_client.models.generate_content.return_value = bad_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client), \
         caplog.at_level(logging.ERROR, logger="insider_threat.ai"):
        res = asyncio.run(service.explain_incident(
            user_id="EIS0041",
            date="2010-06-17",
            anomaly_score=90.2,
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))

    assert res["success"] is True
    assert res["source"] == "fallback"
    assert mock_client.models.generate_content.call_count == 1
    assert "incident_summary" in caplog.text
    # Ensure deterministic fallback was generated rather than exposing raw mismatched payload
    assert "EIS0041" in res["incident_brief"]["incident_summary"]


def test_20_fallback_not_cached_and_recovers_to_gemini(sample_incident_data):
    """20. Verify transient failure or missing API key fallback is not cached so subsequent calls succeed with Gemini."""
    service = GeminiThreatExplainer()
    recovered_brief = {
        "incident_summary": "Recovered Gemini analysis after transient fallback",
        "risk_explanation": "Elevated file exfiltration telemetry",
        "key_indicators": ["files_copied: 45"],
        "behavioral_story": "User copied 45 files across 6 USB devices.",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Audit removable media logs"],
        "confidence": "high",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }
    mock_resp = MagicMock()
    mock_resp.text = json.dumps(recovered_brief)

    # Case A: Missing API key fallback -> subsequent configured call succeeds with Gemini
    mock_client_a = MagicMock()
    mock_client_a.models.generate_content.return_value = mock_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": ""}):
        res_unconf = asyncio.run(service.explain_incident(
            user_id="RECOVER_KEY_USR",
            date="2011-05-27",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))
    assert res_unconf["source"] == "fallback"
    assert len(service._cache) == 0

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client_a):
        res_conf = asyncio.run(service.explain_incident(
            user_id="RECOVER_KEY_USR",
            date="2011-05-27",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))
    assert res_conf["source"] == "gemini"
    assert res_conf["incident_brief"]["incident_summary"] == recovered_brief["incident_summary"]
    assert mock_client_a.models.generate_content.call_count == 1

    # Case B: Transient API failure fallback -> next request retries Gemini without force_regenerate
    mock_client_b = MagicMock()
    mock_client_b.models.generate_content.side_effect = [
        RuntimeError("Transient upstream outage"),
        mock_resp,
    ]
    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client_b):
        res_fail = asyncio.run(service.explain_incident(
            user_id="RECOVER_ERR_USR",
            date="2011-05-28",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))
        assert res_fail["source"] == "fallback"

        res_retry_ok = asyncio.run(service.explain_incident(
            user_id="RECOVER_ERR_USR",
            date="2011-05-28",
            anomaly_score=sample_incident_data["anomaly_score"],
            features=sample_incident_data["features"],
            deviations=sample_incident_data["deviations"],
        ))
        assert res_retry_ok["source"] == "gemini"
        assert res_retry_ok["incident_brief"]["incident_summary"] == recovered_brief["incident_summary"]
        assert mock_client_b.models.generate_content.call_count == 2


def test_21_changed_evidence_invalidates_stale_cached_explanation(sample_incident_data):
    """21. Verify changing anomaly_score, features, or deviations for same user/date/model_version misses cache."""
    service = GeminiThreatExplainer()

    def _make_resp(summary_text: str):
        r = MagicMock()
        r.text = json.dumps({
            "incident_summary": summary_text,
            "risk_explanation": "Risk explanation",
            "key_indicators": ["files_copied: 45"],
            "behavioral_story": "Story",
            "possible_risk_categories": ["data_exfiltration"],
            "recommended_investigation_steps": ["Step 1"],
            "confidence": "high",
            "disclaimer": "Advisory only.",
        })
        return r

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [
        _make_resp("Brief 1: baseline evidence"),
        _make_resp("Brief 2: updated anomaly_score"),
        _make_resp("Brief 3: updated features"),
        _make_resp("Brief 4: updated deviations"),
    ]

    base_args = {
        "user_id": "EVIDENCE_USR",
        "date": "2011-05-29",
        "anomaly_score": 82.0,
        "features": {"files_copied": 10, "login_count": 3},
        "deviations": [{"feature": "files_copied", "current_value": 10.0, "std_deviation": 2.5}],
        "model_version": "v1.0-primary-20feat",
    }

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        r1 = asyncio.run(service.explain_incident(**base_args))
        assert r1["source"] == "gemini"
        assert r1["incident_brief"]["incident_summary"] == "Brief 1: baseline evidence"

        # Identical evidence (with reordered dict keys) hits cache
        r1_cached = asyncio.run(service.explain_incident(
            **{**base_args, "features": {"login_count": 3, "files_copied": 10}}
        ))
        assert r1_cached["source"] == "cached"
        assert r1_cached["incident_brief"]["incident_summary"] == "Brief 1: baseline evidence"
        assert mock_client.models.generate_content.call_count == 1

        # Changed anomaly_score bypasses stale cache
        r2 = asyncio.run(service.explain_incident(**{**base_args, "anomaly_score": 96.5}))
        assert r2["source"] == "gemini"
        assert r2["incident_brief"]["incident_summary"] == "Brief 2: updated anomaly_score"
        assert mock_client.models.generate_content.call_count == 2

        # Changed features bypasses stale cache
        r3 = asyncio.run(service.explain_incident(
            **{**base_args, "features": {"files_copied": 65, "login_count": 3}}
        ))
        assert r3["source"] == "gemini"
        assert r3["incident_brief"]["incident_summary"] == "Brief 3: updated features"
        assert mock_client.models.generate_content.call_count == 3

        # Changed deviations bypasses stale cache
        r4 = asyncio.run(service.explain_incident(
            **{**base_args, "deviations": [{"feature": "usb_connect_count", "current_value": 8.0, "std_deviation": 7.1}]}
        ))
        assert r4["source"] == "gemini"
        assert r4["incident_brief"]["incident_summary"] == "Brief 4: updated deviations"
        assert mock_client.models.generate_content.call_count == 4


def test_22_api_explain_retries_after_fallback_and_caches_success(sample_incident_data):
    """22. Verify POST /api/v1/ai/explain recovers from fallback to Gemini and caches identical successful calls."""
    from app.core.security import create_access_token
    from app.services.gemini_service import gemini_service

    admin_token = create_access_token(
        data={"sub": "USR_1A59625E", "email": "admin@sentinel.ai", "role": "ADMIN"}
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    payload = {
        "user_id": "API_CACHE_USR",
        "date": "2011-05-30",
        "anomaly_score": 93.4,
        "features": {"files_copied": 45, "unique_devices": 6},
        "deviations": sample_incident_data["deviations"],
    }

    cache_key = gemini_service._get_cache_key(
        payload["user_id"],
        payload["date"],
        "v1.0-primary-20feat",
        anomaly_score=payload["anomaly_score"],
        features=payload["features"],
        deviations=payload["deviations"],
    )
    gemini_service._cache.pop(cache_key, None)

    mock_resp = MagicMock()
    mock_resp.text = json.dumps({
        "incident_summary": "Live Gemini API brief via /ai/explain",
        "risk_explanation": "Multi-device transfer deviation",
        "key_indicators": ["files_copied: 45"],
        "behavioral_story": "Observed elevated USB transfers.",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Check USB DLP logs"],
        "confidence": "high",
        "disclaimer": "Advisory only.",
    })
    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [
        RuntimeError("Simulated initial failure"),
        mock_resp,
    ]

    try:
        with TestClient(app) as client, \
             patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
             patch("google.genai.Client", return_value=mock_client):
            r_fb = client.post("/api/v1/ai/explain", json=payload, headers=headers)
            assert r_fb.status_code == 200
            assert r_fb.json()["source"] == "fallback"

            r_ok = client.post("/api/v1/ai/explain", json=payload, headers=headers)
            assert r_ok.status_code == 200
            assert r_ok.json()["source"] == "gemini"
            assert r_ok.json()["incident_brief"]["incident_summary"] == "Live Gemini API brief via /ai/explain"

            r_cached = client.post("/api/v1/ai/explain", json=payload, headers=headers)
            assert r_cached.status_code == 200
            assert r_cached.json()["source"] == "cached"
            assert r_cached.json()["incident_brief"]["incident_summary"] == "Live Gemini API brief via /ai/explain"
            assert mock_client.models.generate_content.call_count == 2
    finally:
        gemini_service._cache.pop(cache_key, None)
