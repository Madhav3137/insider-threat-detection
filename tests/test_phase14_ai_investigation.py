"""Phase 14A: Advanced Gemini AI Investigation Foundation Test Suite.

Covers all 24 required test specifications:
1. Evidence package construction
2. Correct 20-feature usage
3. Excluded leakage features (job_search_visits, cloud_storage_visits) absent
4. Case investigation endpoint (POST /api/v1/cases/{case_id}/investigate)
5. Gemini success response parsing (mocked)
6. JSON schema validation (CaseInvestigationBriefSchema)
7. Malformed Gemini response handling (graceful fallback)
8. Missing API key behavior
9. API failure handling
10. Timeout handling
11. Fallback generation accuracy
12. Cache retrieval behavior
13. Force regeneration behavior
14. CERT source handling
15. SIMULATOR source handling
16. MIXED source handling
17. Multi-alert case chronological correlation
18. Analyst notes distinction from telemetry
19. RBAC enforcement (VIEWER 403 on POST, 200 on GET; ANALYST/ADMIN allowed)
20. Secret/credential sanitization verification
21. Confidence semantics verification (float 0.0-1.0, interpretation only)
22. Evidence gaps explicitly identified
23. Persistence in MongoDB (case_investigation_briefs)
24. Existing case functionality regression verification
"""

import json
import uuid
import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

from app.main import app
from app.core.security import create_access_token
from app.services.gemini_service import (
    gemini_service,
    PRODUCTION_FEATURES,
    CaseInvestigationBriefSchema,
)
from app.db.repositories import case_brief_repository


# -----------------------------------------------------------------------------
# Test Fixtures & Helpers
# -----------------------------------------------------------------------------

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def get_admin_token() -> str:
    return create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})


def get_analyst_token(client: TestClient) -> str:
    tag = uuid.uuid4().hex[:6]
    r = client.post("/api/v1/auth/register", json={
        "name": f"Analyst {tag}",
        "email": f"analyst_{tag}@sentinel.ai",
        "password": "Password123!",
    })
    if r.status_code == 201:
        return r.json()["access_token"]
    return create_access_token(data={"sub": f"USR_{tag}", "email": f"analyst_{tag}@sentinel.ai", "role": "ANALYST"})


def get_viewer_token(client: TestClient) -> str:
    tag = uuid.uuid4().hex[:6]
    viewer_email = f"viewer_{tag}@sentinel.ai"
    reg = client.post(
        "/api/v1/auth/register",
        json={"name": f"Viewer {tag}", "email": viewer_email, "password": "Password123!"},
    )
    if reg.status_code == 201:
        viewer_id = reg.json()["user"]["user_id"]
        admin_tok = get_admin_token()
        client.patch(
            f"/api/v1/users/{viewer_id}/role",
            json={"role": "VIEWER"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        login = client.post("/api/v1/auth/login", json={"email": viewer_email, "password": "Password123!"})
        return login.json()["access_token"]
    return create_access_token(data={"sub": f"USR_{tag}", "email": viewer_email, "role": "VIEWER"})


def make_mock_gemini_brief():
    return {
        "incident_summary": "Case exhibits high-frequency after-hours file copy activity attributed to user dlm0051.",
        "what_happened": "During non-business hours, multiple USB storage events and file transfers were recorded.",
        "ml_detection_explanation": "Isolation Forest flagged this user-day due to extreme tree depth isolation on usb_connect_count.",
        "key_indicators": [
            {
                "feature": "usb_connect_count",
                "observed_value": 8,
                "baseline_mean": 0.15,
                "z_score": 14.2,
                "interpretation": "Substantial deviation from baseline USB usage.",
            }
        ],
        "behavioral_story": "The user connected external storage outside standard work hours and transferred unusual file volumes.",
        "possible_risk_categories": [
            {
                "category": "unusual_removable_media_activity",
                "evidence": "8 USB connections observed vs normal mean of 0.15.",
                "confidence": 0.88,
            }
        ],
        "evidence_supporting_concern": [
            "usb_connect_count is +14.2σ above historical mean."
        ],
        "evidence_gaps": [
            "File hashes and destination paths are not recorded in available telemetry."
        ],
        "recommended_investigation_steps": [
            "Inspect physical workstation for unauthorized hardware attachments."
        ],
        "analyst_questions": [
            "Was this activity associated with a scheduled system backup?"
        ],
        "confidence": 0.85,
        "disclaimer": "AI-generated investigation assistance. An anomaly does not establish malicious intent.",
    }


# -----------------------------------------------------------------------------
# Unit & Integration Tests (1 to 24)
# -----------------------------------------------------------------------------

def test_1_evidence_package_construction():
    """1. Verify build_structured_evidence_package constructs all required sections."""
    case = {
        "case_id": "CASE-TEST-0001",
        "title": "Test Incident",
        "severity": "CRITICAL",
        "priority": "HIGH",
        "status": "OPEN",
        "source": "CERT",
        "affected_user_ids": ["dlm0051"],
        "notes": [{"author": {"name": "Analyst Alice", "role": "ANALYST"}, "created_at": "2026-09-20T10:00:00Z", "text": "Initial triage started."}],
    }
    alerts = [{
        "alert_id": "ALT-001",
        "date": "2011-04-18",
        "user_id": "dlm0051",
        "anomaly_score": 92.4,
        "severity": "CRITICAL",
        "source": "CERT",
        "features": {"login_count": 5, "usb_connect_count": 8, "total_events": 200},
        "behavioral_deviations": [{"feature": "usb_connect_count", "value": 8, "training_mean": 0.1, "std_deviation": 12.0}],
    }]
    user_profile = {"observation_count": 150, "total_alerts": 2, "risk_score": 75.0, "risk_level": "HIGH"}
    baseline = {"baseline_metrics": [{"feature": "usb_connect_count", "current_value": 8, "mean": 0.1, "std": 0.5, "z_score": 12.0}]}

    pkg = gemini_service.build_structured_evidence_package(
        case=case,
        alerts=alerts,
        user_profile=user_profile,
        baseline=baseline,
        deviations=[{"feature": "usb_connect_count", "value": 8, "training_mean": 0.1, "std_deviation": 12.0}],
    )

    assert "case" in pkg
    assert "user" in pkg
    assert "correlated_alerts" in pkg
    assert "behavioral_features" in pkg
    assert "top_deviations" in pkg
    assert "historical_context" in pkg
    assert "analyst_notes" in pkg
    assert "existing_resolution" in pkg
    assert pkg["case"]["case_id"] == "CASE-TEST-0001"
    assert pkg["user"]["primary_user_id"] == "dlm0051"
    assert len(pkg["correlated_alerts"]) == 1
    assert len(pkg["analyst_notes"]) == 1


def test_2_correct_20_features_used():
    """2. Verify only the 20 authoritative production features are present in behavioral features."""
    assert len(PRODUCTION_FEATURES) == 20
    case = {"case_id": "CASE-TEST-0002", "source": "CERT", "affected_user_ids": ["dlm0051"]}
    alerts = [{
        "alert_id": "ALT-002",
        "date": "2011-04-18",
        "user_id": "dlm0051",
        "features": {f: 1.0 for f in PRODUCTION_FEATURES},
    }]
    pkg = gemini_service.build_structured_evidence_package(case, alerts)
    for feat in pkg["behavioral_features"].keys():
        assert feat in PRODUCTION_FEATURES


def test_3_excluded_leakage_features_absent():
    """3. Verify excluded leakage features (job_search_visits, cloud_storage_visits) are completely absent."""
    case = {"case_id": "CASE-TEST-0003", "source": "CERT", "affected_user_ids": ["dlm0051"]}
    alerts = [{
        "alert_id": "ALT-003",
        "date": "2011-04-18",
        "features": {
            "login_count": 2,
            "job_search_visits": 50,         # LEAKAGE
            "cloud_storage_visits": 100,      # LEAKAGE
            "non_existent_metric": 999,       # INVALID
        },
        "behavioral_deviations": [
            {"feature": "job_search_visits", "value": 50, "std_deviation": 10.0},
            {"feature": "login_count", "value": 2, "std_deviation": 1.5},
        ],
    }]
    pkg = gemini_service.build_structured_evidence_package(case, alerts)
    assert "job_search_visits" not in pkg["behavioral_features"]
    assert "cloud_storage_visits" not in pkg["behavioral_features"]
    assert "non_existent_metric" not in pkg["behavioral_features"]
    for td in pkg["top_deviations"]:
        assert td["feature"] != "job_search_visits"
        assert td["feature"] != "cloud_storage_visits"


def test_4_case_investigation_endpoint_success(client: TestClient):
    """4. Verify POST /api/v1/cases/{case_id}/investigate executes successfully."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    # Create a test case
    cr = client.post("/api/v1/cases", json={
        "title": "Phase 14A Test Case",
        "description": "Validation of AI investigation endpoint",
        "severity": "HIGH",
        "priority": "HIGH",
        "affected_user_ids": ["dlm0051"],
        "source": "CERT",
    }, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    # Call investigate endpoint
    r = client.post(f"/api/v1/cases/{case_id}/investigate", headers=headers)
    assert r.status_code == 200
    data = r.json()
    assert data["case_id"] == case_id
    assert "brief" in data
    assert "incident_summary" in data["brief"]
    assert "what_happened" in data["brief"]
    assert "ml_detection_explanation" in data["brief"]
    assert "confidence" in data["brief"]


def test_5_gemini_success_response_mocked(client: TestClient):
    """5. Verify mocked Gemini API client success response parsing."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={
        "title": "Gemini Mock Test",
        "affected_user_ids": ["dlm0051"],
        "source": "CERT",
    }, headers=headers)
    case_id = cr.json()["case_id"]

    mock_brief = make_mock_gemini_brief()
    mock_resp = MagicMock()
    mock_resp.text = json.dumps(mock_brief)

    mock_client = MagicMock()
    mock_client.models.generate_content.return_value = mock_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "SUCCESS"
        assert data["is_fallback"] is False
        assert data["brief"]["incident_summary"] == mock_brief["incident_summary"]
        assert data["brief"]["confidence"] == 0.85


def test_6_json_schema_validation():
    """6. Verify CaseInvestigationBriefSchema strictly validates structured brief data."""
    valid_data = make_mock_gemini_brief()
    schema_inst = CaseInvestigationBriefSchema.model_validate(valid_data)
    assert schema_inst.confidence == 0.85
    assert len(schema_inst.key_indicators) == 1
    assert schema_inst.key_indicators[0].feature == "usb_connect_count"

    # Verify invalid confidence (> 1.0) raises ValueError
    invalid_data = dict(valid_data)
    invalid_data["confidence"] = 1.5
    with pytest.raises(Exception):
        CaseInvestigationBriefSchema.model_validate(invalid_data)


def test_7_malformed_gemini_response_fallback(client: TestClient):
    """7. Verify malformed Gemini text gracefully falls back without 500 crash."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "Malformed Test", "source": "CERT"}, headers=headers)
    case_id = cr.json()["case_id"]

    mock_resp = MagicMock()
    mock_resp.text = "This is not valid json at all!"
    mock_client = MagicMock()
    mock_client.models.generate_content.return_value = mock_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "FALLBACK"
        assert data["is_fallback"] is True
        assert "AI-generated investigation assistance is unavailable" in data["brief"]["disclaimer"]


def test_8_missing_api_key_fallback(client: TestClient):
    """8. Verify missing API key immediately uses deterministic fallback."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "No Key Test", "source": "CERT"}, headers=headers)
    case_id = cr.json()["case_id"]

    with patch.dict("os.environ", {"GEMINI_API_KEY": ""}):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "FALLBACK"
        assert data["is_fallback"] is True


def test_9_api_failure_fallback(client: TestClient):
    """9. Verify Google GenAI API exception results in deterministic fallback."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "API Failure Test", "source": "CERT"}, headers=headers)
    case_id = cr.json()["case_id"]

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = RuntimeError("Google API Quota Exceeded")

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "FALLBACK"
        assert data["is_fallback"] is True


def test_10_timeout_fallback(client: TestClient):
    """10. Verify timeout error results in deterministic fallback."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "Timeout Test", "source": "CERT"}, headers=headers)
    case_id = cr.json()["case_id"]

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = TimeoutError("Connection to Gemini timed out after 30s")

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "FALLBACK"
        assert data["is_fallback"] is True


def test_11_fallback_generation_accuracy():
    """11. Verify fallback generation accurately populates key indicators and steps."""
    evidence_pkg = {
        "case": {"case_id": "CASE-FB-TEST", "source": "CERT"},
        "user": {"primary_user_id": "dlm0051"},
        "correlated_alerts": [{"date": "2011-04-18", "anomaly_score": 90.0}],
        "top_deviations": [
            {"feature": "usb_connect_count", "observed_value": 5, "baseline_mean": 0.1, "z_score": 9.5},
            {"feature": "after_hours_login_count", "observed_value": 3, "baseline_mean": 0.0, "z_score": 6.2},
        ],
    }
    fb = gemini_service.generate_case_fallback_brief(evidence_pkg)
    assert "dlm0051" in fb["incident_summary"]
    assert len(fb["key_indicators"]) == 2
    assert len(fb["recommended_investigation_steps"]) >= 3
    assert len(fb["analyst_questions"]) >= 2
    assert fb["confidence"] == 0.75
    assert "AI-generated investigation assistance is unavailable" in fb["disclaimer"]


def test_12_cache_behavior(client: TestClient):
    """12. Verify second call without force_regenerate returns cached brief."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "Cache Test Case", "source": "CERT"}, headers=headers)
    case_id = cr.json()["case_id"]

    # First call generates
    r1 = client.post(f"/api/v1/cases/{case_id}/investigate", headers=headers)
    assert r1.status_code == 200
    assert r1.json()["cached"] is False

    # Second call returns cached
    r2 = client.post(f"/api/v1/cases/{case_id}/investigate", headers=headers)
    assert r2.status_code == 200
    assert r2.json()["cached"] is True


def test_13_force_regeneration(client: TestClient):
    """13. Verify force_regenerate=True bypasses cache."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "Force Regen Test Case", "source": "CERT"}, headers=headers)
    case_id = cr.json()["case_id"]

    client.post(f"/api/v1/cases/{case_id}/investigate", headers=headers)
    r_force = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
    assert r_force.status_code == 200
    assert r_force.json()["cached"] is False


def test_14_cert_source_handling():
    """14. Verify CERT source is explicitly described as CERT benchmark telemetry."""
    case = {"case_id": "CASE-CERT", "source": "CERT", "is_simulated": False}
    pkg = gemini_service.build_structured_evidence_package(case, [])
    assert pkg["case"]["source"] == "CERT"
    assert "CERT insider threat dataset" in pkg["case"]["telemetry_source_context"]


def test_15_simulator_source_handling():
    """15. Verify SIMULATOR source is explicitly marked as synthetic demonstration data."""
    case = {"case_id": "CASE-SIM", "source": "SIMULATOR", "is_simulated": True}
    pkg = gemini_service.build_structured_evidence_package(case, [])
    assert pkg["case"]["source"] == "SIMULATOR"
    assert "Synthetic simulation telemetry" in pkg["case"]["telemetry_source_context"]


def test_16_mixed_source_handling():
    """16. Verify MIXED source explicitly notes combination of real and simulated telemetry."""
    case = {"case_id": "CASE-MIXED", "source": "MIXED", "is_simulated": False}
    pkg = gemini_service.build_structured_evidence_package(case, [])
    assert pkg["case"]["source"] == "MIXED"
    assert "Mixed evidence package" in pkg["case"]["telemetry_source_context"]


def test_17_multi_alert_case_correlation():
    """17. Verify multiple alerts are sorted chronologically and correlated."""
    case = {"case_id": "CASE-MULTI", "source": "CERT", "affected_user_ids": ["dlm0051"]}
    alerts = [
        {"alert_id": "ALT-3", "date": "2011-04-20", "anomaly_score": 85.0, "severity": "HIGH"},
        {"alert_id": "ALT-1", "date": "2011-04-18", "anomaly_score": 75.0, "severity": "MEDIUM"},
        {"alert_id": "ALT-2", "date": "2011-04-19", "anomaly_score": 92.0, "severity": "CRITICAL"},
    ]
    pkg = gemini_service.build_structured_evidence_package(case, alerts)
    dates = [a["date"] for a in pkg["correlated_alerts"]]
    assert dates == ["2011-04-18", "2011-04-19", "2011-04-20"]


def test_18_analyst_notes_distinction():
    """18. Verify analyst notes are separated from telemetry and clearly attributed."""
    case = {
        "case_id": "CASE-NOTES",
        "source": "CERT",
        "notes": [
            {
                "author": {"name": "Bob Analyst", "role": "ANALYST"},
                "created_at": "2026-09-20T12:00:00Z",
                "text": "User claims they worked late on quarterly audit.",
            }
        ],
    }
    pkg = gemini_service.build_structured_evidence_package(case, [])
    assert len(pkg["analyst_notes"]) == 1
    assert pkg["analyst_notes"][0]["author_name"] == "Bob Analyst"
    assert "quarterly audit" in pkg["analyst_notes"][0]["note_text"]


def test_19_rbac_enforcement(client: TestClient):
    """19. Verify RBAC permissions: VIEWER 403 on POST, 200 on GET after brief exists."""
    admin_tok = get_admin_token()
    viewer_tok = get_viewer_token(client)
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "RBAC Brief Test", "source": "CERT"}, headers=admin_hdr)
    case_id = cr.json()["case_id"]

    # VIEWER cannot trigger POST generation
    post_res = client.post(f"/api/v1/cases/{case_id}/investigate", headers=viewer_hdr)
    assert post_res.status_code == 403

    # ADMIN generates brief
    admin_res = client.post(f"/api/v1/cases/{case_id}/investigate", headers=admin_hdr)
    assert admin_res.status_code == 200

    # VIEWER can view existing generated brief via GET
    get_res = client.get(f"/api/v1/cases/{case_id}/investigate", headers=viewer_hdr)
    assert get_res.status_code == 200
    assert get_res.json()["case_id"] == case_id


def test_20_secret_sanitization():
    """20. Verify credentials and secrets are completely stripped from evidence package."""
    case = {
        "case_id": "CASE-SAN",
        "source": "CERT",
        "password": "SuperSecretPassword123!",
        "jwt_token": "eyJhbGciOi...",
        "api_key": "AIzaSySecretApiKey",
        "mongodb_uri": "mongodb://admin:pass@localhost",
    }
    alerts = [{
        "alert_id": "ALT-SAN",
        "date": "2011-04-18",
        "auth_header": "Bearer secret_token",
        "features": {"login_count": 5},
    }]
    pkg = gemini_service.build_structured_evidence_package(case, alerts)
    pkg_str = json.dumps(pkg)
    assert "SuperSecretPassword123!" not in pkg_str
    assert "eyJhbGciOi" not in pkg_str
    assert "AIzaSySecretApiKey" not in pkg_str
    assert "admin:pass" not in pkg_str
    assert "Bearer secret_token" not in pkg_str


def test_21_confidence_semantics():
    """21. Verify confidence is a float between 0.0 and 1.0 representing interpretation confidence."""
    fb = gemini_service.generate_case_fallback_brief({"case": {}, "user": {}, "correlated_alerts": [], "top_deviations": []})
    assert isinstance(fb["confidence"], float)
    assert 0.0 <= fb["confidence"] <= 1.0


def test_22_evidence_gaps_identified():
    """22. Verify explicit evidence gaps are identified in generated briefs."""
    fb = gemini_service.generate_case_fallback_brief({"case": {}, "user": {}, "correlated_alerts": [], "top_deviations": []})
    assert len(fb["evidence_gaps"]) >= 2
    gaps_str = " ".join(fb["evidence_gaps"])
    assert "Process execution" in gaps_str or "command-line" in gaps_str or "badge access" in gaps_str


def test_23_persistence_in_mongodb(client: TestClient):
    """23. Verify brief document persists and retrieves properly from case_brief_repository and DB."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    # 1. Create a case
    cr = client.post("/api/v1/cases", json={"title": "Persistence Test Case", "source": "CERT"}, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    # 2. Call investigate endpoint
    inv_res = client.post(f"/api/v1/cases/{case_id}/investigate", headers=headers)
    assert inv_res.status_code == 200
    assert inv_res.json()["case_id"] == case_id

    # 3. Retrieve directly via GET /cases/{case_id}/investigate
    get_res = client.get(f"/api/v1/cases/{case_id}/investigate", headers=headers)
    assert get_res.status_code == 200
    data = get_res.json()
    assert data["case_id"] == case_id
    assert data["brief"]["incident_summary"] != ""
    assert data["cached"] is True



def test_24_existing_case_functionality_regression(client: TestClient):
    """24. Verify case lifecycle (status updates, notes, timeline) continues working without regression."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}

    # 1. Create case
    cr = client.post("/api/v1/cases", json={
        "title": "Regression Check Case",
        "severity": "HIGH",
        "priority": "HIGH",
        "source": "CERT",
    }, headers=headers)
    assert cr.status_code == 201
    cid = cr.json()["case_id"]
    assert cr.json()["status"] == "OPEN"

    # 2. Transition status: OPEN -> INVESTIGATING
    tr = client.patch(f"/api/v1/cases/{cid}/status", json={"status": "INVESTIGATING"}, headers=headers)
    assert tr.status_code == 200
    assert tr.json()["status"] == "INVESTIGATING"

    # 3. Add note
    nr = client.post(f"/api/v1/cases/{cid}/notes", json={"text": "Regression test note."}, headers=headers)
    assert nr.status_code == 200
    assert len(nr.json()["notes"]) == 1

    # 4. Detail check
    dr = client.get(f"/api/v1/cases/{cid}", headers=headers)
    assert dr.status_code == 200
    assert len(dr.json()["timeline"]) >= 2


def test_25_manual_unlinked_case_attribution_and_no_synthetic_features():
    """25. Verify manual unlinked cases report 'Not attributed' and omit fabricated key_indicators."""
    case = {"case_id": "CASE-MANUAL-001", "source": "MANUAL", "is_simulated": False, "affected_user_ids": []}
    pkg = gemini_service.build_structured_evidence_package(case, [])
    assert pkg["case"]["source"] == "MANUAL"
    assert pkg["user"]["primary_user_id"] == "Not attributed"
    assert pkg["user"]["user_type"] == "UNATTRIBUTED"

    fb = gemini_service.generate_case_fallback_brief(pkg, retrieved_chunks=[])
    assert fb["key_indicators"] == []
    assert "not attributed" in fb["incident_summary"].lower()


def test_26_gemini_config_passes_response_schema_and_strict_contract(client: TestClient):
    """26. Verify investigate_case passes response_schema=CaseInvestigationBriefSchema and parses direct structured JSON."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}
    cr = client.post("/api/v1/cases", json={"title": "Schema Contract Test", "source": "MANUAL"}, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    mock_brief = make_mock_gemini_brief()
    mock_resp = MagicMock()
    mock_resp.text = json.dumps(mock_brief)
    captured = {}

    def fake_generate_content(**kwargs):
        captured["config"] = kwargs.get("config")
        captured["contents"] = kwargs.get("contents", "")
        return mock_resp

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = fake_generate_content

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "SUCCESS"
        assert data["is_fallback"] is False
        assert data["brief"]["incident_summary"] == mock_brief["incident_summary"]
        assert captured["config"] is not None
        assert captured["config"].response_schema is CaseInvestigationBriefSchema
        assert captured["config"].response_mime_type == "application/json"
        assert "investigation_brief" in captured["contents"]


def test_27_gemini_wrapped_investigation_brief_unwrapped_safely(client: TestClient):
    """27. Verify wrapped {"investigation_brief": {...}} markdown-fenced responses unwrap cleanly and pass strict validation."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}
    cr = client.post("/api/v1/cases", json={"title": "Wrapped Brief Test", "source": "MANUAL"}, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    wrapped_payload = {
        "investigation_brief": make_mock_gemini_brief(),
    }
    mock_resp = MagicMock()
    mock_resp.text = f"```json\n{json.dumps(wrapped_payload)}\n```"

    mock_client = MagicMock()
    mock_client.models.generate_content.return_value = mock_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "SUCCESS"
        assert data["is_fallback"] is False
        assert data["brief"]["incident_summary"] == wrapped_payload["investigation_brief"]["incident_summary"]
        assert len(data["brief"]["key_indicators"]) == 1


def test_28_gemini_missing_required_fields_triggers_fallback_not_fabrication(client: TestClient):
    """28. Verify incomplete Gemini JSON missing required fields fails validation and uses fallback safely."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}
    cr = client.post("/api/v1/cases", json={"title": "Missing Fields Test", "source": "MANUAL"}, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    incomplete_payload = {
        "investigation_brief": {
            "what_happened": "Only partial text returned.",
            # missing required incident_summary, ml_detection_explanation, behavioral_story
        }
    }
    mock_resp = MagicMock()
    mock_resp.text = json.dumps(incomplete_payload)

    mock_client = MagicMock()
    mock_client.models.generate_content.return_value = mock_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "FALLBACK"
        assert data["is_fallback"] is True
        assert data["brief"]["key_indicators"] == []


def test_29_gemini_invalid_json_triggers_fallback(client: TestClient):
    """29. Verify malformed non-JSON Gemini response triggers fallback safely without crashing."""
    admin_tok = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_tok}"}
    cr = client.post("/api/v1/cases", json={"title": "Invalid JSON Test", "source": "MANUAL"}, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    mock_resp = MagicMock()
    mock_resp.text = "```json\n{bad json: [unclosed\n```"

    mock_client = MagicMock()
    mock_client.models.generate_content.return_value = mock_resp

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaMockValidKey123"}), \
         patch("google.genai.Client", return_value=mock_client):
        res = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "FALLBACK"
        assert data["is_fallback"] is True


def test_30_no_telemetry_or_zero_alert_metrics_does_not_promote_longitudinal_noise():
    """30. Verify alert with 0 features/deviations ignores LOW longitudinal profile noise instead of reporting 8 deviations."""
    case = {
        "case_id": "CASE-20261204-0303",
        "source": "CERT",
        "is_simulated": False,
        "affected_user_ids": ["EIS0041"],
    }
    alerts = [{
        "alert_id": "6aafe17357b45df09f160a99",
        "date": "2010-06-15",
        "user_id": "EIS0041",
        "anomaly_score": 97.2,
        "severity": "CRITICAL",
        "source": "CERT",
        "features": {},
        "behavioral_deviations": [],
    }]
    # Simulate 20-feature user_analytics_service payload where max z_score is 1.49 (signal=LOW)
    longitudinal_low_noise = [
        {"feature": f, "current_value": 5.0, "baseline_mean": 4.0, "z_score": 1.1 if f != "login_count" else 1.49, "direction": "ABOVE_BASELINE", "signal": "LOW"}
        for f in PRODUCTION_FEATURES[:12]
    ]

    pkg = gemini_service.build_structured_evidence_package(
        case=case,
        alerts=alerts,
        deviations=longitudinal_low_noise,
    )
    assert pkg["telemetry_status"]["evaluated_deviations_count"] == 0
    assert pkg["telemetry_status"]["has_granular_feature_telemetry"] is False
    assert pkg["top_deviations"] == []

    # Same with no alerts at all + LOW longitudinal noise
    pkg_no_alerts = gemini_service.build_structured_evidence_package(
        case={"case_id": "CASE-EMPTY-TELEM", "source": "MANUAL", "affected_user_ids": []},
        alerts=[],
        deviations=longitudinal_low_noise,
    )
    assert pkg_no_alerts["top_deviations"] == []


def test_31_fallback_without_deviations_reports_zero_deviations_and_no_fabricated_channels():
    """31. Verify fallback for 0 evaluated metrics states 0 deviations accurately and avoids fake USB/email evidence."""
    case = {
        "case_id": "CASE-20261204-0303",
        "source": "CERT",
        "is_simulated": False,
        "affected_user_ids": ["EIS0041"],
    }
    alerts = [{
        "alert_id": "6aafe17357b45df09f160a99",
        "date": "2010-06-15",
        "user_id": "EIS0041",
        "anomaly_score": 97.2,
        "severity": "CRITICAL",
        "source": "CERT",
        "features": {},
        "behavioral_deviations": [],
    }]
    pkg = gemini_service.build_structured_evidence_package(case=case, alerts=alerts, deviations=[])
    fb = gemini_service.generate_case_fallback_brief(pkg, retrieved_chunks=[])

    assert fb["key_indicators"] == []
    assert "0 statistical behavioral feature deviation(s)" in fb["incident_summary"]
    assert "97.2" in fb["incident_summary"]
    assert "0 per-feature behavioral metrics" in fb["what_happened"]
    assert "8 key behavioral" not in fb["incident_summary"]
    assert "8 statistical deviations" not in fb["behavioral_story"]
    assert not any("USB serial numbers" in step for step in fb["recommended_investigation_steps"])
    assert not any("outbound email recipients" in step.lower() for step in fb["recommended_investigation_steps"])
    assert fb["confidence"] == 0.40
    assert "97.2" in fb["ml_detection_explanation"]
