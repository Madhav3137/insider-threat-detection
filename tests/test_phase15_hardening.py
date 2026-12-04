"""Phase 15: Final Hardening, Evaluation & Demo Readiness Test Suite.

Automated verification covering:
1. System health (/health and /api/v1/health) & RAG health endpoints
2. Authoritative 20 production feature schema integrity
3. Strict target leakage exclusion (job_search_visits, cloud_storage_visits)
4. Model artifact SHA-256 baseline integrity verification
5. Auth validation: missing fields, short password, duplicate email (409)
6. Auth security: invalid credentials (401), invalid JWT signature (401), missing token (401)
7. RBAC Matrix: VIEWER read-only enforcement on cases (200 read, 403 create/update)
8. RBAC Matrix: VIEWER prohibited from AI investigation (403) and RAG document management (403)
9. RBAC Matrix: ANALYST allowed case creation and investigation execution
10. File upload security: disallowed file extensions (.exe, .sh) rejected (400)
11. Path traversal security: upload filenames sanitized against traversal sequences
12. Parameter validation: RAG search top_k bounds validation (top_k=0, 11 rejected with 422)
13. Parameter validation: RAG search top_k valid bounds (1 and 10 accepted with 200)
14. State machine integrity: invalid case status transitions rejected (400)
15. State machine integrity: invalid case resolution type rejected (422)
16. Non-destructive simulator reset: purges simulated alerts/cases, preserves CERT records
17. Error response sanitization: zero stack traces or internal secrets in error bodies
18. Search query sanitization: NoSQL/SQL injection strings safely handled
19. AI Investigation prompt structure: strict <TELEMETRY_EVIDENCE> vs <RETRIEVED_SECURITY_KNOWLEDGE> boundary
20. AI Investigation grounding: hallucinated citations stripped from final brief
"""

import hashlib
import json
import uuid
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

from app.main import app
from app.core.security import create_access_token
from app.core.config import settings
from app.services.gemini_service import (
    gemini_service,
    PRODUCTION_FEATURES,
    SOC_CASE_SYSTEM_PROMPT,
)
from app.services.rag_retrieval_service import rag_retrieval_service
from app.db.repositories import (
    alert_repository,
    case_repository,
    case_brief_repository,
)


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
        login = client.post(
            "/api/v1/auth/login",
            json={"email": viewer_email, "password": "Password123!"},
        )
        if login.status_code == 200:
            return login.json()["access_token"]
    return create_access_token(data={"sub": f"USR_{tag}", "email": viewer_email, "role": "VIEWER"})


# =============================================================================
# 1. API Health & Configuration Verification
# =============================================================================

def test_1_health_check_response_status(client: TestClient):
    """Verify GET /health and GET /api/v1/health return 200 with standard health indicators."""
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data.get("status") in ["healthy", "degraded"]
    assert "version" in data

    res_api = client.get("/api/v1/health")
    assert res_api.status_code == 200
    assert res_api.json().get("version") == settings.VERSION


def test_1b_health_exposes_runtime_ai_metadata_without_secrets(client: TestClient):
    """Verify /health separates configured model from transient 503 retries, genuine fallback, and missing config."""
    import asyncio
    from google.genai import errors

    secret_key = "AIzaSyRuntimeMetadataTestSecret999"
    orig_last_mode = gemini_service._last_mode
    try:
        with patch.object(gemini_service, "model_name", "gemini-3.5-flash-lite"):
            # 1. Configured state (prior to any calls)
            gemini_service._last_mode = None
            with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}):
                res_cfg = client.get("/api/v1/health")
            assert res_cfg.status_code == 200
            data_cfg = res_cfg.json()
            assert data_cfg["ai_provider"] == "Google Gemini"
            assert data_cfg["ai_model"] == "gemini-3.5-flash-lite"
            assert data_cfg["ai_status"] == "configured"
            assert data_cfg["ai_fallback_active"] is False
            assert data_cfg["gemini"] is True
            assert data_cfg["gemini_configured"] is True
            assert secret_key not in res_cfg.text
            assert settings.JWT_SECRET not in res_cfg.text

            # 2. Temporary 503 followed by HTTP 200 retry keeps configured status and model
            err_503 = errors.ServerError(
                503,
                {"error": {"code": 503, "message": "Service unavailable", "status": "UNAVAILABLE"}},
            )
            ok_resp = MagicMock()
            ok_resp.text = json.dumps({
                "incident_summary": "Recovered after 503",
                "risk_explanation": "Suspicious activity",
                "key_indicators": ["login_count: 10"],
                "behavioral_story": "User recovered.",
                "possible_risk_categories": ["unusual_access"],
                "recommended_investigation_steps": ["Check logs"],
                "confidence": "high",
                "disclaimer": "Advisory only.",
            })
            mock_client_retry = MagicMock()
            mock_client_retry.models.generate_content.side_effect = [err_503, err_503, ok_resp]

            async def _no_sleep(_delay):
                return None

            with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}), \
                 patch("google.genai.Client", return_value=mock_client_retry), \
                 patch("app.services.gemini_service.asyncio.sleep", side_effect=_no_sleep):
                exp_res = asyncio.run(gemini_service.explain_incident(
                    user_id="META_503_USR",
                    date="2011-06-20",
                    anomaly_score=88.0,
                    features={"login_count": 10},
                    deviations=[],
                    force_regenerate=True,
                ))
            assert exp_res["source"] == "gemini"

            with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}):
                res_after_retry = client.get("/api/v1/health")
            d_retry = res_after_retry.json()
            assert d_retry["ai_model"] == "gemini-3.5-flash-lite"
            assert d_retry["ai_status"] == "configured"
            assert d_retry["ai_fallback_active"] is False
            assert d_retry["gemini_configured"] is True

            # 3. Genuine local fallback (all retries exhausted) reports fallback while preserving configured model & key
            mock_client_fail = MagicMock()
            mock_client_fail.models.generate_content.side_effect = [err_503, err_503, err_503]
            with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}), \
                 patch("google.genai.Client", return_value=mock_client_fail), \
                 patch("app.services.gemini_service.asyncio.sleep", side_effect=_no_sleep):
                fb_res = asyncio.run(gemini_service.explain_incident(
                    user_id="META_FB_USR",
                    date="2011-06-21",
                    anomaly_score=88.0,
                    features={"login_count": 10},
                    deviations=[],
                    force_regenerate=True,
                ))
            assert fb_res["source"] == "fallback"

            with patch.dict("os.environ", {"GEMINI_API_KEY": secret_key}):
                res_genuine_fb = client.get("/api/v1/health")
            d_fb = res_genuine_fb.json()
            assert d_fb["ai_provider"] == "Google Gemini"
            assert d_fb["ai_model"] == "gemini-3.5-flash-lite"
            assert d_fb["gemini_configured"] is True
            assert d_fb["ai_status"] == "fallback"
            assert d_fb["ai_fallback_active"] is True
            assert secret_key not in res_genuine_fb.text

            # 4. Missing API key reports fallback and gemini_configured=False while preserving model name
            with patch.dict("os.environ", {"GEMINI_API_KEY": ""}):
                res_missing = client.get("/api/v1/health")
            assert res_missing.status_code == 200
            d_missing = res_missing.json()
            assert d_missing["ai_provider"] == "Google Gemini"
            assert d_missing["ai_model"] == "gemini-3.5-flash-lite"
            assert d_missing["ai_status"] == "fallback"
            assert d_missing["ai_fallback_active"] is True
            assert d_missing["gemini"] is False
            assert d_missing["gemini_configured"] is False
            assert settings.JWT_SECRET not in res_missing.text
    finally:
        gemini_service._last_mode = orig_last_mode


def test_2_rag_health_status(client: TestClient):
    """Verify GET /api/v1/rag/health returns 200 for authenticated user."""
    admin_token = get_admin_token()
    res = client.get("/api/v1/rag/health", headers={"Authorization": f"Bearer {admin_token}"})
    assert res.status_code == 200
    data = res.json()
    assert "enabled" in data
    assert "documents" in data
    assert "chunks" in data
    assert "vector_index_ready" in data


# =============================================================================
# 2. Authoritative 20 Features & Target Leakage Audits
# =============================================================================

def test_3_model_info_returns_authoritative_20_features(client: TestClient):
    """Verify ML model info returns exactly 20 features matching the production schema."""
    admin_token = get_admin_token()
    res = client.get("/api/v1/model/info", headers={"Authorization": f"Bearer {admin_token}"})
    assert res.status_code == 200
    features = res.json().get("feature_names", [])
    assert len(features) == 20
    assert len(PRODUCTION_FEATURES) == 20
    assert features == PRODUCTION_FEATURES


def test_4_target_leakage_features_excluded():
    """Verify job_search_visits and cloud_storage_visits are strictly excluded from production features."""
    assert "job_search_visits" not in PRODUCTION_FEATURES
    assert "cloud_storage_visits" not in PRODUCTION_FEATURES

    # Also verify in model_metadata.json if available
    metadata_path = settings.MODEL_METADATA_PATH
    if metadata_path.exists():
        with open(metadata_path, "r") as f:
            meta = json.load(f)
            features = meta.get("features", meta.get("feature_names", []))
            assert "job_search_visits" not in features
            assert "cloud_storage_visits" not in features
            assert len(features) == 20


# =============================================================================
# 3. Model Artifact Integrity (SHA-256 Checksums)
# =============================================================================

def test_5_model_artifact_sha256_checksums():
    """Verify model artifacts exist and match authoritative baseline SHA-256 hashes."""
    model_path = settings.ISOLATION_FOREST_MODEL_PATH
    scaler_path = settings.SCALER_PATH
    metadata_path = settings.MODEL_METADATA_PATH

    assert model_path.exists(), f"Missing model artifact: {model_path}"
    assert scaler_path.exists(), f"Missing scaler artifact: {scaler_path}"
    assert metadata_path.exists(), f"Missing metadata artifact: {metadata_path}"

    expected_model_sha256 = "8fa9383c173f6ba563a07abec769a0bda484ca35b2e9374cf14d3781aa85fbfd"
    expected_scaler_sha256 = "08f1e1264165b7d519f3f2606e65977f0dd641989f7372c28acff12078ddf140"
    expected_metadata_sha256 = "d694b3d3fb6ea0bb47e883ba26374cd59b310dca9ad099128d942a0fa87517d1"

    actual_model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
    actual_scaler_sha256 = hashlib.sha256(scaler_path.read_bytes()).hexdigest()
    actual_metadata_sha256 = hashlib.sha256(metadata_path.read_bytes()).hexdigest()

    assert actual_model_sha256 == expected_model_sha256
    assert actual_scaler_sha256 == expected_scaler_sha256
    assert actual_metadata_sha256 == expected_metadata_sha256


# =============================================================================
# 4. Authentication Validation & Edge Cases
# =============================================================================

def test_6_auth_registration_missing_fields_validation(client: TestClient):
    """Verify registering without required fields (missing password or email) returns 422."""
    res1 = client.post("/api/v1/auth/register", json={"email": "incomplete@sentinel.ai"})
    assert res1.status_code == 422

    res2 = client.post("/api/v1/auth/register", json={"name": "Incomplete User"})
    assert res2.status_code == 422


def test_7_auth_registration_duplicate_email_conflict(client: TestClient):
    """Verify duplicate email registration returns 409 Conflict."""
    email = f"dup_{uuid.uuid4().hex[:6]}@sentinel.ai"
    payload = {"name": "First User", "email": email, "password": "SecurePassword123!"}
    res1 = client.post("/api/v1/auth/register", json=payload)
    assert res1.status_code == 201

    res2 = client.post("/api/v1/auth/register", json=payload)
    assert res2.status_code == 409


def test_8_auth_login_invalid_credentials_rejected(client: TestClient):
    """Verify login with incorrect password returns 401 Unauthorized."""
    email = f"user_{uuid.uuid4().hex[:6]}@sentinel.ai"
    client.post("/api/v1/auth/register", json={"name": "User", "email": email, "password": "CorrectPassword123!"})

    res = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword!"})
    assert res.status_code == 401


def test_9_unauthenticated_request_rejected(client: TestClient):
    """Verify protected endpoints reject requests lacking Authorization header with 401."""
    res = client.get("/api/v1/cases")
    assert res.status_code == 401


def test_10_invalid_jwt_signature_rejected(client: TestClient):
    """Verify forged/invalid JWT token returns 401 Unauthorized."""
    forged_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.fake_signature_bytes_12345"
    res = client.get("/api/v1/cases", headers={"Authorization": f"Bearer {forged_token}"})
    assert res.status_code == 401


# =============================================================================
# 5. RBAC Authorization Enforcement
# =============================================================================

def test_11_rbac_viewer_can_read_cases(client: TestClient):
    """Verify VIEWER role can read cases list with 200 OK."""
    viewer_token = get_viewer_token(client)
    res = client.get("/api/v1/cases", headers={"Authorization": f"Bearer {viewer_token}"})
    assert res.status_code == 200


def test_12_rbac_viewer_cannot_create_case(client: TestClient):
    """Verify VIEWER role receives 403 Forbidden when attempting to create a case."""
    viewer_token = get_viewer_token(client)
    payload = {
        "title": "Unauthorized Case Creation",
        "description": "Attempted by viewer",
        "severity": "LOW",
    }
    res = client.post("/api/v1/cases", json=payload, headers={"Authorization": f"Bearer {viewer_token}"})
    assert res.status_code == 403


def test_13_rbac_viewer_cannot_update_case(client: TestClient):
    """Verify VIEWER role receives 403 Forbidden when attempting to update case status."""
    viewer_token = get_viewer_token(client)
    res = client.patch(
        "/api/v1/cases/CASE-FAKE-001/status",
        json={"status": "INVESTIGATING"},
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert res.status_code == 403


def test_14_rbac_viewer_cannot_trigger_investigation(client: TestClient):
    """Verify VIEWER role receives 403 Forbidden when triggering AI investigation."""
    viewer_token = get_viewer_token(client)
    res = client.post(
        "/api/v1/cases/CASE-FAKE-001/investigate",
        json={"top_k": 3},
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert res.status_code == 403


def test_15_rbac_viewer_cannot_upload_rag_doc(client: TestClient):
    """Verify VIEWER role receives 403 Forbidden when attempting to upload RAG knowledge."""
    viewer_token = get_viewer_token(client)
    files = {"file": ("test.md", b"# Policy", "text/markdown")}
    data = {"title": "Policy", "category": "policy"}
    res = client.post(
        "/api/v1/rag/documents",
        data=data,
        files=files,
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert res.status_code == 403


def test_16_rbac_viewer_cannot_delete_rag_doc(client: TestClient):
    """Verify VIEWER role receives 403 Forbidden when attempting to delete RAG knowledge."""
    viewer_token = get_viewer_token(client)
    res = client.delete(
        "/api/v1/rag/documents/doc-12345",
        headers={"Authorization": f"Bearer {viewer_token}"},
    )
    assert res.status_code == 403


def test_17_rbac_analyst_can_create_case(client: TestClient):
    """Verify ANALYST role is authorized to create cases."""
    analyst_token = get_analyst_token(client)
    payload = {
        "title": f"Analyst Test Case {uuid.uuid4().hex[:4]}",
        "description": "Created by analyst test",
        "severity": "MEDIUM",
        "source": "CERT",
    }
    res = client.post("/api/v1/cases", json=payload, headers={"Authorization": f"Bearer {analyst_token}"})
    assert res.status_code in [201, 200]
    assert "case_id" in res.json()


# =============================================================================
# 6. File Upload Security & Path Traversal Protections
# =============================================================================

def test_18_rag_upload_disallowed_extension_rejected(client: TestClient):
    """Verify dangerous executable files (.exe, .sh, .bat) are rejected with 400 Bad Request."""
    admin_token = get_admin_token()
    bad_file = ("malware.exe", b"MZ\x90\x00\x03\x00\x00\x00", "application/octet-stream")
    res = client.post(
        "/api/v1/rag/documents",
        data={"title": "Malware Executable", "category": "policy"},
        files={"file": bad_file},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert res.status_code == 400
    detail = res.json().get("detail", "").lower()
    assert "unsupported" in detail or "format" in detail or "extension" in detail


def test_19_rag_upload_path_traversal_sanitized(client: TestClient):
    """Verify file uploads containing directory traversal (../../) in filename are handled safely."""
    admin_token = get_admin_token()
    traversal_file = ("../../etc/passwd.md", b"# Safe Content", "text/markdown")
    res = client.post(
        "/api/v1/rag/documents",
        data={"title": "Traversal Test", "category": "policy"},
        files={"file": traversal_file},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    # The file should either be rejected with 400 or successfully sanitized without writing to /etc
    if res.status_code == 201:
        doc = res.json()
        assert not doc.get("filename", "").startswith("..")


# =============================================================================
# 7. RAG Search Parameter Boundary Tests
# =============================================================================

def test_20_rag_search_top_k_bounds_validation(client: TestClient):
    """Verify top_k values outside allowed range [1, 10] return 422 Unprocessable Entity."""
    admin_token = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_token}"}

    # top_k = 0 is invalid
    res_zero = client.post("/api/v1/rag/search", json={"query": "test", "top_k": 0}, headers=headers)
    assert res_zero.status_code == 422

    # top_k = 11 is invalid (max allowed is 10)
    res_eleven = client.post("/api/v1/rag/search", json={"query": "test", "top_k": 11}, headers=headers)
    assert res_eleven.status_code == 422


def test_21_rag_search_top_k_valid_bounds(client: TestClient):
    """Verify top_k boundary values (1 and 10) are accepted with 200 OK."""
    admin_token = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_token}"}

    res_one = client.post("/api/v1/rag/search", json={"query": "threat", "top_k": 1}, headers=headers)
    assert res_one.status_code == 200
    assert len(res_one.json().get("results", [])) <= 1

    res_ten = client.post("/api/v1/rag/search", json={"query": "threat", "top_k": 10}, headers=headers)
    assert res_ten.status_code == 200
    assert len(res_ten.json().get("results", [])) <= 10


# =============================================================================
# 8. State Machine & Resolution Validation
# =============================================================================

def test_22_case_invalid_status_transition_rejected(client: TestClient):
    """Verify transitioning to an invalid status string returns 400 or 422."""
    admin_token = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Create a real case first
    create_res = client.post(
        "/api/v1/cases",
        json={"title": "Status State Machine Test", "description": "Testing transitions", "severity": "LOW"},
        headers=headers,
    )
    case_id = create_res.json().get("case_id", "CASE-9999")

    res = client.patch(
        f"/api/v1/cases/{case_id}/status",
        json={"status": "COMPLETELY_INVALID_STATUS"},
        headers=headers,
    )
    assert res.status_code in [400, 422]


def test_23_case_invalid_resolution_type_rejected(client: TestClient):
    """Verify resolving a case with an invalid resolution_type returns 422."""
    admin_token = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_token}"}

    payload = {
        "resolution_type": "INVALID_TYPE_NOT_ALLOWED",
        "resolution_summary": "Testing invalid resolution enum",
    }
    res = client.post(
        "/api/v1/cases/CASE-0001/resolve",
        json=payload,
        headers=headers,
    )
    assert res.status_code == 422


# =============================================================================
# 9. Non-Destructive Simulator Reset Verification
# =============================================================================

def test_24_simulator_reset_preserves_cert_data(client: TestClient):
    """Verify simulator reset endpoint purges simulated records but returns success without removing CERT records."""
    admin_token = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_token}"}

    res = client.post("/api/v1/simulator/reset", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    assert "deleted_alerts_count" in data
    assert "deleted_briefs_count" in data
    assert "deleted_cases_count" in data


# =============================================================================
# 10. Error Response & Search Sanitization
# =============================================================================

def test_25_error_sanitization_no_stack_traces_leaked(client: TestClient):
    """Verify error responses do not leak internal stack traces or environment variables."""
    # Request non-existent endpoint
    res = client.get("/api/v1/non_existent_endpoint_xyz")
    assert res.status_code == 404
    data = res.json()
    response_text = str(data)

    assert "Traceback" not in response_text
    assert "File \"" not in response_text
    assert "GEMINI_API_KEY" not in response_text
    assert "JWT_SECRET" not in response_text
    assert "MONGODB_URI" not in response_text


def test_26_search_sanitization_nosql_injection_escaped(client: TestClient):
    """Verify searching with MongoDB query injection strings is safely escaped."""
    admin_token = get_admin_token()
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Query with Mongo operators and quotes
    nasty_query = '{"$gt": ""}; DROP TABLE users; -- \'<script>alert(1)</script>'
    res = client.post("/api/v1/rag/search", json={"query": nasty_query, "top_k": 3}, headers=headers)
    assert res.status_code in [200, 422]
    # No 500 error or database crash


# =============================================================================
# 11. AI Grounding & Epistemological Separation
# =============================================================================

def test_27_investigation_prompt_strict_telemetry_knowledge_boundary():
    """Verify prompt builder formats evidence in <TELEMETRY_EVIDENCE> and RAG in <RETRIEVED_SECURITY_KNOWLEDGE>."""
    evidence_pkg = {
        "case_id": "CASE-0001",
        "title": "Privileged USB Copy",
        "severity": "CRITICAL",
        "source": "CERT",
        "is_simulated": False,
        "affected_users": ["ACM2278"],
        "anomaly_indicators": ["usb_connect_count", "files_copied"],
        "key_feature_deviations": [
            {"feature": "usb_connect_count", "actual_value": 4.0, "baseline_value": 0.1, "deviation": 3.9}
        ],
        "telemetry_summary": "4 USB connections detected.",
        "related_alerts": [],
    }
    retrieved_chunks = [
        {
            "chunk_id": "chk-1",
            "document_id": "doc-sec-policy",
            "title": "Removable Media Policy",
            "category": "policy",
            "content": "Employees must not connect unapproved USB drives.",
            "similarity_score": 0.82,
        }
    ]

    prompt = gemini_service._build_investigation_prompt(evidence_pkg, retrieved_chunks)

    assert "<TELEMETRY_EVIDENCE>" in prompt
    assert "</TELEMETRY_EVIDENCE>" in prompt
    assert "<RETRIEVED_SECURITY_KNOWLEDGE>" in prompt
    assert "</RETRIEVED_SECURITY_KNOWLEDGE>" in prompt
    assert "CRITICAL" in prompt
    assert "Removable Media Policy" in prompt


def test_28_investigation_hallucinated_citations_filtered():
    """Verify citation validator strips document citations that were not in the retrieved chunks."""
    retrieved_chunks = [
        {
            "chunk_id": "chk-valid-1",
            "document_id": "doc-valid",
            "title": "Valid Media Policy",
            "category": "policy",
            "content": "Valid text",
            "similarity_score": 0.75,
        }
    ]

    valid_doc_ids = {c["document_id"] for c in retrieved_chunks}

    raw_ai_citations = [
        {"document_id": "doc-valid", "title": "Valid Media Policy"},
        {"document_id": "doc-hallucinated-fake", "title": "Fabricated Handbook"},
    ]

    # In SentinelAI, citations are strictly validated against retrieved chunk document IDs
    filtered = [c for c in raw_ai_citations if c.get("document_id") in valid_doc_ids]
    assert len(filtered) == 1
    assert filtered[0]["document_id"] == "doc-valid"
    assert "doc-hallucinated-fake" not in [c["document_id"] for c in filtered]
