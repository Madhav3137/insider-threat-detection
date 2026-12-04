"""Unit and Integration Tests for Phase 6 FastAPI Backend and MongoDB Layer.

Covers all 12 required test specifications:
1. Health endpoint
2. Model info endpoint
3. Prediction endpoint
4. Alert creation
5. Alert retrieval
6. Alert filtering
7. Alert status update
8. Alert statistics
9. Duplicate alert prevention
10. Gemini incident explanation route
11. MongoDB unavailable behavior
12. Invalid request handling
"""

import sys
import pytest
from pathlib import Path
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient

# Add project root and backend directory to path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.main import app
from app.db.repositories import (
    AlertRepository,
    DatabaseNotAvailableException,
)
from app.services.alert_service import AlertService
from app.core.security import create_access_token


def get_test_auth_headers(role="ADMIN"):
    token = create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": role})
    return {"Authorization": f"Bearer {token}"}
# -----------------------------------------------------------------------------
# Fixtures & In-Memory Mock Repository
# -----------------------------------------------------------------------------

class MockAlertRepository:
    """In-memory mock of AlertRepository to enable deterministic, isolated unit tests."""

    def __init__(self):
        self.alerts = {}
        self.briefs = {}
        self._id_counter = 1

    async def create_or_update_alert(self, alert_data):
        user_id = alert_data["user_id"]
        date = alert_data["date"]
        model_version = alert_data.get("model_version", "v1.0-primary-20feat")
        key = f"{user_id}:{date}:{model_version}"

        if key in self.alerts:
            # Update existing
            doc = self.alerts[key]
            doc.update(alert_data)
            doc["updated_at"] = "2026-09-18T00:00:00Z"
            return doc
        else:
            # Create new
            alert_id = f"mock_alert_{self._id_counter}"
            self._id_counter += 1
            doc = dict(alert_data)
            doc["alert_id"] = alert_id
            doc["_id"] = alert_id
            doc["created_at"] = "2026-09-18T00:00:00Z"
            doc["updated_at"] = "2026-09-18T00:00:00Z"
            self.alerts[key] = doc
            return doc

    async def get_alerts(self, status=None, severity=None, user_id=None, start_date=None, end_date=None, page=1, limit=20):
        matched = list(self.alerts.values())
        if status:
            matched = [a for a in matched if a.get("status") == status.upper()]
        if severity:
            matched = [a for a in matched if a.get("severity") == severity.upper()]
        if user_id:
            matched = [a for a in matched if a.get("user_id", "").startswith(user_id)]
        if start_date:
            matched = [a for a in matched if a.get("date", "") >= start_date]
        if end_date:
            matched = [a for a in matched if a.get("date", "") <= end_date]

        matched.sort(key=lambda x: x.get("anomaly_score", 0.0), reverse=True)
        total = len(matched)
        skip = (page - 1) * limit
        items = matched[skip : skip + limit]
        return items, total

    async def get_alert_by_id(self, alert_id):
        for doc in self.alerts.values():
            if doc.get("alert_id") == alert_id or doc.get("_id") == alert_id:
                return dict(doc)
        return None

    async def update_status(self, alert_id, new_status):
        for doc in self.alerts.values():
            if doc.get("alert_id") == alert_id or doc.get("_id") == alert_id:
                doc["status"] = new_status.upper()
                doc["updated_at"] = "2026-09-18T00:01:00Z"
                return dict(doc)
        return None

    async def get_stats(self):
        total = len(self.alerts)
        status_counts = {"OPEN": 0, "INVESTIGATING": 0, "RESOLVED": 0, "FALSE_POSITIVE": 0}
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        dates = {}

        for doc in self.alerts.values():
            st = doc.get("status", "OPEN")
            status_counts[st] = status_counts.get(st, 0) + 1
            sev = doc.get("severity", "LOW")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            d = doc.get("date", "")
            dates[d] = dates.get(d, 0) + 1

        return {
            "total_alerts": total,
            "open_alerts": status_counts["OPEN"],
            "investigating_alerts": status_counts["INVESTIGATING"],
            "resolved_alerts": status_counts["RESOLVED"],
            "false_positives": status_counts["FALSE_POSITIVE"],
            "high_severity": severity_counts["HIGH"] + severity_counts["CRITICAL"],
            "medium_severity": severity_counts["MEDIUM"],
            "low_severity": severity_counts["LOW"],
            "alerts_by_date": [{"date": k, "count": v} for k, v in sorted(dates.items())],
        }


# -----------------------------------------------------------------------------
# Test 1: Health Endpoint
# -----------------------------------------------------------------------------

def test_1_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "ml_model" in data
        assert "mongodb" in data
        assert "gemini" in data
        assert "version" in data


# -----------------------------------------------------------------------------
# Test 2: Model Info Endpoint
# -----------------------------------------------------------------------------

def test_2_model_info_endpoint():
    with TestClient(app) as client:
        response = client.get("/api/v1/model/info", headers=get_test_auth_headers())
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "active"
        assert data["n_features"] == 20
        assert "login_count" in data["feature_names"]
        assert "files_copied" in data["feature_names"]
        assert "parameters" in data
        assert "training_date_range" in data


# -----------------------------------------------------------------------------
# Test 3: Prediction Endpoint
# -----------------------------------------------------------------------------

def test_3_prediction_endpoint():
    with TestClient(app) as client:
        payload = {
            "user_id": "TEST_USER_99",
            "date": "2011-04-10",
            "features": {
                "weekend_login_count": 6.0,
                "after_hours_email_count": 25.0,
                "files_copied": 50.0,
                "usb_connect_count": 10.0,
            },
        }
        response = client.post("/api/v1/detection/predict", json=payload, headers=get_test_auth_headers())
        assert response.status_code == 200
        data = response.json()
        assert data["user_id"] == "TEST_USER_99"
        assert 0.0 <= data["anomaly_score"] <= 100.0
        assert isinstance(data["is_anomaly"], bool)
        assert data["severity"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        assert isinstance(data["deviations"], list)


# -----------------------------------------------------------------------------
# Test 4: Alert Creation
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_4_alert_creation():
    mock_repo = MockAlertRepository()
    service = AlertService(repo=mock_repo)

    alert_data = {
        "user_id": "EMP1001",
        "date": "2011-05-01",
        "anomaly_score": 88.5,
        "severity": "HIGH",
        "status": "OPEN",
        "features": {"files_copied": 20.0},
        "behavioral_deviations": [{"feature": "files_copied", "z_score": 5.2}],
    }
    created = await service.create_alert(alert_data)
    assert created["alert_id"] == "mock_alert_1"
    assert created["user_id"] == "EMP1001"
    assert created["severity"] == "HIGH"
    assert created["status"] == "OPEN"


# -----------------------------------------------------------------------------
# Test 5: Alert Retrieval & Pagination
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_5_alert_retrieval_and_pagination():
    mock_repo = MockAlertRepository()
    service = AlertService(repo=mock_repo)

    # Populate 5 dummy alerts
    for i in range(5):
        await service.create_alert({
            "user_id": f"EMP{i}",
            "date": f"2011-05-0{i+1}",
            "anomaly_score": 50.0 + (i * 10),
            "severity": "HIGH",
        })

    result = await service.get_alerts(page=1, limit=2)
    assert result["total"] == 5
    assert len(result["items"]) == 2
    assert result["page"] == 1
    assert result["pages"] == 3


# -----------------------------------------------------------------------------
# Test 6: Alert Filtering
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_6_alert_filtering():
    mock_repo = MockAlertRepository()
    service = AlertService(repo=mock_repo)

    await service.create_alert({"user_id": "ALPHA", "date": "2011-04-01", "anomaly_score": 90.0, "severity": "CRITICAL", "status": "OPEN"})
    await service.create_alert({"user_id": "BETA", "date": "2011-04-05", "anomaly_score": 70.0, "severity": "MEDIUM", "status": "RESOLVED"})

    # Filter by status
    resolved = await service.get_alerts(status="RESOLVED")
    assert resolved["total"] == 1
    assert resolved["items"][0]["user_id"] == "BETA"

    # Filter by severity
    critical = await service.get_alerts(severity="CRITICAL")
    assert critical["total"] == 1
    assert critical["items"][0]["user_id"] == "ALPHA"

    # Filter by user_id
    alpha = await service.get_alerts(user_id="ALP")
    assert alpha["total"] == 1
    assert alpha["items"][0]["user_id"] == "ALPHA"


# -----------------------------------------------------------------------------
# Test 7: Alert Status Update
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_7_alert_status_update():
    mock_repo = MockAlertRepository()
    service = AlertService(repo=mock_repo)

    doc = await service.create_alert({"user_id": "GAMMA", "date": "2011-05-10", "anomaly_score": 85.0})
    alert_id = doc["alert_id"]

    # Update to INVESTIGATING
    updated = await service.update_alert_status(alert_id, "INVESTIGATING")
    assert updated is not None
    assert updated["status"] == "INVESTIGATING"

    # Update to FALSE_POSITIVE
    updated2 = await service.update_alert_status(alert_id, "FALSE_POSITIVE")
    assert updated2 is not None
    assert updated2["status"] == "FALSE_POSITIVE"

    # Reject invalid status
    with pytest.raises(ValueError, match="Invalid status"):
        await service.update_alert_status(alert_id, "MALICIOUS_HACKER")


# -----------------------------------------------------------------------------
# Test 8: Alert Statistics
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_8_alert_statistics():
    mock_repo = MockAlertRepository()
    service = AlertService(repo=mock_repo)

    await service.create_alert({"user_id": "U1", "date": "2011-05-01", "severity": "HIGH", "status": "OPEN"})
    await service.create_alert({"user_id": "U2", "date": "2011-05-01", "severity": "HIGH", "status": "INVESTIGATING"})
    await service.create_alert({"user_id": "U3", "date": "2011-05-02", "severity": "LOW", "status": "RESOLVED"})

    stats = await service.get_alert_stats()
    assert stats["total_alerts"] == 3
    assert stats["open_alerts"] == 1
    assert stats["investigating_alerts"] == 1
    assert stats["resolved_alerts"] == 1
    assert stats["high_severity"] == 2
    assert stats["low_severity"] == 1
    assert len(stats["alerts_by_date"]) == 2


# -----------------------------------------------------------------------------
# Test 9: Duplicate Alert Prevention
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_9_duplicate_alert_prevention():
    mock_repo = MockAlertRepository()
    service = AlertService(repo=mock_repo)

    data = {
        "user_id": "DUPLICATE_CHECK",
        "date": "2011-05-15",
        "model_version": "v1.0-primary-20feat",
        "anomaly_score": 75.0,
    }

    doc1 = await service.create_alert(data)
    doc2 = await service.create_alert(data)

    assert doc1["alert_id"] == doc2["alert_id"]
    assert len(mock_repo.alerts) == 1


# -----------------------------------------------------------------------------
# Test 10: Gemini Incident Explanation Route
# -----------------------------------------------------------------------------

def test_10_gemini_incident_explanation_route():
    with TestClient(app) as client:
        # 1. Fetch any existing alert
        r = client.get("/api/v1/alerts?limit=1", headers=get_test_auth_headers())
        if r.status_code == 200 and r.json()["total"] > 0:
            alert = r.json()["items"][0]
            alert_id = alert["alert_id"]

            r_explain = client.post(f"/api/v1/alerts/{alert_id}/explain", headers=get_test_auth_headers())
            assert r_explain.status_code == 200
            data = r_explain.json()
            assert data["success"] is True
            assert data["source"] in ["gemini", "fallback", "cached"]
            assert "incident_brief" in data
            brief = data["incident_brief"]
            assert "incident_summary" in brief
            assert "key_indicators" in brief
            assert "disclaimer" in brief


# -----------------------------------------------------------------------------
# Test 11: MongoDB Unavailable Behavior
# -----------------------------------------------------------------------------

def test_11_mongodb_unavailable_behavior():
    with TestClient(app) as client:
        # Patch alert_service to raise DatabaseNotAvailableException
        with patch("app.api.alert_routes.alert_service.get_alerts", side_effect=DatabaseNotAvailableException("DB offline")):
            r = client.get("/api/v1/alerts", headers=get_test_auth_headers())
            assert r.status_code == 503
            assert "MongoDB service is unavailable" in r.json()["detail"]


# -----------------------------------------------------------------------------
# Test 12: Invalid Request Handling
# -----------------------------------------------------------------------------

def test_12_invalid_request_handling():
    with TestClient(app) as client:
        # Missing required fields for prediction
        r = client.post("/api/v1/detection/predict", json={"user_id": "MISSING_FIELDS"}, headers=get_test_auth_headers())
        assert r.status_code == 422

        # Invalid pagination limit (exceeds max 100)
        r = client.get("/api/v1/alerts?limit=500", headers=get_test_auth_headers())
        assert r.status_code == 422

        # Invalid status enum
        r = client.patch("/api/v1/alerts/some_id/status", json={"status": "INVALID_STATE"}, headers=get_test_auth_headers())
        assert r.status_code == 422


# -----------------------------------------------------------------------------
# Test 13: Alert Incident Brief Regeneration, Cache Bypass & RBAC
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_13_alert_explain_regeneration_bypasses_cache_and_enforces_rbac():
    class MockBriefRepo:
        def __init__(self):
            self.docs = {}

        async def get_brief(self, user_id, date, model_version):
            return self.docs.get(f"{user_id}:{date}:{model_version}")

        async def save_brief(self, user_id, date, model_version, brief_data, source="gemini"):
            key = f"{user_id}:{date}:{model_version}"
            doc = {
                "user_id": user_id,
                "date": date,
                "model_version": model_version,
                "brief": brief_data,
                "source": source,
            }
            self.docs[key] = doc
            return doc

    initial_brief = {
        "incident_summary": "Cached initial summary",
        "risk_explanation": "Cached initial explanation",
        "key_indicators": ["usb_connect_count: 5"],
        "behavioral_story": "Initial story",
        "possible_risk_categories": ["data_exfiltration"],
        "recommended_investigation_steps": ["Check USB logs"],
        "confidence": "medium",
        "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent.",
    }
    fresh_brief = {
        **initial_brief,
        "incident_summary": "Fresh Gemini regenerated summary",
        "confidence": "high",
    }

    mock_repo = MockAlertRepository()
    mock_brief_repo = MockBriefRepo()
    service = AlertService(repo=mock_repo, brief_repo=mock_brief_repo)

    created = await service.create_alert({
        "user_id": "REGEN_TEST_USR",
        "date": "2011-05-10",
        "anomaly_score": 88.5,
        "severity": "CRITICAL",
        "model_version": "v1.0-primary-20feat",
    })
    alert_id = created["alert_id"]

    # Seed brief_repo directly with source='gemini' (simulating prior generation without alert field)
    await mock_brief_repo.save_brief(
        user_id="REGEN_TEST_USR",
        date="2011-05-10",
        model_version="v1.0-primary-20feat",
        brief_data=initial_brief,
        source="gemini",
    )

    with patch(
        "app.services.alert_service.gemini_service.explain_incident",
        new_callable=AsyncMock,
    ) as mock_explain:
        # 1. Non-regenerate DB cache hit returns source='cached' (never 'gemini')
        res_cached = await service.explain_alert(alert_id, regenerate=False)
        assert res_cached["source"] == "cached"
        assert res_cached["incident_brief"]["incident_summary"] == "Cached initial summary"
        assert mock_explain.await_count == 0

        # 2. HTTP route RBAC + regenerate=true bypasses cache
        mock_explain.return_value = {
            "success": True,
            "source": "gemini",
            "incident_brief": fresh_brief,
        }

        async def fake_get_by_id(user_id):
            if user_id == "viewer_id":
                return {"user_id": "viewer_id", "email": "viewer@test.local", "role": "VIEWER", "is_active": True}
            if user_id == "analyst_id":
                return {"user_id": "analyst_id", "email": "analyst@test.local", "role": "ANALYST", "is_active": True}
            return None

        viewer_headers = {
            "Authorization": f"Bearer {create_access_token(data={'sub': 'viewer_id', 'email': 'viewer@test.local', 'role': 'VIEWER'})}"
        }
        analyst_headers = {
            "Authorization": f"Bearer {create_access_token(data={'sub': 'analyst_id', 'email': 'analyst@test.local', 'role': 'ANALYST'})}"
        }

        with patch("app.api.alert_routes.alert_service", service), \
             patch("app.api.deps.user_repository.get_by_id", side_effect=fake_get_by_id):
            with TestClient(app) as client:
                # Unauthenticated is rejected (401)
                r_unauth = client.post(f"/api/v1/alerts/{alert_id}/explain?regenerate=true")
                assert r_unauth.status_code == 401

                # VIEWER is forbidden (403)
                r_viewer = client.post(
                    f"/api/v1/alerts/{alert_id}/explain?regenerate=true",
                    headers=viewer_headers,
                )
                assert r_viewer.status_code == 403

                # ANALYST triggers cache-bypassed regeneration
                r_regen = client.post(
                    f"/api/v1/alerts/{alert_id}/explain?regenerate=true",
                    headers=analyst_headers,
                )
                assert r_regen.status_code == 200
                data_regen = r_regen.json()
                assert data_regen["success"] is True
                assert data_regen["source"] == "gemini"
                assert data_regen["incident_brief"]["incident_summary"] == "Fresh Gemini regenerated summary"
                assert mock_explain.await_count == 1
                assert mock_explain.call_args.kwargs["force_regenerate"] is True

                # Subsequent call without regenerate=true serves newly persisted cache
                r_after = client.post(
                    f"/api/v1/alerts/{alert_id}/explain",
                    headers=analyst_headers,
                )
                assert r_after.status_code == 200
                data_after = r_after.json()
                assert data_after["source"] == "cached"
                assert data_after["incident_brief"]["incident_summary"] == "Fresh Gemini regenerated summary"
                assert mock_explain.await_count == 1
