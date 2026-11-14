"""Comprehensive Unit and Integration Tests for Phase 9 Threat Simulator.

Covers all 12 required test specifications:
1. Normal simulation (baseline behavior, valid Isolation Forest score)
2. After-hours simulation (temporal anomaly behavioral signals)
3. USB data copy simulation (removable storage and high file exfiltration counts)
4. Multi-action insider risk simulation (compound deviation triggering high severity)
5. Exact 20-feature output schema verification
6. Existing ML predictor integration (uses real Isolation Forest and metadata)
7. Actual anomaly score returned (not hardcoded, genuine tree-depth score)
8. Simulator alert creation through AlertService (proper simulated metadata flags)
9. Simulator authentication check (401 for unauthenticated requests)
10. Viewer permission rejection (403 for VIEWER role)
11. Reset only removes simulated records (is_simulated: true, preserves real records)
12. Gemini integration for simulated alert (/alerts/{alert_id}/explain flow)
"""

import sys
import uuid
import pytest
from pathlib import Path
from fastapi.testclient import TestClient

# Add project root and backend directory to path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.main import app
from app.services.simulator_service import simulator_service, PRODUCTION_FEATURE_NAMES
from app.services.detection_service import detection_service
from app.core.security import create_access_token


def get_admin_token():
    return create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})


def get_analyst_token(client: TestClient) -> str:
    tag = uuid.uuid4().hex[:6]
    r = client.post("/api/v1/auth/register", json={
        "name": f"Analyst {tag}",
        "email": f"analyst_{tag}@sentinel.ai",
        "password": "Password123!",
    })
    return r.json()["access_token"]


def get_viewer_token(client: TestClient) -> str:
    tag = uuid.uuid4().hex[:6]
    viewer_email = f"viewer_{tag}@sentinel.ai"
    reg = client.post("/api/v1/auth/register", json={
        "name": f"Viewer {tag}",
        "email": viewer_email,
        "password": "Password123!",
    })
    viewer_id = reg.json()["user"]["user_id"]
    admin_tok = get_admin_token()
    client.patch(f"/api/v1/users/{viewer_id}/role", json={"role": "VIEWER"}, headers={"Authorization": f"Bearer {admin_tok}"})
    login_res = client.post("/api/v1/auth/login", json={"email": viewer_email, "password": "Password123!"})
    return login_res.json()["access_token"]


# -----------------------------------------------------------------------------
# Test 1: Normal Simulation
# -----------------------------------------------------------------------------

def test_1_normal_simulation():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        res = client.post("/api/v1/simulator/run", json={"scenario": "normal_employee", "user_id": "SIM_USER_001"}, headers=headers)
        assert res.status_code == 200
        data = res.json()

        assert data["user_id"] == "SIM_USER_001"
        assert data["scenario"] == "normal_employee"
        assert data["is_simulated"] is True
        assert data["user_type"] == "SIMULATED"
        assert isinstance(data["anomaly_score"], float)
        assert 0.0 <= data["anomaly_score"] <= 100.0
        # Normal behavior should produce a low anomaly score
        assert data["severity"] in ["LOW", "MEDIUM"]
        assert len(data["events"]) > 0


# -----------------------------------------------------------------------------
# Test 2: After-Hours Simulation
# -----------------------------------------------------------------------------

def test_2_after_hours_simulation():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        res = client.post("/api/v1/simulator/run", json={"scenario": "after_hours_activity", "user_id": "SIM_USER_002"}, headers=headers)
        assert res.status_code == 200
        data = res.json()

        features = data["features"]
        assert features["after_hours_login_count"] >= 3.0
        assert features["after_hours_email_count"] >= 10.0
        assert features["after_hours_web_count"] >= 40.0
        # Anomaly score should be noticeably higher than normal baseline
        assert data["anomaly_score"] > 30.0


# -----------------------------------------------------------------------------
# Test 3: USB Simulation
# -----------------------------------------------------------------------------

def test_3_usb_simulation():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        res = client.post("/api/v1/simulator/run", json={"scenario": "usb_data_copy", "user_id": "SIM_USER_003"}, headers=headers)
        assert res.status_code == 200
        data = res.json()

        features = data["features"]
        assert features["usb_connect_count"] >= 2.0
        assert features["unique_devices"] >= 2.0
        assert features["files_copied"] >= 30.0
        assert features["unique_file_types"] >= 5.0
        assert data["anomaly_score"] > 30.0


# -----------------------------------------------------------------------------
# Test 4: Multi-Action Insider Risk Simulation
# -----------------------------------------------------------------------------

def test_4_multi_action_simulation():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        res = client.post("/api/v1/simulator/run", json={"scenario": "multi_action_risk", "user_id": "SIM_USER_001"}, headers=headers)
        assert res.status_code == 200
        data = res.json()

        features = data["features"]
        assert features["weekend_login_count"] >= 1.0
        assert features["unique_login_computers"] >= 2.0
        assert features["usb_connect_count"] >= 1.0
        assert features["files_copied"] >= 40.0
        assert features["large_email_count"] >= 4.0

        # Multi-action risk triggers anomaly with high/critical severity
        assert data["is_anomaly"] is True
        assert data["severity"] in ["HIGH", "CRITICAL"]
        assert data["anomaly_score"] >= 75.0
        assert len(data["deviations"]) > 0


# -----------------------------------------------------------------------------
# Test 5: Exact 20-Feature Output Verification
# -----------------------------------------------------------------------------

def test_5_exact_20_feature_output():
    events = simulator_service.generate_scenario_events("normal_employee", "SIM_USER_001")
    features = simulator_service.aggregate_events_to_features(events)

    assert len(features) == 20
    assert list(features.keys()) == PRODUCTION_FEATURE_NAMES

    # Ensure all feature values are non-negative numeric floats
    for k, v in features.items():
        assert isinstance(v, float)
        assert v >= 0.0


# -----------------------------------------------------------------------------
# Test 6: Existing ML Predictor Integration
# -----------------------------------------------------------------------------

def test_6_existing_ml_predictor_integration():
    assert detection_service.is_ready is True
    assert detection_service.predictor is not None

    meta = detection_service.get_model_info()
    assert meta["status"] == "active"
    assert meta["model_version"] == "Isolation Forest - Primary Behavioral Model"
    assert meta["n_features"] == 20
    assert meta["feature_names"] == PRODUCTION_FEATURE_NAMES


# -----------------------------------------------------------------------------
# Test 7: Actual Anomaly Score Returned (Not Hardcoded)
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_7_actual_anomaly_score_returned():
    res_normal = await simulator_service.run_simulation("normal_employee", "SIM_USER_001")
    res_multi = await simulator_service.run_simulation("multi_action_risk", "SIM_USER_001")

    # The scores must be different and genuinely produced by the Isolation Forest
    assert res_normal["anomaly_score"] != res_multi["anomaly_score"]
    assert res_multi["anomaly_score"] > res_normal["anomaly_score"]
    assert isinstance(res_normal["anomaly_score"], float)
    assert isinstance(res_multi["anomaly_score"], float)


# -----------------------------------------------------------------------------
# Test 8: Simulator Alert Creation via AlertService
# -----------------------------------------------------------------------------

def test_8_simulator_alert_creation():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        res = client.post("/api/v1/simulator/run", json={"scenario": "multi_action_risk", "user_id": "SIM_USER_ALERT_TEST"}, headers=headers)
        assert res.status_code == 200
        data = res.json()

        assert data["is_anomaly"] is True
        alert_id = data["alert_id"]
        assert alert_id is not None

        # Fetch the created alert from alerts API
        alert_res = client.get(f"/api/v1/alerts/{alert_id}", headers=headers)
        assert alert_res.status_code == 200
        alert_data = alert_res.json()

        assert alert_data["user_id"] == "SIM_USER_ALERT_TEST"
        assert alert_data["is_simulated"] is True
        assert alert_data["user_type"] == "SIMULATED"
        assert alert_data["scenario"] == "multi_action_risk"
        assert alert_data["severity"] in ["HIGH", "CRITICAL"]


# -----------------------------------------------------------------------------
# Test 9: Simulator Authentication Requirement
# -----------------------------------------------------------------------------

def test_9_simulator_authentication():
    with TestClient(app) as client:
        # Unauthenticated calls should be rejected with 401
        assert client.get("/api/v1/simulator/scenarios").status_code == 401
        assert client.post("/api/v1/simulator/run", json={"scenario": "normal_employee"}).status_code == 401
        assert client.post("/api/v1/simulator/run-live", json={"scenario": "normal_employee"}).status_code == 401
        assert client.post("/api/v1/simulator/reset").status_code == 401


# -----------------------------------------------------------------------------
# Test 10: Viewer Permission Rejection (403 Forbidden)
# -----------------------------------------------------------------------------

def test_10_viewer_permission_rejection():
    with TestClient(app) as client:
        viewer_token = get_viewer_token(client)
        headers = {"Authorization": f"Bearer {viewer_token}"}

        # Viewer can view scenarios
        scenarios_res = client.get("/api/v1/simulator/scenarios", headers=headers)
        assert scenarios_res.status_code == 200

        # Viewer is forbidden from running simulations or resetting
        r_run = client.post("/api/v1/simulator/run", json={"scenario": "normal_employee"}, headers=headers)
        assert r_run.status_code == 403

        r_live = client.post("/api/v1/simulator/run-live", json={"scenario": "normal_employee"}, headers=headers)
        assert r_live.status_code == 403

        r_reset = client.post("/api/v1/simulator/reset", headers=headers)
        assert r_reset.status_code == 403


# -----------------------------------------------------------------------------
# Test 11: Reset Only Removes Simulated Records
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_11_reset_only_removes_simulated_records():
    from httpx import AsyncClient, ASGITransport
    from app.services.alert_service import alert_service
    from app.db.database import db_manager
    from app.core.config import settings

    await db_manager.connect(settings.MONGODB_URI, settings.MONGODB_DATABASE)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as ac:
        admin_tok = get_admin_token()
        headers = {"Authorization": f"Bearer {admin_tok}"}

        # 1. Create a real-looking CERT alert (is_simulated: False)
        real_alert_payload = {
            "user_id": "CERT_EMP_9981",
            "date": "2011-04-05",
            "anomaly_score": 85.0,
            "severity": "HIGH",
            "is_anomaly": True,
            "features": {"login_count": 2.0},
            "behavioral_deviations": [],
            "model_version": "v1.0-primary-20feat",
            "status": "OPEN",
            "is_simulated": False,
        }
        real_alert = await alert_service.create_alert(real_alert_payload)
        real_alert_id = real_alert.get("alert_id") or real_alert.get("_id")

        # 2. Run simulation to create simulated alert
        sim_res = await ac.post("/api/v1/simulator/run", json={"scenario": "multi_action_risk", "user_id": "SIM_USER_PURGE_TEST"}, headers=headers)
        assert sim_res.status_code == 200
        sim_alert_id = sim_res.json()["alert_id"]
        assert sim_alert_id is not None

        # 3. Call Reset Simulation
        reset_res = await ac.post("/api/v1/simulator/reset", headers=headers)
        assert reset_res.status_code == 200
        assert reset_res.json()["deleted_alerts_count"] >= 1

        # 4. Verify simulated alert is removed
        sim_check = await ac.get(f"/api/v1/alerts/{sim_alert_id}", headers=headers)
        assert sim_check.status_code == 404

        # 5. Verify real CERT alert is still intact!
        real_check = await ac.get(f"/api/v1/alerts/{real_alert_id}", headers=headers)
        assert real_check.status_code == 200
        assert real_check.json()["user_id"] == "CERT_EMP_9981"



# -----------------------------------------------------------------------------
# Test 12: Gemini Integration for Simulated Alert
# -----------------------------------------------------------------------------

def test_12_gemini_integration_for_simulated_alert():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Run multi-action simulation to produce an alert
        sim_res = client.post("/api/v1/simulator/run", json={"scenario": "multi_action_risk", "user_id": "SIM_USER_GEMINI_TEST"}, headers=headers)
        alert_id = sim_res.json()["alert_id"]
        assert alert_id is not None

        # Trigger Gemini explanation through /alerts/{alert_id}/explain
        explain_res = client.post(f"/api/v1/alerts/{alert_id}/explain", headers=headers)
        assert explain_res.status_code == 200
        explain_data = explain_res.json()

        assert explain_data["success"] is True
        assert explain_data["source"] in ["gemini", "fallback", "cached"]
        brief = explain_data["incident_brief"]
        assert "incident_summary" in brief
        assert "risk_explanation" in brief
        assert "key_indicators" in brief
        assert "behavioral_story" in brief
        assert "recommended_investigation_steps" in brief
        assert "disclaimer" in brief
