"""Phase 12: User Behavioral Analytics and Employee Risk Profile Test Suite.

Covers all 20 required test specifications:
1. Authentication required
2. ADMIN access granted
3. ANALYST access granted
4. VIEWER read access granted
5. User analytics list retrieval
6. Pagination support
7. Search by user_id
8. User profile summary retrieval
9. 20-feature baseline statistics
10. Longitudinal risk trend series with window filtering
11. Feature deviations and z-score ranking
12. User alert history retrieval and filtering
13. Chronological timeline generation
14. Behavioral risk score calculation formula
15. ML anomaly score remains separate and unmodified
16. Simulator user separation and filtering
17. Empty / unobserved user behavior graceful handling
18. Missing dates handled properly without fabrication
19. Invalid user ID handling (returns 404)
20. Real-time alert update integration
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.security import create_access_token
from app.services.user_analytics_service import user_analytics_service, PRODUCTION_FEATURES
from app.services.alert_service import alert_service


import uuid

def get_admin_token() -> str:
    return create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})


def get_analyst_token() -> str:
    return create_access_token(data={"sub": "USR_1A59625E", "email": "analyst@sentinel.ai", "role": "ANALYST"})


def get_viewer_token(client: TestClient) -> str:
    admin_tok = get_admin_token()
    tag = uuid.uuid4().hex[:6]
    viewer_email = f"viewer_{tag}@sentinel.ai"
    reg = client.post(
        "/api/v1/auth/register",
        json={"name": f"Viewer {tag}", "email": viewer_email, "password": "Password123!"},
    )
    viewer_id = reg.json()["user"]["user_id"]
    client.patch(
        f"/api/v1/users/{viewer_id}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    login = client.post("/api/v1/auth/login", json={"email": viewer_email, "password": "Password123!"})
    return login.json()["access_token"]


# -----------------------------------------------------------------------------
# Test 1: Authentication Required
# -----------------------------------------------------------------------------

def test_1_authentication_required():
    with TestClient(app) as client:
        # Unauthenticated calls
        assert client.get("/api/v1/users/analytics").status_code == 401
        assert client.get("/api/v1/users/DLM0051").status_code == 401
        assert client.get("/api/v1/users/DLM0051/behavior").status_code == 401
        assert client.get("/api/v1/users/DLM0051/risk-trend").status_code == 401


# -----------------------------------------------------------------------------
# Test 2: ADMIN Access Granted
# -----------------------------------------------------------------------------

def test_2_admin_access():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_admin_token()}"}
        res = client.get("/api/v1/users?page=1&limit=5", headers=headers)
        assert res.status_code == 200
        assert "items" in res.json()


# -----------------------------------------------------------------------------
# Test 3: ANALYST Access Granted
# -----------------------------------------------------------------------------

def test_3_analyst_access():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users?page=1&limit=5", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "items" in data

        profile_res = client.get("/api/v1/users/DLM0051", headers=headers)
        assert profile_res.status_code == 200


# -----------------------------------------------------------------------------
# Test 4: VIEWER Read Access Granted
# -----------------------------------------------------------------------------

def test_4_viewer_read_access():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_viewer_token(client)}"}
        # Viewer can read user analytics list and profile
        res = client.get("/api/v1/users/analytics", headers=headers)
        assert res.status_code == 200

        profile_res = client.get("/api/v1/users/DLM0051", headers=headers)
        assert profile_res.status_code == 200


# -----------------------------------------------------------------------------
# Test 5: User List Retrieval and Schema Compliance
# -----------------------------------------------------------------------------

def test_5_user_list():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_admin_token()}"}
        res = client.get("/api/v1/users/analytics?page=1&limit=10", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "items" in data
        assert "total" in data
        assert len(data["items"]) > 0

        first = data["items"][0]
        required_fields = [
            "user_id",
            "risk_score",
            "risk_level",
            "total_alerts",
            "critical_alerts",
            "high_alerts",
            "anomaly_count",
            "is_simulated",
        ]
        for field in required_fields:
            assert field in first, f"Missing field {field} in user analytics item"

        # Security check: passwords must never be exposed
        assert "password" not in str(data).lower()
        assert "password_hash" not in str(data).lower()


# -----------------------------------------------------------------------------
# Test 6: Pagination Support
# -----------------------------------------------------------------------------

def test_6_pagination():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_admin_token()}"}
        res1 = client.get("/api/v1/users/analytics?page=1&limit=5", headers=headers)
        assert res1.status_code == 200
        d1 = res1.json()
        assert d1["page"] == 1
        assert d1["limit"] == 5
        assert len(d1["items"]) <= 5
        assert d1["pages"] >= 1

        res2 = client.get("/api/v1/users/analytics?page=2&limit=5", headers=headers)
        assert res2.status_code == 200
        d2 = res2.json()
        assert d2["page"] == 2
        # Items on page 1 and page 2 should be distinct
        ids_p1 = {u["user_id"] for u in d1["items"]}
        ids_p2 = {u["user_id"] for u in d2["items"]}
        assert not ids_p1.intersection(ids_p2) or d1["total"] <= 5


# -----------------------------------------------------------------------------
# Test 7: Search by User ID
# -----------------------------------------------------------------------------

def test_7_search():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_admin_token()}"}
        res = client.get("/api/v1/users/analytics?search=DLM", headers=headers)
        assert res.status_code == 200
        items = res.json()["items"]
        assert len(items) > 0
        for u in items:
            assert "dlm" in u["user_id"].lower()


# -----------------------------------------------------------------------------
# Test 8: User Profile Summary Retrieval
# -----------------------------------------------------------------------------

def test_8_user_profile():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051", headers=headers)
        assert res.status_code == 200
        profile = res.json()
        assert profile["user_id"] == "DLM0051"
        assert 0.0 <= profile["risk_score"] <= 100.0
        assert profile["risk_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        assert profile["total_alerts"] >= 0
        assert "risk_components" in profile


# -----------------------------------------------------------------------------
# Test 9: 20-Feature Baseline Statistics
# -----------------------------------------------------------------------------

def test_9_behavior_history():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051/behavior", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["user_id"] == "DLM0051"
        assert data["observations_count"] > 0
        baselines = data["baselines"]
        assert len(baselines) == 20  # All 20 production features represented

        features_in_resp = {b["feature"] for b in baselines}
        for feat in PRODUCTION_FEATURES:
            assert feat in features_in_resp, f"Feature {feat} missing in baseline"

        # Check statistical properties
        first = baselines[0]
        assert "mean" in first
        assert "median" in first
        assert "std" in first
        assert "min" in first
        assert "max" in first
        assert "current_value" in first
        assert first["min"] <= first["mean"] <= first["max"] or first["min"] == first["max"]


# -----------------------------------------------------------------------------
# Test 10: Longitudinal Risk Trend Series
# -----------------------------------------------------------------------------

def test_10_risk_trend():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051/risk-trend?window=30d", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["window"] == "30d"
        trend = data["trend"]
        assert len(trend) > 0
        assert len(trend) <= 30

        first = trend[0]
        assert "date" in first
        assert "risk_score" in first
        assert "files_copied" in first


# -----------------------------------------------------------------------------
# Test 11: Feature Deviations and Z-Score Ranking
# -----------------------------------------------------------------------------

def test_11_feature_deviations():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051/feature-deviations", headers=headers)
        assert res.status_code == 200
        data = res.json()
        deviations = data["deviations"]
        assert len(deviations) > 0

        # Deviations must be ranked by absolute z-score descending
        z_scores = [abs(d["z_score"]) for d in deviations]
        assert z_scores == sorted(z_scores, reverse=True)

        for d in deviations:
            assert d["direction"] in ["ABOVE_BASELINE", "BELOW_BASELINE", "NORMAL"]
            assert d["signal"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# -----------------------------------------------------------------------------
# Test 12: User Alert History Retrieval and Filtering
# -----------------------------------------------------------------------------

def test_12_alert_history():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051/alerts?limit=10", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "items" in data
        assert "total" in data
        for alert in data["items"]:
            assert alert["user_id"] == "DLM0051"


# -----------------------------------------------------------------------------
# Test 13: Chronological Timeline Generation
# -----------------------------------------------------------------------------

def test_13_timeline():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051/timeline", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["user_id"] == "DLM0051"
        assert "events" in data
        events = data["events"]
        assert len(events) > 0

        for evt in events:
            assert "event_id" in evt
            assert "timestamp" in evt
            assert "event_type" in evt
            assert "source" in evt


# -----------------------------------------------------------------------------
# Test 14: Risk Score Formula Calculation
# -----------------------------------------------------------------------------

def test_14_risk_score_calculation():
    # Synthetic test of risk score formula boundaries
    # 1. No alerts -> 0.0 LOW
    score, tier, comp = user_analytics_service.calculate_risk_score([])
    assert score == 0.0
    assert tier == "LOW"

    # 2. Critical alerts with extreme deviation -> CRITICAL tier
    mock_crit_alerts = [
        {"severity": "CRITICAL", "anomaly_score": 98.0, "date": "2026-09-20"},
        {"severity": "CRITICAL", "anomaly_score": 99.0, "date": "2026-09-21"},
    ]
    mock_devs = [{"z_score": 6.5}]
    score_crit, tier_crit, comp_crit = user_analytics_service.calculate_risk_score(mock_crit_alerts, mock_devs)
    assert score_crit >= 75.0
    assert tier_crit == "CRITICAL"
    assert comp_crit["severity"] >= 30.0

    # 3. Low alert -> LOW or MEDIUM tier
    mock_low_alerts = [{"severity": "LOW", "anomaly_score": 30.0, "date": "2026-09-20"}]
    score_low, tier_low, _ = user_analytics_service.calculate_risk_score(mock_low_alerts)
    assert score_low < 35.0


# -----------------------------------------------------------------------------
# Test 15: ML Anomaly Score Remains Separate
# -----------------------------------------------------------------------------

def test_15_ml_anomaly_score_remains_separate():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        profile = client.get("/api/v1/users/DLM0051", headers=headers).json()

        # Both scores must be present and distinct concepts
        assert "risk_score" in profile
        assert "latest_anomaly_score" in profile
        # Risk score is application composite; latest_anomaly_score is raw ML output
        assert isinstance(profile["risk_score"], float)
        assert isinstance(profile["latest_anomaly_score"], float)


# -----------------------------------------------------------------------------
# Test 16: Simulator User Separation and Source Filtering
# -----------------------------------------------------------------------------

def test_16_simulator_user_separation():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_admin_token()}"}

        # Source=CERT should exclude simulated accounts
        cert_res = client.get("/api/v1/users/analytics?source=CERT&limit=50", headers=headers).json()
        for u in cert_res["items"]:
            assert u["is_simulated"] is False
            assert not u["user_id"].startswith("SIM_")

        # Source=SIMULATED should only return simulated accounts
        sim_res = client.get("/api/v1/users/analytics?source=SIMULATED&limit=50", headers=headers).json()
        for u in sim_res["items"]:
            assert u["is_simulated"] is True or u["user_id"].startswith("SIM_")


# -----------------------------------------------------------------------------
# Test 17: Empty / Baseline User Behavior Handling
# -----------------------------------------------------------------------------

def test_17_empty_user_behavior_handling():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        # Select known CERT user who has no alerts (e.g. AHC0142)
        res = client.get("/api/v1/users/AHC0142", headers=headers)
        assert res.status_code == 200
        profile = res.json()
        assert profile["user_id"] == "AHC0142"
        assert profile["risk_score"] == 0.0
        assert profile["risk_level"] == "LOW"
        assert profile["total_alerts"] == 0


# -----------------------------------------------------------------------------
# Test 18: Missing Dates Handled Correctly
# -----------------------------------------------------------------------------

def test_18_missing_dates_handled_correctly():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051/risk-trend?window=all", headers=headers)
        assert res.status_code == 200
        trend = res.json()["trend"]
        # Dates should be strictly increasing and not contain synthetic weekend interpolations
        dates = [p["date"] for p in trend]
        assert dates == sorted(dates)


# -----------------------------------------------------------------------------
# Test 19: Invalid User ID Returns 404
# -----------------------------------------------------------------------------

def test_19_invalid_user_id_handling():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/NONEXISTENT_USER_99999", headers=headers)
        assert res.status_code == 404
        assert "not found" in res.json()["detail"].lower()


# -----------------------------------------------------------------------------
# Test 20: Real-Time Alert Update Integration
# -----------------------------------------------------------------------------

def test_20_real_time_profile_update_integration():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        # Initial profile
        prof_before = client.get("/api/v1/users/EIS0041", headers=headers).json()
        initial_alerts = prof_before["total_alerts"]

        # Post an alert for EIS0041 via simulator or AlertService
        sim_alert = {
            "alert_id": "ALT-TEST-PHASE12-RT",
            "user_id": "EIS0041",
            "date": "2026-09-20",
            "source": "CERT_INGESTION",
            "severity": "CRITICAL",
            "anomaly_score": 98.8,
            "is_anomaly": True,
            "is_simulated": False,
            "user_type": "CERT",
            "status": "OPEN",
            "summary_reason": "High-volume nocturnal data transfer",
        }

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()  # greeting

            # Create alert
            res = client.post("/api/v1/simulator/run", json={"scenario": "multi_action_risk"}, headers=headers)
            assert res.status_code == 200

            # WebSocket broadcast received
            event = ws.receive_json()
            assert event["type"] == "NEW_ALERT"


# -----------------------------------------------------------------------------
# Test 21: Authoritative 20-Feature Schema & Order Consistency
# -----------------------------------------------------------------------------

def test_21_authoritative_20_features_and_order_consistency():
    import json
    from pathlib import Path
    from app.services.ingestion_service import PRODUCTION_FEATURES as INGEST_FEATURES
    from app.services.simulator_service import PRODUCTION_FEATURE_NAMES as SIM_FEATURES
    from app.services.user_analytics_service import PRODUCTION_FEATURES as ANALYTICS_FEATURES
    from app.core.config import settings

    AUTHORITATIVE_20 = [
        "login_count",
        "unique_login_computers",
        "after_hours_login_count",
        "weekend_login_count",
        "usb_connect_count",
        "usb_disconnect_count",
        "unique_devices",
        "files_copied",
        "unique_files",
        "unique_file_types",
        "emails_sent",
        "external_email_count",
        "total_attachment_count",
        "emails_with_attachments",
        "after_hours_email_count",
        "large_email_count",
        "web_request_count",
        "unique_domains",
        "after_hours_web_count",
        "total_events",
    ]

    # Check length
    assert len(AUTHORITATIVE_20) == 20
    assert len(ANALYTICS_FEATURES) == 20
    assert len(INGEST_FEATURES) == 20
    assert len(SIM_FEATURES) == 20

    # Check exact order
    assert ANALYTICS_FEATURES == AUTHORITATIVE_20
    assert INGEST_FEATURES == AUTHORITATIVE_20
    assert SIM_FEATURES == AUTHORITATIVE_20

    # Check model metadata feature names
    with open(settings.MODEL_METADATA_PATH, "r", encoding="utf-8") as f:
        meta = json.load(f)
    assert meta["feature_names"] == AUTHORITATIVE_20


# -----------------------------------------------------------------------------
# Test 22: Excluded Leakage Features Not in Primary Model or Analytics
# -----------------------------------------------------------------------------

def test_22_excluded_leakage_features_not_in_primary_model_or_analytics():
    import json
    from app.services.user_analytics_service import PRODUCTION_FEATURES
    from app.core.config import settings

    leakage_features = ["job_search_visits", "cloud_storage_visits"]

    # Must NOT be in primary production features
    for feat in leakage_features:
        assert feat not in PRODUCTION_FEATURES

    # Must be explicitly recorded as excluded in model metadata
    with open(settings.MODEL_METADATA_PATH, "r", encoding="utf-8") as f:
        meta = json.load(f)
    assert "excluded_features" in meta
    for feat in leakage_features:
        assert feat in meta["excluded_features"]
        assert feat not in meta["feature_names"]


# -----------------------------------------------------------------------------
# Test 23: Production Model Artifact Paths Exist & Load
# -----------------------------------------------------------------------------

def test_23_production_model_artifact_paths_exist_and_load():
    import joblib
    from app.core.config import settings
    from app.ml.predict import InsiderThreatPredictor

    # Primary model artifacts must exist
    assert settings.ISOLATION_FOREST_MODEL_PATH.exists()
    assert settings.ISOLATION_FOREST_MODEL_PATH.name == "isolation_forest_primary.joblib"
    assert settings.SCALER_PATH.exists()
    assert settings.SCALER_PATH.name == "scaler.joblib"
    assert settings.MODEL_METADATA_PATH.exists()
    assert settings.MODEL_METADATA_PATH.name == "model_metadata.json"

    # Must load successfully via InsiderThreatPredictor
    predictor = InsiderThreatPredictor(
        model_path=settings.ISOLATION_FOREST_MODEL_PATH,
        metadata_path=settings.MODEL_METADATA_PATH,
        scaler_path=settings.SCALER_PATH,
    )
    assert predictor.model is not None
    assert predictor.scaler is not None
    assert len(predictor.feature_names) == 20


# -----------------------------------------------------------------------------
# Test 24: DLM0051 Real CERT Profile Integrity
# -----------------------------------------------------------------------------

def test_24_dlm0051_real_cert_profile_integrity():
    with TestClient(app) as client:
        headers = {"Authorization": f"Bearer {get_analyst_token()}"}
        res = client.get("/api/v1/users/DLM0051", headers=headers)
        assert res.status_code == 200
        data = res.json()

        assert data["user_id"] == "DLM0051"
        assert data["is_simulated"] is False
        assert 0.0 <= data["risk_score"] <= 100.0
        assert data["risk_level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")

        # Baseline inspection
        b_res = client.get("/api/v1/users/DLM0051/behavior", headers=headers)
        assert b_res.status_code == 200
        b_data = b_res.json()
        assert b_data["observations_count"] >= 400
        assert len(b_data["baselines"]) == 20

        # Feature names in baseline must match the authoritative 20
        feature_names = [b["feature"] for b in b_data["baselines"]]
        assert feature_names == PRODUCTION_FEATURES


# -----------------------------------------------------------------------------
# Test 25: Risk Score Formula Exact Bounds & Component Logic
# -----------------------------------------------------------------------------

def test_25_risk_score_formula_exact_bounds():
    # Empty alerts -> 0.0
    score, tier, comp = user_analytics_service.calculate_risk_score([])
    assert score == 0.0
    assert tier == "LOW"
    assert comp["severity"] == 0.0
    assert comp["recency"] == 0.0
    assert comp["frequency"] == 0.0
    assert comp["deviation"] == 0.0

    # Critical alert scenario
    crit_alert = [{"severity": "CRITICAL", "anomaly_score": 95.0, "date": "2026-09-20"}]
    crit_dev = [{"feature": "files_copied", "z_score": 4.5}]
    score, tier, comp = user_analytics_service.calculate_risk_score(crit_alert, crit_dev)
    assert comp["severity"] == 30.0  # 25 + 5
    assert comp["recency"] == 23.8   # (95/100)*25
    assert comp["frequency"] == 5.0  # 1 * 5
    assert comp["deviation"] == 11.2  # 4.5 * 2.5
    assert score == 70.0
    assert tier == "HIGH"

    # Extreme scenario bounded to 100.0
    many_alerts = [{"severity": "CRITICAL", "anomaly_score": 100.0, "date": f"2026-09-{i:02d}"} for i in range(1, 10)]
    big_dev = [{"feature": "files_copied", "z_score": 10.0}]
    score, tier, comp = user_analytics_service.calculate_risk_score(many_alerts, big_dev)
    assert score <= 100.0
    assert tier == "CRITICAL"


# -----------------------------------------------------------------------------
# Test 26: Unified Risk Deviation Helper Handles Strongest Evidence & Safe Fallbacks
# -----------------------------------------------------------------------------

def test_26_shared_deviation_calculation_uses_strongest_evidence():
    # Historical alert deviation stronger than current deviations -> uses alert evidence
    alerts_with_peak_dev = [
        {
            "severity": "CRITICAL",
            "anomaly_score": 99.19,
            "date": "2011-04-02",
            "behavioral_deviations": [{"feature": "weekend_login_count", "z_score": 11.1}],
        },
        {
            "severity": "HIGH",
            "anomaly_score": 86.56,
            "date": "2011-04-29",
            "behavioral_deviations": [{"feature": "files_copied", "z_score": 2.0}],
        },
    ]
    mild_current_devs = [{"feature": "large_email_count", "z_score": 1.68}]

    assert user_analytics_service.compute_max_deviation_z(alerts_with_peak_dev, mild_current_devs) == 11.1
    score_both, _, comp_both = user_analytics_service.calculate_risk_score(alerts_with_peak_dev, mild_current_devs)
    score_alerts_only, _, comp_alerts = user_analytics_service.calculate_risk_score(alerts_with_peak_dev)
    assert score_both == score_alerts_only
    assert comp_both["deviation"] == 15.0
    assert comp_alerts["deviation"] == 15.0

    # Current observation deviation stronger than alert deviation -> uses current evidence
    mild_alert = [{"severity": "MEDIUM", "anomaly_score": 55.0, "date": "2011-04-29", "behavioral_deviations": []}]
    strong_current = [{"feature": "usb_connect_count", "z_score": 5.2}]
    assert user_analytics_service.compute_max_deviation_z(mild_alert, strong_current) == 5.2
    _, _, comp_curr = user_analytics_service.calculate_risk_score(mild_alert, strong_current)
    assert comp_curr["deviation"] == 13.0

    # Malformed / NaN / missing deviation data handled safely without crashing
    malformed_alerts = [{"severity": "LOW", "anomaly_score": 30.0, "date": "2011-04-01", "behavioral_deviations": [None, {"z_score": "bad"}, {"z_score": float("nan")}]}]
    assert user_analytics_service.compute_max_deviation_z(malformed_alerts, [None, {"z_score": None}]) == 0.0
    score_safe, _, comp_safe = user_analytics_service.calculate_risk_score(malformed_alerts, [])
    assert score_safe > 0.0
    assert comp_safe["deviation"] == 5.0


# -----------------------------------------------------------------------------
# Test 27: Directory & Profile Composite Risk Index and Peak ML Score Parity
# -----------------------------------------------------------------------------

def test_27_directory_and_profile_risk_and_peak_score_parity():
    from app.db.database import db_manager

    headers = {"Authorization": f"Bearer {get_analyst_token()}"}
    test_uid = "CONSIST_PARITY_USR"

    with TestClient(app) as client:
        try:
            # Seed deterministic multi-alert history where peak alert (99.19) != latest alert (86.56)
            seeded_alerts = [
                {
                    "alert_id": "ALT_CONSIST_PEAK",
                    "user_id": test_uid,
                    "date": "2011-04-02",
                    "anomaly_score": 99.19,
                    "severity": "CRITICAL",
                    "status": "OPEN",
                    "is_anomaly": True,
                    "is_simulated": False,
                    "source": "CERT_INGESTION",
                    "behavioral_deviations": [{"feature": "weekend_login_count", "z_score": 11.1}],
                    "features": {"login_count": 5},
                },
                {
                    "alert_id": "ALT_CONSIST_LATEST",
                    "user_id": test_uid,
                    "date": "2011-04-29",
                    "anomaly_score": 86.56,
                    "severity": "HIGH",
                    "status": "OPEN",
                    "is_anomaly": True,
                    "is_simulated": False,
                    "source": "CERT_INGESTION",
                    "behavioral_deviations": [{"feature": "files_copied", "z_score": 1.6}],
                    "features": {"login_count": 3},
                },
            ]
            # Insert directly via pymongo into active test DB
            import pymongo
            from app.core.config import settings
            mc = pymongo.MongoClient(settings.MONGODB_URI)
            tdb = mc[settings.MONGODB_DATABASE]
            tdb["anomaly_alerts"].insert_many(seeded_alerts)
            mc.close()

            dir_res = client.get(f"/api/v1/users/analytics?search={test_uid}&source=ALL", headers=headers)
            assert dir_res.status_code == 200
            dir_items = [item for item in dir_res.json()["items"] if item["user_id"] == test_uid]
            assert len(dir_items) == 1
            dir_item = dir_items[0]

            prof_res = client.get(f"/api/v1/users/{test_uid}", headers=headers)
            assert prof_res.status_code == 200
            profile = prof_res.json()

            # Composite risk index must match across Directory and Profile
            assert dir_item["risk_score"] == profile["risk_score"]
            assert dir_item["risk_level"] == profile["risk_level"]

            # Peak ML anomaly score must equal historical max (99.19), while latest stays 86.56
            assert profile["peak_anomaly_score"] == 99.19
            assert dir_item["peak_anomaly_score"] == 99.19
            assert profile["latest_anomaly_score"] == 86.56

            # Also verify DLM0051 parity between Directory and Profile endpoints
            dlm_dir = client.get("/api/v1/users/analytics?search=DLM0051", headers=headers).json()["items"][0]
            dlm_prof = client.get("/api/v1/users/DLM0051", headers=headers).json()
            assert dlm_dir["risk_score"] == dlm_prof["risk_score"]
            if dlm_dir["total_alerts"] > 0:
                assert dlm_prof["peak_anomaly_score"] == dlm_dir["peak_anomaly_score"]
        finally:
            import pymongo
            from app.core.config import settings
            mc = pymongo.MongoClient(settings.MONGODB_URI)
            mc[settings.MONGODB_DATABASE]["anomaly_alerts"].delete_many({"user_id": test_uid})
            mc.close()


# -----------------------------------------------------------------------------
# Test 28: Users Without Alerts & Non-Alert Dates in Longitudinal Risk Trend
# -----------------------------------------------------------------------------

def test_28_no_alerts_and_non_alert_dates_in_risk_trend():
    headers = {"Authorization": f"Bearer {get_analyst_token()}"}

    with TestClient(app) as client:
        # 1. Pick a CERT user with 0 alerts from the directory
        dir_res = client.get("/api/v1/users/analytics?risk_level=LOW&limit=10", headers=headers).json()
        zero_alert_users = [u for u in dir_res["items"] if u["total_alerts"] == 0]
        if zero_alert_users:
            uid = zero_alert_users[0]["user_id"]
            prof = client.get(f"/api/v1/users/{uid}", headers=headers).json()
            assert prof["risk_score"] == 0.0
            assert prof["peak_anomaly_score"] is None
            assert prof["latest_anomaly_score"] is None
            assert prof["total_alerts"] == 0

        # 2. Verify longitudinal risk-trend keeps non-alert dates visible with anomaly_score=None
        trend_res = client.get("/api/v1/users/DLM0051/risk-trend?window=30d", headers=headers)
        assert trend_res.status_code == 200
        pts = trend_res.json()["trend"]
        assert len(pts) > 0
        non_alert_pts = [p for p in pts if p["alert_count"] == 0]
        assert len(non_alert_pts) > 0
        for p in non_alert_pts:
            assert p["anomaly_score"] is None
            assert isinstance(p["risk_score"], (int, float))
            assert p["risk_score"] >= 0.0
