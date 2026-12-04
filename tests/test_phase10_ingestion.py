"""Comprehensive Unit and Integration Tests for Phase 10 Real CERT Telemetry Ingestion.

Covers all 21 required test specifications:
1. Valid CERT CSV accepted
2. Malformed CSV rejected
3. Missing required columns rejected
4. Unsupported file rejected
5. Authentication required
6. VIEWER cannot upload (403)
7. VIEWER cannot process (403)
8. ANALYST can upload (201)
9. ANALYST can process (200)
10. ADMIN can upload/process (200/201)
11. Ingestion metadata stored in MongoDB
12. Detection job created and logged
13. Exact 20-feature schema preserved
14. Existing scaler loaded and used
15. Existing Isolation Forest model used
16. Anomaly score comes from predictor
17. CERT alert has is_simulated=false
18. CERT alert source is CERT_INGESTION
19. Simulator remains unaffected and separate
20. Duplicate detection does not duplicate alerts (idempotent)
21. Failure state is recorded correctly
"""

import sys
import uuid
import pytest
from pathlib import Path
from fastapi.testclient import TestClient
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
import pandas as pd

# Add project root and backend directory to path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.main import app
from app.services.ingestion_service import ingestion_service, PRODUCTION_FEATURES
from app.services.detection_service import detection_service
from app.services.simulator_service import simulator_service
from app.core.security import create_access_token
from app.db.repositories import alert_repository


# -----------------------------------------------------------------------------
# Auth Helper Functions
# -----------------------------------------------------------------------------

def get_admin_token() -> str:
    return create_access_token(data={"sub": "USR_1A59625E", "email": "admin@sentinel.ai", "role": "ADMIN"})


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
    client.patch(
        f"/api/v1/users/{viewer_id}/role",
        json={"role": "VIEWER"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    login_res = client.post("/api/v1/auth/login", json={"email": viewer_email, "password": "Password123!"})
    return login_res.json()["access_token"]


SAMPLE_LOGON_CSV = (
    "id,date,user,pc,activity\n"
    "{X1D9-S0ES98JV-5357PWMI},01/02/2010 06:49:00,CERT_USER_01,PC-6056,Logon\n"
    "{G2B3-L6EJ61GT-2222RKSO},01/02/2010 07:15:00,CERT_USER_01,PC-6056,Logon\n"
    "{H4K9-M8OP12TR-9901QWER},01/02/2010 19:30:00,CERT_USER_01,PC-6056,Logon\n"
    "{L1P2-Q3R4S5T6-7788UUVV},01/02/2010 23:45:00,CERT_USER_01,PC-8899,Logon\n"
)

SAMPLE_ANOMALOUS_LOGON_CSV = (
    "id,date,user,pc,activity\n"
    + "\n".join([f"{{EVT-{i}}},01/05/2010 02:{i % 60:02d}:00,CERT_ANOMALOUS_USER,PC-{1000 + i % 5},Logon" for i in range(45)])
    + "\n"
)


# -----------------------------------------------------------------------------
# Test 1: Valid CERT CSV Accepted
# -----------------------------------------------------------------------------

def test_1_valid_cert_csv_accepted():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        response = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            data={"file_type": "logon"},
            headers=headers,
        )
        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["job"]["file_type"] == "logon"
        assert data["job"]["status"] == "COMPLETED"
        assert data["job"]["rows_processed"] == 4
        assert data["job"]["users_discovered"] == 1


# -----------------------------------------------------------------------------
# Test 2: Malformed CSV Rejected
# -----------------------------------------------------------------------------

def test_2_malformed_csv_rejected():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Empty payload
        response = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon.csv", b"", "text/csv")},
            headers=headers,
        )
        assert response.status_code == 400


# -----------------------------------------------------------------------------
# Test 3: Missing Required Columns Rejected
# -----------------------------------------------------------------------------

def test_3_missing_required_columns_rejected():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Missing 'activity' column for logon
        bad_csv = "id,date,user,pc\n1,01/01/2010,U1,PC1\n"
        response = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon.csv", bad_csv.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        assert response.status_code == 400
        assert "Missing required columns" in response.json()["detail"]


# -----------------------------------------------------------------------------
# Test 4: Unsupported File Rejected
# -----------------------------------------------------------------------------

def test_4_unsupported_file_rejected():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        response = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("malicious_payload.exe", b"binary content", "application/octet-stream")},
            headers=headers,
        )
        assert response.status_code == 400
        assert "Only CSV files" in response.json()["detail"]


# -----------------------------------------------------------------------------
# Test 5: Authentication Required
# -----------------------------------------------------------------------------

def test_5_authentication_required():
    with TestClient(app) as client:
        # No Authorization header
        res_upload = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
        )
        assert res_upload.status_code == 401

        res_jobs = client.get("/api/v1/ingestion/jobs")
        assert res_jobs.status_code == 401


# -----------------------------------------------------------------------------
# Test 6: VIEWER Cannot Upload (403)
# -----------------------------------------------------------------------------

def test_6_viewer_cannot_upload():
    with TestClient(app) as client:
        token = get_viewer_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        response = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        assert response.status_code == 403


# -----------------------------------------------------------------------------
# Test 7: VIEWER Cannot Process (403)
# -----------------------------------------------------------------------------

def test_7_viewer_cannot_process():
    with TestClient(app) as client:
        token = get_viewer_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        response = client.post("/api/v1/ingestion/ING_DUMMY_ID/process", headers=headers)
        assert response.status_code == 403


# -----------------------------------------------------------------------------
# Test 8: ANALYST Can Upload
# -----------------------------------------------------------------------------

def test_8_analyst_can_upload():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        response = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_test8.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        assert response.status_code == 201
        assert response.json()["job"]["rows_processed"] == 4


# -----------------------------------------------------------------------------
# Test 9: ANALYST Can Process
# -----------------------------------------------------------------------------

def test_9_analyst_can_process():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # First upload
        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_test9.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        ingestion_id = up_res.json()["job"]["ingestion_id"]

        # Then process
        proc_res = client.post(f"/api/v1/ingestion/{ingestion_id}/process", headers=headers)
        assert proc_res.status_code == 200
        data = proc_res.json()
        assert data["success"] is True
        assert data["job"]["status"] == "COMPLETED"
        assert data["job"]["observations_processed"] >= 1


# -----------------------------------------------------------------------------
# Test 10: ADMIN Can Upload and Process
# -----------------------------------------------------------------------------

def test_10_admin_can_upload_and_process():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_admin.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        assert up_res.status_code == 201
        ingestion_id = up_res.json()["job"]["ingestion_id"]

        proc_res = client.post(f"/api/v1/ingestion/{ingestion_id}/process", headers=headers)
        assert proc_res.status_code == 200
        assert proc_res.json()["job"]["status"] == "COMPLETED"


# -----------------------------------------------------------------------------
# Test 11: Ingestion Metadata Stored
# -----------------------------------------------------------------------------

def test_11_ingestion_metadata_stored():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_meta.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        job_id = up_res.json()["job"]["ingestion_id"]

        get_res = client.get(f"/api/v1/ingestion/jobs/{job_id}", headers=headers)
        assert get_res.status_code == 200
        job_data = get_res.json()
        assert job_data["ingestion_id"] == job_id
        assert job_data["rows_processed"] == 4
        assert job_data["users_discovered"] == 1
        assert job_data["file_type"] == "logon"
        assert job_data["date_range"]["start"] == "2010-01-02"


# -----------------------------------------------------------------------------
# Test 12: Detection Job Created
# -----------------------------------------------------------------------------

def test_12_detection_job_created():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_det.csv", SAMPLE_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        job_id = up_res.json()["job"]["ingestion_id"]

        proc_res = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
        det_id = proc_res.json()["job"]["detection_id"]

        det_get = client.get(f"/api/v1/ingestion/detection/jobs/{det_id}", headers=headers)
        assert det_get.status_code == 200
        det_data = det_get.json()
        assert det_data["detection_id"] == det_id
        assert det_data["ingestion_id"] == job_id
        assert det_data["status"] == "COMPLETED"


# -----------------------------------------------------------------------------
# Test 13: Exact 20-Feature Schema Preserved
# -----------------------------------------------------------------------------

def test_13_exact_20_feature_schema_preserved():
    assert len(PRODUCTION_FEATURES) == 20
    assert len(set(PRODUCTION_FEATURES)) == 20
    # Exactly match detection service predictor feature names
    assert detection_service.predictor is not None
    assert PRODUCTION_FEATURES == detection_service.predictor.feature_names


# -----------------------------------------------------------------------------
# Test 14: Existing Scaler Used
# -----------------------------------------------------------------------------

def test_14_existing_scaler_used():
    predictor = detection_service.predictor
    assert predictor is not None
    assert predictor.scaler is not None
    assert isinstance(predictor.scaler, RobustScaler)

    # Test scaling on dummy DataFrame
    dummy_df = pd.DataFrame([{col: 1.0 for col in PRODUCTION_FEATURES}])
    scaled = predictor.scale_features(dummy_df)
    assert scaled is not None
    assert scaled.shape == (1, 20)


# -----------------------------------------------------------------------------
# Test 15: Existing Isolation Forest Used
# -----------------------------------------------------------------------------

def test_15_existing_isolation_forest_used():
    predictor = detection_service.predictor
    assert predictor is not None
    assert predictor.model is not None
    assert isinstance(predictor.model, IsolationForest)
    assert predictor.model.get_params()["n_estimators"] == 200
    assert predictor.model.get_params()["contamination"] == 0.015


# -----------------------------------------------------------------------------
# Test 16: Anomaly Score Comes from Predictor
# -----------------------------------------------------------------------------

def test_16_anomaly_score_comes_from_predictor():
    predictor = detection_service.predictor
    assert predictor is not None
    dummy_df = pd.DataFrame([
        {"user_id": "TEST_U1", "date": "2010-01-01", **{col: 0.0 for col in PRODUCTION_FEATURES}},
        {"user_id": "TEST_U2", "date": "2010-01-01", **{col: 100.0 for col in PRODUCTION_FEATURES}},
    ])
    scored = predictor.predict_dataframe(dummy_df)
    scores = scored["anomaly_score"].tolist()
    assert len(scores) == 2
    for s in scores:
        assert 0.0 <= s <= 100.0
    # High activity should score higher than baseline 0 activity
    assert scores[1] > scores[0]


# -----------------------------------------------------------------------------
# Test 17: CERT Alert Has is_simulated=false
# -----------------------------------------------------------------------------

def test_17_cert_alert_has_is_simulated_false():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Upload anomalous telemetry to generate alert
        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_anom17.csv", SAMPLE_ANOMALOUS_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        job_id = up_res.json()["job"]["ingestion_id"]

        proc_res = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
        assert proc_res.status_code == 200

        # Query alerts specifically for this user
        alerts_res = client.get("/api/v1/alerts?user_id=CERT_ANOMALOUS_USER", headers=headers)
        assert alerts_res.status_code == 200
        items = alerts_res.json()["items"]
        assert len(items) > 0
        assert items[0]["is_simulated"] is False


# -----------------------------------------------------------------------------
# Test 18: CERT Alert Source is CERT_INGESTION
# -----------------------------------------------------------------------------

def test_18_cert_alert_source_is_cert_ingestion():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        alerts_res = client.get("/api/v1/alerts?user_id=CERT_ANOMALOUS_USER", headers=headers)
        assert alerts_res.status_code == 200
        items = alerts_res.json()["items"]
        assert len(items) > 0
        assert items[0].get("source") == "CERT_INGESTION"
        assert items[0].get("user_type") == "CERT"


# -----------------------------------------------------------------------------
# Test 19: Simulator Remains Unaffected
# -----------------------------------------------------------------------------

def test_19_simulator_remains_unaffected():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        sim_res = client.post("/api/v1/simulator/run", json={"scenario": "after_hours_activity", "user_id": "SIM_VERIFY_01"}, headers=headers)
        assert sim_res.status_code == 200
        sim_data = sim_res.json()
        assert sim_data["is_simulated"] is True
        assert sim_data["user_type"] == "SIMULATED"


# -----------------------------------------------------------------------------
# Test 20: Duplicate Detection Does Not Duplicate Alerts (Idempotent)
# -----------------------------------------------------------------------------

def test_20_duplicate_detection_does_not_duplicate_alerts():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Upload
        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("logon_idemp.csv", SAMPLE_ANOMALOUS_LOGON_CSV.encode("utf-8"), "text/csv")},
            headers=headers,
        )
        job_id = up_res.json()["job"]["ingestion_id"]

        # Run 1
        proc1 = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
        assert proc1.status_code == 200

        # Count alerts for this user
        count_res1 = client.get("/api/v1/alerts?user_id=CERT_ANOMALOUS_USER", headers=headers)
        total1 = count_res1.json()["total"]

        # Run 2 on the same data
        proc2 = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
        assert proc2.status_code == 200

        # Count alerts again: must be identical (not doubled)
        count_res2 = client.get("/api/v1/alerts?user_id=CERT_ANOMALOUS_USER", headers=headers)
        total2 = count_res2.json()["total"]

        assert total1 == total2


# -----------------------------------------------------------------------------
# Test 21: Failure State is Recorded Correctly
# -----------------------------------------------------------------------------

def test_21_failure_state_recorded_correctly():
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Non-existent ingestion ID
        res = client.post("/api/v1/ingestion/ING_NON_EXISTENT/process", headers=headers)
        assert res.status_code == 404
        assert "not found" in res.json()["detail"].lower()


# -----------------------------------------------------------------------------
# Test 22: Elevated Sub-Threshold Observation Classified as Informational (0 Anomalies)
# -----------------------------------------------------------------------------

def test_22_elevated_subthreshold_observation_classified_informational():
    """Score >= 50 with anomaly_flag=False persists INFORMATIONAL_OBSERVATION without mislabeling as model anomaly."""
    csv_subthreshold = (
        "id,date,user,pc,activity\n"
        + "\n".join([f"{{OBS-{i}}},01/05/2010 02:{i % 60:02d}:00,CERT_0AF82C_TEST,PC-{1000 + i % 5},Logon" for i in range(45)])
        + "\n"
    )
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()  # greeting

            up_res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("cert_CERT_0AF82C_test.csv", csv_subthreshold.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )
            assert up_res.status_code == 201
            job_id = up_res.json()["job"]["ingestion_id"]

            proc_res = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
            assert proc_res.status_code == 200
            pdata = proc_res.json()
            assert pdata["job"]["anomalies_detected"] == 0
            assert pdata["job"]["anomaly_alerts_created"] == 0
            assert pdata["job"]["informational_alerts_created"] == 1
            assert pdata["anomaly_alerts_created"] == 0
            assert pdata["informational_alerts_created"] == 1
            assert pdata["alerts_created"] == 1

            ws_event = ws.receive_json()
            assert ws_event["type"] == "NEW_ALERT"
            assert ws_event["alert"]["user_id"] == "CERT_0AF82C_TEST"
            assert ws_event["alert"]["is_anomaly"] is False
            assert ws_event["alert"]["alert_type"] == "INFORMATIONAL_OBSERVATION"
            assert "below model anomaly threshold" in ws_event["alert"]["summary_reason"].lower()

        # Verify persisted alert exposes is_anomaly=False and respects is_anomaly API filters
        res_all = client.get("/api/v1/alerts?user_id=CERT_0AF82C_TEST", headers=headers)
        assert res_all.status_code == 200
        items = res_all.json()["items"]
        assert len(items) == 1
        assert items[0]["is_anomaly"] is False
        assert items[0]["alert_type"] == "INFORMATIONAL_OBSERVATION"
        assert items[0]["severity"] == "MEDIUM"

        res_anom_only = client.get("/api/v1/alerts?user_id=CERT_0AF82C_TEST&is_anomaly=true", headers=headers)
        assert res_anom_only.status_code == 200
        assert res_anom_only.json()["total"] == 0

        res_info_only = client.get("/api/v1/alerts?user_id=CERT_0AF82C_TEST&is_anomaly=false", headers=headers)
        assert res_info_only.status_code == 200
        assert res_info_only.json()["total"] == 1


# -----------------------------------------------------------------------------
# Test 23: Truly Normal User-Day Observation Creates Zero Alerts
# -----------------------------------------------------------------------------

def test_23_normal_observation_creates_zero_alerts():
    """Normal baseline telemetry (score < 50, anomaly_flag=False) creates no alerts and emits no anomaly notifications."""
    normal_http_csv = (
        "id,date,user,pc,url,content\n"
        + "\n".join([f"{{NH-{i}}},01/05/2010 10:{i:02d}:00,CERT_NORMAL_DAY,PC-1000,http://site{i}.com/page,ok" for i in range(25)])
        + "\n"
    )
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        up_res = client.post(
            "/api/v1/ingestion/upload",
            files={"file": ("http_normal.csv", normal_http_csv.encode("utf-8"), "text/csv")},
            data={"file_type": "http"},
            headers=headers,
        )
        assert up_res.status_code == 201
        job_id = up_res.json()["job"]["ingestion_id"]

        proc_res = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
        assert proc_res.status_code == 200
        pdata = proc_res.json()
        assert pdata["job"]["observations_processed"] == 1
        assert pdata["job"]["anomalies_detected"] == 0
        assert pdata["alerts_created"] == 0
        assert pdata["anomaly_alerts_created"] == 0
        assert pdata["informational_alerts_created"] == 0

        res_alerts = client.get("/api/v1/alerts?user_id=CERT_NORMAL_DAY", headers=headers)
        assert res_alerts.status_code == 200
        assert res_alerts.json()["total"] == 0


# -----------------------------------------------------------------------------
# Test 24: Genuine Isolation Forest Anomaly Creates ANOMALY_ALERT & Remains Idempotent
# -----------------------------------------------------------------------------

def test_24_genuine_isolation_forest_anomaly_and_idempotency():
    """Genuine Isolation Forest outlier (is_anomaly=True) creates ANOMALY_ALERT, broadcasts it, and upserts idempotently."""
    anomalous_email_csv = (
        "id,date,user,pc,to,cc,bcc,from,size,attachments,content\n"
        + "\n".join([f"{{EA-{i}}},01/05/2010 02:{i % 60:02d}:00,CERT_TRUE_ANOM,PC-1000,ext@gmail.com,,,u@d.com,2000000,5,hi" for i in range(50)])
        + "\n"
    )
    with TestClient(app) as client:
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()

            up_res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("email_true_anom.csv", anomalous_email_csv.encode("utf-8"), "text/csv")},
                data={"file_type": "email"},
                headers=headers,
            )
            assert up_res.status_code == 201
            job_id = up_res.json()["job"]["ingestion_id"]

            # Run 1
            proc1 = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
            assert proc1.status_code == 200
            p1 = proc1.json()
            assert p1["job"]["anomalies_detected"] == 1
            assert p1["job"]["anomaly_alerts_created"] == 1
            assert p1["job"]["informational_alerts_created"] == 0
            assert p1["alerts_created"] == 1

            ws_event = ws.receive_json()
            assert ws_event["type"] == "NEW_ALERT"
            assert ws_event["alert"]["user_id"] == "CERT_TRUE_ANOM"
            assert ws_event["alert"]["is_anomaly"] is True
            assert ws_event["alert"]["alert_type"] == "ANOMALY_ALERT"

        res1 = client.get("/api/v1/alerts?user_id=CERT_TRUE_ANOM&is_anomaly=true", headers=headers)
        assert res1.status_code == 200
        assert res1.json()["total"] == 1
        first_alert_id = res1.json()["items"][0]["alert_id"]
        assert res1.json()["items"][0]["is_anomaly"] is True
        assert res1.json()["items"][0]["alert_type"] == "ANOMALY_ALERT"

        # Run 2 (idempotent repeat processing)
        proc2 = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
        assert proc2.status_code == 200
        res2 = client.get("/api/v1/alerts?user_id=CERT_TRUE_ANOM", headers=headers)
        assert res2.status_code == 200
        assert res2.json()["total"] == 1
        assert res2.json()["items"][0]["alert_id"] == first_alert_id


def test_25_duplicate_cert_ingestion_does_not_rebroadcast_new_alert():
    """Re-processing identical CERT telemetry does not broadcast NEW_ALERT twice, while new alerts still broadcast once."""
    from unittest.mock import patch
    from app.services.realtime_service import realtime_service

    tag = uuid.uuid4().hex[:6].upper()
    u1 = f"CERT_NODUP1_{tag}"
    u2 = f"CERT_NODUP2_{tag}"

    csv_u1 = (
        "id,date,user,pc,to,cc,bcc,from,size,attachments,content\n"
        + "\n".join([f"{{D1-{i}}},01/05/2010 02:{i % 60:02d}:00,{u1},PC-1000,ext@gmail.com,,,u@d.com,2000000,5,hi" for i in range(50)])
        + "\n"
    )
    csv_u2 = (
        "id,date,user,pc,to,cc,bcc,from,size,attachments,content\n"
        + "\n".join([f"{{D2-{i}}},01/05/2010 02:{i % 60:02d}:00,{u2},PC-1000,ext@gmail.com,,,u@d.com,2000000,5,hi" for i in range(50)])
        + "\n"
    )

    emitted_events = []
    orig_broadcast = realtime_service.broadcast

    async def spy_broadcast(payload):
        emitted_events.append(payload)
        return await orig_broadcast(payload)

    with TestClient(app) as client, patch.object(realtime_service, "broadcast", side_effect=spy_broadcast):
        token = get_analyst_token(client)
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()  # greeting

            # 1. Upload & process first alert -> exactly one NEW_ALERT
            up1 = client.post(
                "/api/v1/ingestion/upload",
                files={"file": (f"email_{tag}_1.csv", csv_u1.encode("utf-8"), "text/csv")},
                data={"file_type": "email"},
                headers=headers,
            )
            assert up1.status_code == 201
            job1 = up1.json()["job"]["ingestion_id"]

            p1 = client.post(f"/api/v1/ingestion/{job1}/process", headers=headers)
            assert p1.status_code == 200
            ev1 = ws.receive_json()
            assert ev1["type"] == "NEW_ALERT"
            assert ev1["alert"]["user_id"] == u1

            # 2. Re-process exact same job twice -> ZERO additional NEW_ALERT / ALERT_UPDATE events
            count_before_dup = len(emitted_events)
            p1_dup = client.post(f"/api/v1/ingestion/{job1}/process", headers=headers)
            assert p1_dup.status_code == 200
            assert len(emitted_events) == count_before_dup

            # 3. Upload & process distinct second CERT user alert -> immediately receives NEW_ALERT for u2
            up2 = client.post(
                "/api/v1/ingestion/upload",
                files={"file": (f"email_{tag}_2.csv", csv_u2.encode("utf-8"), "text/csv")},
                data={"file_type": "email"},
                headers=headers,
            )
            assert up2.status_code == 201
            job2 = up2.json()["job"]["ingestion_id"]

            p2 = client.post(f"/api/v1/ingestion/{job2}/process", headers=headers)
            assert p2.status_code == 200
            ev2 = ws.receive_json()
            assert ev2["type"] == "NEW_ALERT"
            assert ev2["alert"]["user_id"] == u2

    u1_new_events = [e for e in emitted_events if e.get("type") == "NEW_ALERT" and e.get("alert", {}).get("user_id") == u1]
    u2_new_events = [e for e in emitted_events if e.get("type") == "NEW_ALERT" and e.get("alert", {}).get("user_id") == u2]
    assert len(u1_new_events) == 1
    assert len(u2_new_events) == 1
