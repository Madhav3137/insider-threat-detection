"""Phase 11: Real-Time SOC Detection & WebSocket Test Suite.

Covers all 12 specified test cases:
1. WebSocket authentication required
2. Unauthenticated / invalid connection rejected (WS 1008 Policy Violation)
3. Valid authenticated connection accepted (returns CONNECTION_ESTABLISHED)
4. Connection manager tracks active clients
5. Client disconnect handling cleans up active clients
6. New alert broadcast received by connected client
7. Alert event schema compliance (no sensitive secrets leaked)
8. Simulator alert broadcast integration
9. CERT alert broadcast integration
10. Multiple connected clients receive concurrent broadcasts
11. One disconnected client does not disrupt broadcasts to other clients
12. Existing alert creation and status update remain fully functional
"""

from typing import Any, cast
import pytest
from fastapi import WebSocketDisconnect, status
from fastapi.testclient import TestClient

from app.main import app
from app.services.realtime_service import realtime_service, RealtimeService
from app.services.alert_service import AlertService
from app.core.security import create_access_token


def get_admin_token() -> str:
    return create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})


def get_analyst_token() -> str:
    return create_access_token(data={"sub": "USR_1A59625E", "email": "analyst@sentinel.ai", "role": "ANALYST"})


SAMPLE_ANOMALOUS_LOGON_CSV = (
    "id,date,user,pc,activity\n"
    + "\n".join([f"{{EVT-{i}}},01/05/2010 02:{i % 60:02d}:00,CERT_RT_USER,PC-{1000 + i % 5},Logon" for i in range(45)])
    + "\n"
)


class MockAlertRepo:
    def __init__(self):
        self.alerts = {}
        self._counter = 1

    async def create_or_update_alert(self, alert_data):
        doc = dict(alert_data)
        if "alert_id" not in doc:
            doc["alert_id"] = f"ALT-MOCK-{self._counter}"
            self._counter += 1
        self.alerts[doc["alert_id"]] = doc
        return doc

    async def get_alert_by_id(self, alert_id):
        return self.alerts.get(alert_id)

    async def update_status(self, alert_id, new_status):
        if alert_id in self.alerts:
            self.alerts[alert_id]["status"] = new_status
            return self.alerts[alert_id]
        return None


# -----------------------------------------------------------------------------
# Test 1: WebSocket Authentication Required
# -----------------------------------------------------------------------------

def test_1_websocket_auth_required():
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect("/api/v1/ws/alerts"):
                pass
        assert exc.value.code == status.WS_1008_POLICY_VIOLATION


# -----------------------------------------------------------------------------
# Test 2: Invalid / Tampered Token Rejected
# -----------------------------------------------------------------------------

def test_2_invalid_token_rejected():
    with TestClient(app) as client:
        with pytest.raises(WebSocketDisconnect) as exc:
            with client.websocket_connect("/api/v1/ws/alerts?token=invalid.tampered.jwt"):
                pass
        assert exc.value.code == status.WS_1008_POLICY_VIOLATION


# -----------------------------------------------------------------------------
# Test 3: Valid Authenticated Connection Accepted
# -----------------------------------------------------------------------------

def test_3_valid_authenticated_connection():
    with TestClient(app) as client:
        token = get_admin_token()
        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "CONNECTION_ESTABLISHED"
            assert "SentinelAI" in msg["message"]
            assert msg["user"]["email"] == "admin@sentinel.ai"
            assert msg["user"]["role"] == "ADMIN"


# -----------------------------------------------------------------------------
# Test 4: Connection Manager Tracks Active Clients
# -----------------------------------------------------------------------------

def test_4_connection_manager_tracking():
    with TestClient(app) as client:
        initial = realtime_service.connection_count
        token = get_admin_token()

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()
            assert realtime_service.connection_count == initial + 1


# -----------------------------------------------------------------------------
# Test 5: Client Disconnect Cleanup
# -----------------------------------------------------------------------------

def test_5_client_disconnect_cleanup():
    with TestClient(app) as client:
        initial = realtime_service.connection_count
        token = get_admin_token()

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()
            assert realtime_service.connection_count == initial + 1

        assert realtime_service.connection_count == initial


# -----------------------------------------------------------------------------
# Test 6: New Alert Broadcast
# -----------------------------------------------------------------------------

def test_6_new_alert_broadcast():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()  # greeting

            res = client.post(
                "/api/v1/simulator/run",
                json={"scenario": "multi_action_risk", "user_id": "SIM_RT_TEST6"},
                headers=headers,
            )
            assert res.status_code == 200

            event = ws.receive_json()
            assert event["type"] == "NEW_ALERT"
            assert "alert" in event
            assert event["alert"]["user_id"] == "SIM_RT_TEST6"


# -----------------------------------------------------------------------------
# Test 7: Alert Event Schema Compliance
# -----------------------------------------------------------------------------

def test_7_alert_event_schema():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()

            res = client.post(
                "/api/v1/simulator/run",
                json={"scenario": "multi_action_risk", "user_id": "SIM_RT_TEST7"},
                headers=headers,
            )
            assert res.status_code == 200

            event = ws.receive_json()
            assert event["type"] == "NEW_ALERT"
            assert "timestamp" in event
            alert_data = event["alert"]
            for required_field in ["alert_id", "user_id", "source", "severity", "anomaly_score", "is_simulated", "status"]:
                assert required_field in alert_data, f"Missing {required_field} in alert payload"

            # Verify no secret leakage
            event_str = str(event).lower()
            assert "password" not in event_str
            assert "secret" not in event_str
            assert "raw_csv" not in event_str


# -----------------------------------------------------------------------------
# Test 8: Simulator Alert Broadcast Integration
# -----------------------------------------------------------------------------

def test_8_simulator_alert_broadcast():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()

            res = client.post(
                "/api/v1/simulator/run",
                json={"scenario": "multi_action_risk", "user_id": "SIM_RT_TEST8"},
                headers=headers,
            )
            assert res.status_code == 200

            event = ws.receive_json()
            assert event["type"] == "NEW_ALERT"
            assert event["alert"]["source"] == "SIMULATOR"
            assert event["alert"]["is_simulated"] is True
            assert event["alert"]["severity"] in ["HIGH", "CRITICAL"]


# -----------------------------------------------------------------------------
# Test 9: CERT Alert Broadcast Integration
# -----------------------------------------------------------------------------

def test_9_cert_alert_broadcast():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws:
            _ = ws.receive_json()

            # 1. Upload anomalous CERT logon CSV
            up_res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("cert_rt_logon.csv", SAMPLE_ANOMALOUS_LOGON_CSV.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )
            assert up_res.status_code == 201
            job_id = up_res.json()["job"]["ingestion_id"]

            # 2. Process dataset through ML pipeline
            proc_res = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
            assert proc_res.status_code == 200

            # 3. Receive real-time broadcast of the CERT anomaly
            event = ws.receive_json()
            assert event["type"] == "NEW_ALERT"
            assert event["alert"]["source"] == "CERT_INGESTION"
            assert event["alert"]["is_simulated"] is False
            assert event["alert"]["user_id"] == "CERT_RT_USER"


# -----------------------------------------------------------------------------
# Test 10: Multiple Connected Clients Receive Broadcast
# -----------------------------------------------------------------------------

def test_10_multiple_connected_clients():
    with TestClient(app) as client:
        token = get_admin_token()
        headers = {"Authorization": f"Bearer {token}"}

        with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws1:
            _ = ws1.receive_json()
            with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as ws2:
                _ = ws2.receive_json()

                assert realtime_service.connection_count >= 2

                res = client.post(
                    "/api/v1/simulator/run",
                    json={"scenario": "multi_action_risk", "user_id": "SIM_RT_TEST10"},
                    headers=headers,
                )
                assert res.status_code == 200

                msg1 = ws1.receive_json()
                msg2 = ws2.receive_json()

                assert msg1["type"] == "NEW_ALERT"
                assert msg2["type"] == "NEW_ALERT"
                assert msg1["alert"]["alert_id"] == msg2["alert"]["alert_id"]


# -----------------------------------------------------------------------------
# Test 11: One Disconnected Client Does Not Break Others
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_11_one_disconnected_client_does_not_break_others():
    manager = RealtimeService()

    class MockHealthyWS:
        def __init__(self):
            self.received = []
        async def send_json(self, data):
            self.received.append(data)

    class MockFailingWS:
        async def send_json(self, data):
            raise ConnectionResetError("Client dropped unexpectedly")

    h1 = MockHealthyWS()
    fail = MockFailingWS()
    h2 = MockHealthyWS()

    manager.active_connections.add(cast(Any, h1))
    manager.active_connections.add(cast(Any, fail))
    manager.active_connections.add(cast(Any, h2))

    delivered = await manager.broadcast({"type": "NEW_ALERT", "test": True})

    assert delivered == 2
    assert manager.connection_count == 2
    assert len(h1.received) == 1
    assert len(h2.received) == 1


# -----------------------------------------------------------------------------
# Test 12: Existing Alert Creation Remains Functional
# -----------------------------------------------------------------------------

@pytest.mark.anyio
async def test_12_existing_alert_creation_remains_functional():
    mock_repo = MockAlertRepo()
    service = AlertService(repo=mock_repo)

    alert_data = {
        "user_id": "EMP_RT_99",
        "date": "2026-09-20",
        "anomaly_score": 91.2,
        "severity": "CRITICAL",
        "status": "OPEN",
    }
    created = await service.create_alert(alert_data)
    assert created["alert_id"] == "ALT-MOCK-1"
    assert created["user_id"] == "EMP_RT_99"
    assert created["status"] == "OPEN"

    # Status update
    updated = await service.update_alert_status("ALT-MOCK-1", "INVESTIGATING")
    assert updated is not None
    assert updated["status"] == "INVESTIGATING"

    retrieved = await service.get_alert_by_id("ALT-MOCK-1")
    assert retrieved is not None
    assert retrieved["status"] == "INVESTIGATING"


@pytest.mark.anyio
async def test_13_idempotent_upsert_emits_new_alert_once_and_update_on_change():
    """Duplicate upserts never emit NEW_ALERT twice; meaningful changes emit ALERT_UPDATE."""
    import uuid
    from unittest.mock import patch
    from app.db.database import db_manager
    from app.db.repositories import AlertRepository
    from app.core.config import settings

    await db_manager.connect(settings.MONGODB_URI, settings.MONGODB_DATABASE)
    repo = AlertRepository()
    service = AlertService(repo=repo)
    uid = f"CERT_UPSERT_{uuid.uuid4().hex[:6].upper()}"

    events = []

    async def capture_broadcast(payload):
        events.append(payload)
        return 1

    base_alert = {
        "user_id": uid,
        "date": "2011-06-15",
        "anomaly_score": 88.0,
        "severity": "HIGH",
        "is_anomaly": True,
        "alert_type": "ANOMALY_ALERT",
        "summary_reason": "Anomalous behavioral activity flagged by Isolation Forest",
        "features": {"login_count": 5.0, "total_events": 42.0},
        "behavioral_deviations": [{"feature": "login_count", "value": 5.0, "z_score": 3.5}],
        "model_version": "v1.0-primary-20feat",
        "source": "CERT_INGESTION",
        "is_simulated": False,
        "user_type": "CERT",
        "detection_id": "DET_RUN_1",
        "ingestion_id": "ING_RUN_1",
        "status": "OPEN",
    }

    with patch.object(realtime_service, "broadcast", side_effect=capture_broadcast):
        # 1. Initial insert -> NEW_ALERT
        a1 = await service.create_alert(dict(base_alert))
        assert "_upsert_action" not in a1
        assert len(events) == 1
        assert events[-1]["type"] == "NEW_ALERT"

        # 2. Idempotent repeat (only detection_id/ingestion_id differ) -> no broadcast
        a2 = await service.create_alert({
            **base_alert,
            "detection_id": "DET_RUN_2",
            "ingestion_id": "ING_RUN_2",
        })
        assert a2["alert_id"] == a1["alert_id"]
        assert len(events) == 1

        # 3. Meaningful data change -> ALERT_UPDATE (not NEW_ALERT)
        a3 = await service.create_alert({
            **base_alert,
            "anomaly_score": 94.5,
            "severity": "CRITICAL",
            "detection_id": "DET_RUN_3",
            "ingestion_id": "ING_RUN_3",
        })
        assert a3["alert_id"] == a1["alert_id"]
        assert len(events) == 2
        assert events[-1]["type"] == "ALERT_UPDATE"
        assert events[-1]["alert"]["anomaly_score"] == 94.5

        # 4. Different date -> genuinely new alert -> NEW_ALERT
        a4 = await service.create_alert({
            **base_alert,
            "date": "2011-06-16",
        })
        assert a4["alert_id"] != a1["alert_id"]
        assert len(events) == 3
        assert events[-1]["type"] == "NEW_ALERT"
