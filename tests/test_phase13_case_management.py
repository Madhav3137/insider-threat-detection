"""Phase 13: SOC Case & Incident Management Backend Foundation Test Suite.

Covers all 26 required test specifications:
1. Manual case creation
2. Atomic sequential Case ID generation (CASE-YYYYMMDD-XXXX)
3. Case creation from alert (POST /api/v1/alerts/{alert_id}/case)
4. Duplicate case prevention for active alert (409 Conflict)
5. Case listing with deterministic ordering
6. Case pagination
7. Multi-parameter case filtering
8. Case detail retrieval with populated alerts
9. Valid status transitions (OPEN -> INVESTIGATING -> RESOLVED -> CLOSED)
10. Invalid status transitions rejected (400 Bad Request)
11. Case assignment to analyst
12. Unauthorized assignment or mutation by VIEWER (403 Forbidden)
13. Append-only case notes
14. Audit timeline generation
15. Linking alerts to case
16. Duplicate alert link prevention (400 Bad Request)
17. Unlinking alerts from case
18. Case resolution with standard taxonomy
19. Case closure
20. Case reopening
21. Case statistics aggregation endpoint (/api/v1/cases/stats)
22. RBAC enforcement across roles
23. Real CERT case source preservation (CERT, is_simulated=False)
24. Simulator case source preservation (SIMULATOR, is_simulated=True)
25. MIXED case source handling (MIXED, is_simulated=False)
26. WebSocket event broadcasts for case lifecycle events
"""

import re
import uuid
import pytest
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient

from app.main import app
from app.core.security import create_access_token
from app.services.realtime_service import realtime_service


# -----------------------------------------------------------------------------
# Test Fixtures and Helpers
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


def create_sim_alert(client: TestClient, headers: dict) -> dict:
    """Creates a simulated alert using simulator run endpoint."""
    user_tag = f"SIM_{uuid.uuid4().hex[:6].upper()}"
    res = client.post(
        "/api/v1/simulator/run",
        json={"scenario": "multi_action_risk", "user_id": user_tag},
        headers=headers,
    )
    assert res.status_code == 200
    alert_id = res.json().get("alert_id")
    assert alert_id is not None
    alert_res = client.get(f"/api/v1/alerts/{alert_id}", headers=headers)
    return alert_res.json()


def create_cert_alert(client: TestClient, headers: dict) -> dict:
    """Creates a real CERT alert using the ingestion endpoint."""
    user_tag = f"CERT_{uuid.uuid4().hex[:6].upper()}"
    csv_data = (
        "id,date,user,pc,activity\n"
        + "\n".join([f"{{EVT-{i}}},01/05/2010 02:{i % 60:02d}:00,{user_tag},PC-{1000 + i % 5},Logon" for i in range(45)])
        + "\n"
    )
    up_res = client.post(
        "/api/v1/ingestion/upload",
        files={"file": (f"cert_{user_tag}.csv", csv_data.encode("utf-8"), "text/csv")},
        data={"file_type": "logon"},
        headers=headers,
    )
    assert up_res.status_code == 201
    job_id = up_res.json()["job"]["ingestion_id"]
    proc_res = client.post(f"/api/v1/ingestion/{job_id}/process", headers=headers)
    assert proc_res.status_code == 200

    alerts_res = client.get(f"/api/v1/alerts?user_id={user_tag}", headers=headers)
    assert alerts_res.status_code == 200
    items = alerts_res.json().get("items", [])
    assert len(items) > 0
    return items[0]


# -----------------------------------------------------------------------------
# 1. Manual Case Creation
# -----------------------------------------------------------------------------
def test_manual_case_creation(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    payload = {
        "title": "Suspicious Off-Hours Data Access",
        "description": "Analyst observed anomalous file exfiltration activity after hours.",
        "severity": "HIGH",
        "priority": "P1",
        "affected_user_ids": ["USR_OFFHOURS_01", "USR_OFFHOURS_02"],
    }
    response = client.post("/api/v1/cases", json=payload, headers=headers)
    assert response.status_code == 201
    data = response.json()
    assert re.match(r"^CASE-\d{8}-\d{4}$", data["case_id"])
    assert data["title"] == payload["title"]
    assert data["status"] == "OPEN"
    assert data["severity"] == "HIGH"
    assert data["priority"] == "P1"
    assert data["affected_user_ids"] == payload["affected_user_ids"]
    assert len(data["timeline"]) >= 1
    assert data["timeline"][0]["event_type"] == "CASE_CREATED"


# -----------------------------------------------------------------------------
# 2. Case ID Generation (CASE-YYYYMMDD-XXXX)
# -----------------------------------------------------------------------------
def test_case_id_generation_deterministic_sequential(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    res1 = client.post("/api/v1/cases", json={"title": "Seq Case 1"}, headers=headers)
    res2 = client.post("/api/v1/cases", json={"title": "Seq Case 2"}, headers=headers)
    assert res1.status_code == 201
    assert res2.status_code == 201
    cid1 = res1.json()["case_id"]
    cid2 = res2.json()["case_id"]
    match1 = re.match(r"^CASE-(\d{8})-(\d{4})$", cid1)
    match2 = re.match(r"^CASE-(\d{8})-(\d{4})$", cid2)
    assert match1 and match2
    if match1.group(1) == match2.group(1):
        assert int(match2.group(2)) == int(match1.group(2)) + 1


# -----------------------------------------------------------------------------
# 3. Case Creation from Alert (POST /api/v1/alerts/{alert_id}/case)
# -----------------------------------------------------------------------------
def test_case_creation_from_alert(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    alert_id = alert["alert_id"]

    response = client.post(
        f"/api/v1/alerts/{alert_id}/case",
        json={"priority": "P1", "notes": "Escalating critical CERT incident"},
        headers=headers,
    )
    assert response.status_code == 201
    data = response.json()
    assert re.match(r"^CASE-\d{8}-\d{4}$", data["case_id"])
    assert alert_id in data["related_alert_ids"]
    assert alert["user_id"] in data["affected_user_ids"]
    assert data["source"] == "CERT"
    assert data["is_simulated"] is False
    assert data["severity"] == alert["severity"]
    assert data["priority"] == "P1"


# -----------------------------------------------------------------------------
# 4. Duplicate Case Prevention for Active Alert (409 Conflict)
# -----------------------------------------------------------------------------
def test_duplicate_case_prevention_for_active_alert(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    alert_id = alert["alert_id"]

    # First escalation succeeds
    res1 = client.post(f"/api/v1/alerts/{alert_id}/case", json={}, headers=headers)
    assert res1.status_code == 201
    first_case_id = res1.json()["case_id"]

    # Second escalation attempt must fail with 409 Conflict
    res2 = client.post(f"/api/v1/alerts/{alert_id}/case", json={}, headers=headers)
    assert res2.status_code == 409
    assert first_case_id in res2.json()["detail"]


# -----------------------------------------------------------------------------
# 5. Case Listing
# -----------------------------------------------------------------------------
def test_case_listing(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    client.post("/api/v1/cases", json={"title": "List Test Case A"}, headers=headers)
    client.post("/api/v1/cases", json={"title": "List Test Case B"}, headers=headers)

    response = client.get("/api/v1/cases", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert "cases" in body
    assert "total" in body
    assert body["total"] >= 2
    assert isinstance(body["cases"], list)
    if len(body["cases"]) >= 2:
        assert body["cases"][0]["updated_at"] >= body["cases"][1]["updated_at"]


# -----------------------------------------------------------------------------
# 6. Case Pagination
# -----------------------------------------------------------------------------
def test_case_pagination(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    for i in range(3):
        client.post("/api/v1/cases", json={"title": f"Pagination Case {i}"}, headers=headers)

    p1 = client.get("/api/v1/cases?page=1&limit=2", headers=headers).json()
    assert p1["page"] == 1
    assert p1["limit"] == 2
    assert len(p1["cases"]) <= 2
    assert p1["total_pages"] >= 2

    p2 = client.get("/api/v1/cases?page=2&limit=2", headers=headers).json()
    assert p2["page"] == 2
    assert len(p2["cases"]) <= 2
    if p1["cases"] and p2["cases"]:
        assert p1["cases"][0]["case_id"] != p2["cases"][0]["case_id"]


# -----------------------------------------------------------------------------
# 7. Case Filtering
# -----------------------------------------------------------------------------
def test_case_filtering(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    tag = uuid.uuid4().hex[:6]
    client.post(
        "/api/v1/cases",
        json={
            "title": f"Filter Target Case {tag}",
            "severity": "CRITICAL",
            "priority": "P1",
            "affected_user_ids": [f"FILTER_USER_{tag}"],
        },
        headers=headers,
    )

    # Filter by severity
    res_sev = client.get("/api/v1/cases?severity=CRITICAL", headers=headers).json()
    assert all(c["severity"] == "CRITICAL" for c in res_sev["cases"])

    # Filter by priority
    res_pri = client.get("/api/v1/cases?priority=P1", headers=headers).json()
    assert all(c["priority"] == "P1" for c in res_pri["cases"])

    # Filter by affected_user_id
    res_usr = client.get(f"/api/v1/cases?affected_user_id=FILTER_USER_{tag}", headers=headers).json()
    assert len(res_usr["cases"]) >= 1
    assert any(c["title"] == f"Filter Target Case {tag}" for c in res_usr["cases"])


# -----------------------------------------------------------------------------
# 8. Case Detail with Populated Alerts
# -----------------------------------------------------------------------------
def test_case_detail_with_populated_alerts(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    alert_id = alert["alert_id"]

    create_res = client.post(
        f"/api/v1/alerts/{alert_id}/case",
        json={"title": "Detail Populated Case"},
        headers=headers,
    )
    case_id = create_res.json()["case_id"]

    detail_res = client.get(f"/api/v1/cases/{case_id}?populate_alerts=true", headers=headers)
    assert detail_res.status_code == 200
    case_detail = detail_res.json()
    assert case_detail["case_id"] == case_id
    assert len(case_detail["related_alerts"]) >= 1
    assert case_detail["related_alerts"][0]["alert_id"] == alert_id
    assert case_detail["related_alerts"][0]["severity"] == alert["severity"]


# -----------------------------------------------------------------------------
# 9. Valid Status Transitions (OPEN -> INVESTIGATING -> RESOLVED -> CLOSED)
# -----------------------------------------------------------------------------
def test_valid_status_transitions(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Status Transition Case"}, headers=headers).json()
    case_id = c["case_id"]
    assert c["status"] == "OPEN"

    # OPEN -> INVESTIGATING
    res_inv = client.patch(
        f"/api/v1/cases/{case_id}/status",
        json={"status": "INVESTIGATING", "reason": "Analyst began triage"},
        headers=headers,
    )
    assert res_inv.status_code == 200
    assert res_inv.json()["status"] == "INVESTIGATING"

    # INVESTIGATING -> RESOLVED
    res_res = client.post(
        f"/api/v1/cases/{case_id}/resolve",
        json={"resolution_type": "CONFIRMED_INCIDENT", "summary": "Confirmed malicious insider USB copy"},
        headers=headers,
    )
    assert res_res.status_code == 200
    assert res_res.json()["status"] == "RESOLVED"
    assert res_res.json()["resolution"]["resolution_type"] == "CONFIRMED_INCIDENT"

    # RESOLVED -> CLOSED
    res_close = client.post(f"/api/v1/cases/{case_id}/close", headers=headers)
    assert res_close.status_code == 200
    assert res_close.json()["status"] == "CLOSED"
    assert res_close.json()["closed_at"] is not None


# -----------------------------------------------------------------------------
# 10. Invalid Status Transitions Rejected (400 Bad Request)
# -----------------------------------------------------------------------------
def test_invalid_status_transitions_rejected(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Invalid Transition Case"}, headers=headers).json()
    case_id = c["case_id"]

    # Direct OPEN -> CLOSED is rejected
    bad_res1 = client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "CLOSED"}, headers=headers)
    assert bad_res1.status_code == 400
    assert "invalid status transition" in bad_res1.json()["detail"].lower()

    # Move to INVESTIGATING
    client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers)

    # INVESTIGATING -> OPEN is rejected
    bad_res2 = client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "OPEN"}, headers=headers)
    assert bad_res2.status_code == 400


# -----------------------------------------------------------------------------
# 11. Case Assignment to Analyst
# -----------------------------------------------------------------------------
def test_case_assignment(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Assignment Case"}, headers=headers).json()
    case_id = c["case_id"]

    res = client.patch(
        f"/api/v1/cases/{case_id}/assign",
        json={"assigned_to_user_id": "USR_1A59625E", "notes": "Assigned to primary SOC responder"},
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["assigned_to"] is not None
    assert data["assigned_to"]["user_id"] == "USR_1A59625E"
    assert any(event["event_type"] == "ASSIGNMENT" for event in data["timeline"])


# -----------------------------------------------------------------------------
# 12. Unauthorized Assignment or Mutation by VIEWER (403 Forbidden)
# -----------------------------------------------------------------------------
def test_unauthorized_assignment_or_mutation_by_viewer(client):
    viewer_token = get_viewer_token(client)
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
    analyst_headers = {"Authorization": f"Bearer {get_analyst_token(client)}"}

    # Viewer cannot create a case
    res_create = client.post("/api/v1/cases", json={"title": "Viewer Case"}, headers=viewer_headers)
    assert res_create.status_code == 403

    # Analyst creates a case
    c = client.post("/api/v1/cases", json={"title": "Analyst Case"}, headers=analyst_headers).json()
    case_id = c["case_id"]

    # Viewer cannot assign
    res_assign = client.patch(
        f"/api/v1/cases/{case_id}/assign",
        json={"assigned_to_user_id": "USR_1A59625E"},
        headers=viewer_headers,
    )
    assert res_assign.status_code == 403

    # Viewer CAN read the case
    res_read = client.get(f"/api/v1/cases/{case_id}", headers=viewer_headers)
    assert res_read.status_code == 200


# -----------------------------------------------------------------------------
# 13. Append-Only Case Notes
# -----------------------------------------------------------------------------
def test_append_only_notes(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Notes Test Case"}, headers=headers).json()
    case_id = c["case_id"]

    # Note 1
    res1 = client.post(
        f"/api/v1/cases/{case_id}/notes",
        json={"text": "First analysis note: confirmed unusual USB drive serial."},
        headers=headers,
    )
    assert res1.status_code == 200
    case1 = res1.json()
    assert len(case1["notes"]) == 1
    assert case1["notes"][0]["text"] == "First analysis note: confirmed unusual USB drive serial."

    # Note 2
    res2 = client.post(
        f"/api/v1/cases/{case_id}/notes",
        json={"text": "Second analysis note: checked Active Directory group changes."},
        headers=headers,
    )
    assert res2.status_code == 200
    case2 = res2.json()
    assert len(case2["notes"]) == 2
    assert case2["notes"][0]["text"] == "First analysis note: confirmed unusual USB drive serial."
    assert case2["notes"][1]["text"] == "Second analysis note: checked Active Directory group changes."


# -----------------------------------------------------------------------------
# 14. Audit Timeline Generation
# -----------------------------------------------------------------------------
def test_audit_timeline_generation(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Timeline Test Case"}, headers=headers).json()
    case_id = c["case_id"]

    client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers)
    client.patch(f"/api/v1/cases/{case_id}/assign", json={"assigned_to_user_id": "USR_1A59625E"}, headers=headers)
    client.post(f"/api/v1/cases/{case_id}/notes", json={"text": "Investigating further"}, headers=headers)

    res = client.get(f"/api/v1/cases/{case_id}", headers=headers)
    timeline = res.json()["timeline"]
    actions = [ev["event_type"] for ev in timeline]
    assert "CASE_CREATED" in actions
    assert "STATUS_CHANGE" in actions
    assert "ASSIGNMENT" in actions
    assert "NOTE_ADDED" in actions


# -----------------------------------------------------------------------------
# 15. Linking Alerts to Case
# -----------------------------------------------------------------------------
def test_alert_linking(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    alert_id = alert["alert_id"]

    c = client.post("/api/v1/cases", json={"title": "Alert Link Target Case"}, headers=headers).json()
    case_id = c["case_id"]

    link_res = client.post(f"/api/v1/cases/{case_id}/alerts/{alert_id}", headers=headers)
    assert link_res.status_code == 200
    updated = link_res.json()
    assert alert_id in updated["related_alert_ids"]
    assert alert["user_id"] in updated["affected_user_ids"]
    assert updated["source"] == "CERT"


# -----------------------------------------------------------------------------
# 16. Duplicate Alert Link Prevention
# -----------------------------------------------------------------------------
def test_duplicate_alert_link_prevention(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    alert_id = alert["alert_id"]

    c = client.post("/api/v1/cases", json={"title": "Dup Alert Link Case"}, headers=headers).json()
    case_id = c["case_id"]

    # Link once
    client.post(f"/api/v1/cases/{case_id}/alerts/{alert_id}", headers=headers)
    # Link second time -> 400 Bad Request
    dup_res = client.post(f"/api/v1/cases/{case_id}/alerts/{alert_id}", headers=headers)
    assert dup_res.status_code == 400
    assert "already linked" in dup_res.json()["detail"].lower()


# -----------------------------------------------------------------------------
# 17. Unlinking Alerts from Case
# -----------------------------------------------------------------------------
def test_alert_unlinking(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    alert_id = alert["alert_id"]

    c = client.post(
        f"/api/v1/alerts/{alert_id}/case",
        json={"title": "Unlink Alert Case"},
        headers=headers,
    ).json()
    case_id = c["case_id"]
    assert alert_id in c["related_alert_ids"]

    # Unlink alert
    res = client.delete(f"/api/v1/cases/{case_id}/alerts/{alert_id}", headers=headers)
    assert res.status_code == 200
    updated = res.json()
    assert alert_id not in updated["related_alert_ids"]

    # Underlying alert must still exist
    alert_check = client.get(f"/api/v1/alerts/{alert_id}", headers=headers)
    assert alert_check.status_code == 200


# -----------------------------------------------------------------------------
# 18. Case Resolution with Standard Taxonomy
# -----------------------------------------------------------------------------
def test_case_resolution(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Resolution Taxonomy Case"}, headers=headers).json()
    case_id = c["case_id"]
    client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers)

    res = client.post(
        f"/api/v1/cases/{case_id}/resolve",
        json={
            "resolution_type": "FALSE_POSITIVE",
            "summary": "Authorized scheduled backup process triggered spike.",
            "notes": "Verified against approved change ticket CHG-9921.",
        },
        headers=headers,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "RESOLVED"
    assert data["resolution"]["resolution_type"] == "FALSE_POSITIVE"
    assert data["resolution"]["resolved_by"]["role"] in ["ADMIN", "ANALYST"]
    assert "CHG-9921" in data["resolution"]["notes"]


# -----------------------------------------------------------------------------
# 19. Case Closure
# -----------------------------------------------------------------------------
def test_case_closure(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Closure Case"}, headers=headers).json()
    case_id = c["case_id"]
    client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers)
    client.post(
        f"/api/v1/cases/{case_id}/resolve",
        json={"resolution_type": "BENIGN", "summary": "Normal user routine"},
        headers=headers,
    )

    close_res = client.post(f"/api/v1/cases/{case_id}/close", headers=headers)
    assert close_res.status_code == 200
    data = close_res.json()
    assert data["status"] == "CLOSED"
    assert data["closed_at"] is not None


# -----------------------------------------------------------------------------
# 20. Case Reopening
# -----------------------------------------------------------------------------
def test_case_reopening(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c = client.post("/api/v1/cases", json={"title": "Reopen Test Case"}, headers=headers).json()
    case_id = c["case_id"]
    client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers)
    client.post(
        f"/api/v1/cases/{case_id}/resolve",
        json={"resolution_type": "CONFIRMED_INCIDENT", "summary": "Initial assessment"},
        headers=headers,
    )

    reopen_res = client.post(
        f"/api/v1/cases/{case_id}/reopen",
        json={"reason": "New telemetry received showing subsequent lateral movement"},
        headers=headers,
    )
    assert reopen_res.status_code == 200
    data = reopen_res.json()
    assert data["status"] == "INVESTIGATING"
    actions = [event["event_type"] for event in data["timeline"]]
    assert "CASE_REOPENED" in actions


# -----------------------------------------------------------------------------
# 21. Case Statistics Aggregation Endpoint (/api/v1/cases/stats)
# -----------------------------------------------------------------------------
def test_case_stats_endpoint(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c1 = client.post("/api/v1/cases", json={"title": "Stats Case Open", "severity": "CRITICAL"}, headers=headers).json()
    c2 = client.post("/api/v1/cases", json={"title": "Stats Case Res", "severity": "LOW"}, headers=headers).json()
    client.patch(f"/api/v1/cases/{c2['case_id']}/status", json={"status": "INVESTIGATING"}, headers=headers)
    client.post(
        f"/api/v1/cases/{c2['case_id']}/resolve",
        json={"resolution_type": "BENIGN", "summary": "Test benign"},
        headers=headers,
    )

    stats_res = client.get("/api/v1/cases/stats", headers=headers)
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert "total_cases" in stats
    assert "by_status" in stats
    assert "by_severity" in stats
    assert "by_source" in stats
    assert stats["total_cases"] >= 2
    assert "OPEN" in stats["by_status"]
    assert "RESOLVED" in stats["by_status"]


# -----------------------------------------------------------------------------
# 22. RBAC Enforcement Across Roles
# -----------------------------------------------------------------------------
def test_rbac_enforcement(client):
    admin_headers = {"Authorization": f"Bearer {get_admin_token()}"}
    analyst_headers = {"Authorization": f"Bearer {get_analyst_token(client)}"}
    viewer_headers = {"Authorization": f"Bearer {get_viewer_token(client)}"}

    # Unauthenticated calls rejected with 401
    assert client.get("/api/v1/cases").status_code == 401
    assert client.post("/api/v1/cases", json={"title": "No Auth"}).status_code == 401

    # VIEWER has read-only access
    assert client.get("/api/v1/cases", headers=viewer_headers).status_code == 200
    assert client.get("/api/v1/cases/stats", headers=viewer_headers).status_code == 200
    assert client.post("/api/v1/cases", json={"title": "Viewer Write"}, headers=viewer_headers).status_code == 403

    # ANALYST and ADMIN have full operational write access
    res_a = client.post("/api/v1/cases", json={"title": "Analyst Write"}, headers=analyst_headers)
    assert res_a.status_code == 201
    res_adm = client.post("/api/v1/cases", json={"title": "Admin Write"}, headers=admin_headers)
    assert res_adm.status_code == 201


# -----------------------------------------------------------------------------
# 23. Real CERT Case Source Preservation (CERT, is_simulated=False)
# -----------------------------------------------------------------------------
def test_real_cert_case_source_preservation(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_cert_alert(client, headers)
    res = client.post(f"/api/v1/alerts/{alert['alert_id']}/case", json={}, headers=headers)
    assert res.status_code == 201
    case = res.json()
    assert case["source"] == "CERT"
    assert case["is_simulated"] is False


# -----------------------------------------------------------------------------
# 24. Simulator Case Source Preservation (SIMULATOR, is_simulated=True)
# -----------------------------------------------------------------------------
def test_simulator_case_source_preservation(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    alert = create_sim_alert(client, headers)
    res = client.post(f"/api/v1/alerts/{alert['alert_id']}/case", json={}, headers=headers)
    assert res.status_code == 201
    case = res.json()
    assert case["source"] == "SIMULATOR"
    assert case["is_simulated"] is True


# -----------------------------------------------------------------------------
# 25. MIXED Case Source Handling (MIXED, is_simulated=False)
# -----------------------------------------------------------------------------
def test_mixed_case_source_handling(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    cert_alert = create_cert_alert(client, headers)
    sim_alert = create_sim_alert(client, headers)

    # Create case from CERT alert
    res_c = client.post(f"/api/v1/alerts/{cert_alert['alert_id']}/case", json={}, headers=headers)
    assert res_c.status_code == 201
    case_id = res_c.json()["case_id"]
    assert res_c.json()["source"] == "CERT"

    # Link SIMULATOR alert to the case -> Source transitions to MIXED
    res_link = client.post(f"/api/v1/cases/{case_id}/alerts/{sim_alert['alert_id']}", headers=headers)
    assert res_link.status_code == 200
    case_updated = res_link.json()
    assert case_updated["source"] == "MIXED"
    assert case_updated["is_simulated"] is False


# -----------------------------------------------------------------------------
# 26. WebSocket Event Broadcasts for Case Lifecycle Events
# -----------------------------------------------------------------------------
def test_websocket_event_broadcasts(client):
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    with patch.object(realtime_service, "broadcast", new_callable=AsyncMock) as mock_broadcast:
        # Create case
        c = client.post("/api/v1/cases", json={"title": "WebSocket Broadcast Case"}, headers=headers).json()
        case_id = c["case_id"]
        assert mock_broadcast.called
        event_types = [call.args[0]["type"] for call in mock_broadcast.call_args_list]
        assert "CASE_CREATED" in event_types

        mock_broadcast.reset_mock()
        # Status change
        client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers)
        assert mock_broadcast.called
        assert mock_broadcast.call_args[0][0]["type"] == "CASE_STATUS_CHANGED"

        mock_broadcast.reset_mock()
        # Assignment
        client.patch(f"/api/v1/cases/{case_id}/assign", json={"assigned_to_user_id": "USR_1A59625E"}, headers=headers)
        assert mock_broadcast.called
        assert mock_broadcast.call_args[0][0]["type"] == "CASE_ASSIGNED"

        mock_broadcast.reset_mock()
        # Add note
        client.post(f"/api/v1/cases/{case_id}/notes", json={"text": "Note broadcast test"}, headers=headers)
        assert mock_broadcast.called
        assert mock_broadcast.call_args[0][0]["type"] == "CASE_NOTE_ADDED"


# -----------------------------------------------------------------------------
# 27-30: Data-Integrity & Provenance Attribution Regressions
# -----------------------------------------------------------------------------
def test_27_manual_unlinked_case_is_not_labeled_cert(client):
    """Unlinked manual cases must be classified MANUAL, never CERT."""
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    res = client.post(
        "/api/v1/cases",
        json={"title": "Manual Triage Without Alerts", "severity": "MEDIUM", "priority": "HIGH"},
        headers=headers,
    )
    assert res.status_code == 201
    case = res.json()
    assert case["source"] == "MANUAL"
    assert case["is_simulated"] is False
    assert case["related_alert_ids"] == []
    assert case["affected_user_ids"] == []
    assert case["timeline"][0]["metadata"]["initial_alerts_count"] == 0
    assert case["timeline"][0]["metadata"]["source"] == "MANUAL"


def test_28_cert_provenance_and_unverified_alert_segregation(client):
    """CERT source requires verified CERT alert provenance; unlinking reverts to MANUAL."""
    import pymongo
    from app.core.config import settings

    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    # Real CERT alert created via ingestion pipeline preserves detection/ingestion provenance
    cert_alert = create_cert_alert(client, headers)
    cert_alert_id = cert_alert["alert_id"]
    case_res = client.post(f"/api/v1/alerts/{cert_alert_id}/case", json={}, headers=headers)
    assert case_res.status_code == 201
    cert_case = case_res.json()
    assert cert_case["source"] == "CERT"
    assert cert_alert_id in cert_case["related_alert_ids"]
    assert cert_alert["user_id"] in cert_case["affected_user_ids"]
    meta = cert_case["timeline"][0]["metadata"]
    assert cert_alert_id in meta["related_alert_ids"]
    assert len(meta["originating_detection_ids"]) >= 1
    assert len(meta["originating_ingestion_ids"]) >= 1

    # Unlinking the sole alert reverts the case source to MANUAL rather than CERT
    unlink_res = client.delete(
        f"/api/v1/cases/{cert_case['case_id']}/alerts/{cert_alert_id}",
        headers=headers,
    )
    assert unlink_res.status_code == 200
    assert unlink_res.json()["source"] == "MANUAL"
    assert unlink_res.json()["related_alert_ids"] == []

    # Unprovenanced alert (no source/user_type/detection_id/ingestion_id) cannot claim CERT
    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        unverified_id = str(
            mongo_client[settings.MONGODB_DATABASE]["anomaly_alerts"].insert_one({
                "user_id": "UNVERIFIED_USR",
                "date": "2011-05-01",
                "anomaly_score": 70.0,
                "severity": "HIGH",
                "status": "OPEN",
            }).inserted_id
        )
    finally:
        mongo_client.close()

    unverified_case_res = client.post(
        "/api/v1/cases",
        json={"title": "Unverified Alert Case", "related_alert_ids": [unverified_id]},
        headers=headers,
    )
    assert unverified_case_res.status_code == 201
    assert unverified_case_res.json()["source"] == "MANUAL"


def test_29_invalid_alert_reference_rejected(client):
    """Nonexistent alert IDs must return 400 and never create a silent CERT case."""
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    bad_res = client.post(
        "/api/v1/cases",
        json={"title": "Invalid Alert Link Case", "related_alert_ids": ["NONEXISTENT_ALERT_999"]},
        headers=headers,
    )
    assert bad_res.status_code == 400


def test_30_legacy_unlinked_cert_case_normalized_to_manual_on_read(client):
    """Historical DB docs with source='CERT' and empty related_alert_ids must not read as CERT."""
    import pymongo
    from app.core.config import settings

    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    legacy_case_id = f"CASE-LEGACY-{uuid.uuid4().hex[:6]}"
    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        mongo_client[settings.MONGODB_DATABASE]["cases"].insert_one({
            "case_id": legacy_case_id,
            "title": "Legacy Empty CERT Case",
            "description": "",
            "severity": "MEDIUM",
            "status": "OPEN",
            "priority": "HIGH",
            "assigned_to": None,
            "created_by": {"user_id": "USR_1A59625E", "email": "admin@sentinel.ai", "name": "Admin", "role": "ADMIN"},
            "related_alert_ids": [],
            "affected_user_ids": [],
            "source": "CERT",
            "is_simulated": False,
            "tags": [],
            "notes": [],
            "timeline": [],
            "resolution": None,
            "created_at": "2026-12-04T10:48:16.292952+00:00",
            "updated_at": "2026-12-04T10:48:16.292952+00:00",
        })
    finally:
        mongo_client.close()

    detail_res = client.get(f"/api/v1/cases/{legacy_case_id}", headers=headers)
    assert detail_res.status_code == 200
    assert detail_res.json()["source"] == "MANUAL"

    stats_res = client.get("/api/v1/cases/stats", headers=headers)
    assert stats_res.status_code == 200
    assert "MANUAL" in stats_res.json()["by_source"]


def test_31_case_mutations_preserve_populated_cert_ingestion_alerts(client):
    """All case mutations return populated related_alerts/alerts_detail in-memory without storing them in MongoDB."""
    import pymongo
    from app.core.config import settings

    analyst_tok = get_analyst_token(client)
    admin_tok = get_admin_token()
    analyst_hdr = {"Authorization": f"Bearer {analyst_tok}"}
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        alert_oid = str(
            mongo_client[settings.MONGODB_DATABASE]["anomaly_alerts"].insert_one({
                "user_id": "EIS0041",
                "date": "2010-06-15",
                "anomaly_score": 97.2,
                "severity": "CRITICAL",
                "is_anomaly": True,
                "status": "OPEN",
                "source": "CERT_INGESTION",
                "is_simulated": False,
                "user_type": "CERT",
            }).inserted_id
        )
    finally:
        mongo_client.close()

    def _assert_populated(case_payload):
        assert case_payload["source"] == "CERT"
        for key in ("related_alerts", "alerts_detail"):
            alerts = case_payload.get(key)
            assert isinstance(alerts, list) and len(alerts) == 1
            a = alerts[0]
            assert a["alert_id"] == alert_oid
            assert a["user_id"] == "EIS0041"
            assert a["date"] == "2010-06-15"
            assert a["anomaly_score"] == 97.2
            assert a["severity"] == "CRITICAL"
            assert a["status"] == "OPEN"
            assert a["source"] == "CERT_INGESTION"
            assert a["is_simulated"] is False

    # 1. Create from alert (or create_case with related_alert_ids)
    create_res = client.post(
        "/api/v1/cases",
        json={"title": "Populated Mutation Regression", "related_alert_ids": [alert_oid]},
        headers=analyst_hdr,
    )
    assert create_res.status_code == 201
    case_data = create_res.json()
    case_id = case_data["case_id"]
    _assert_populated(case_data)

    # 2. Status change -> INVESTIGATING
    st_res = client.patch(
        f"/api/v1/cases/{case_id}/status",
        json={"status": "INVESTIGATING"},
        headers=analyst_hdr,
    )
    assert st_res.status_code == 200
    _assert_populated(st_res.json())

    # 3. Assign case
    as_res = client.patch(
        f"/api/v1/cases/{case_id}/assign",
        json={"assigned_to_user_id": "USR_1A59625E"},
        headers=admin_hdr,
    )
    assert as_res.status_code == 200
    _assert_populated(as_res.json())

    # 4. Append analyst note
    note_res = client.post(
        f"/api/v1/cases/{case_id}/notes",
        json={"text": "Verified CERT telemetry provenance."},
        headers=analyst_hdr,
    )
    assert note_res.status_code == 200
    _assert_populated(note_res.json())

    # 5. Resolve case
    res_res = client.post(
        f"/api/v1/cases/{case_id}/resolve",
        json={"resolution_type": "CONFIRMED_INCIDENT", "summary": "Confirmed anomalous access."},
        headers=analyst_hdr,
    )
    assert res_res.status_code == 200
    _assert_populated(res_res.json())

    # 6. Close case
    cls_res = client.post(f"/api/v1/cases/{case_id}/close", headers=analyst_hdr)
    assert cls_res.status_code == 200
    _assert_populated(cls_res.json())

    # 7. Reopen case
    reopen_res = client.post(
        f"/api/v1/cases/{case_id}/reopen",
        json={"reason": "Follow-up investigation requested."},
        headers=analyst_hdr,
    )
    assert reopen_res.status_code == 200
    _assert_populated(reopen_res.json())

    # Verify derived fields are NOT persisted into MongoDB
    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        raw_doc = mongo_client[settings.MONGODB_DATABASE]["cases"].find_one({"case_id": case_id})
        assert raw_doc is not None
        assert "related_alerts" not in raw_doc
        assert "alerts_detail" not in raw_doc
    finally:
        mongo_client.close()


def test_32_link_duplicate_rejected_and_link_unlink_repopulates(client):
    """Duplicate alert linking returns 400 safely; link/unlink responses return populated related_alerts."""
    import pymongo
    from app.core.config import settings

    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        cert_oid = str(
            mongo_client[settings.MONGODB_DATABASE]["anomaly_alerts"].insert_one({
                "user_id": "CERT_LNK_01",
                "date": "2010-06-15",
                "anomaly_score": 88.5,
                "severity": "HIGH",
                "is_anomaly": True,
                "status": "OPEN",
                "source": "CERT_INGESTION",
                "is_simulated": False,
                "user_type": "CERT",
            }).inserted_id
        )
        sim_oid = str(
            mongo_client[settings.MONGODB_DATABASE]["anomaly_alerts"].insert_one({
                "user_id": "SIM_LNK_02",
                "date": "2026-12-04",
                "anomaly_score": 91.0,
                "severity": "CRITICAL",
                "is_anomaly": True,
                "status": "OPEN",
                "source": "SIMULATOR",
                "is_simulated": True,
                "user_type": "SIMULATED",
            }).inserted_id
        )
    finally:
        mongo_client.close()

    cr = client.post(
        "/api/v1/cases",
        json={"title": "Duplicate & Link Populate Test", "related_alert_ids": [cert_oid]},
        headers=headers,
    )
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    # Linking already-linked alert returns 400 without duplicating IDs or alerts
    dup_res = client.post(f"/api/v1/cases/{case_id}/alerts/{cert_oid}", headers=headers)
    assert dup_res.status_code == 400
    assert "already linked" in dup_res.json()["detail"].lower()

    get_res = client.get(f"/api/v1/cases/{case_id}", headers=headers)
    assert get_res.status_code == 200
    assert get_res.json()["related_alert_ids"] == [cert_oid]
    assert len(get_res.json()["related_alerts"]) == 1

    # Link second alert -> response contains both populated alerts and MIXED source
    lnk_res = client.post(f"/api/v1/cases/{case_id}/alerts/{sim_oid}", headers=headers)
    assert lnk_res.status_code == 200
    lnk_data = lnk_res.json()
    assert lnk_data["source"] == "MIXED"
    assert len(lnk_data["related_alerts"]) == 2
    assert {a["source"] for a in lnk_data["related_alerts"]} == {"CERT_INGESTION", "SIMULATOR"}

    # Unlink second alert -> response reverts to CERT and contains only first populated alert
    unlnk_res = client.delete(f"/api/v1/cases/{case_id}/alerts/{sim_oid}", headers=headers)
    assert unlnk_res.status_code == 200
    unlnk_data = unlnk_res.json()
    assert unlnk_data["source"] == "CERT"
    assert len(unlnk_data["related_alerts"]) == 1
    assert unlnk_data["related_alerts"][0]["alert_id"] == cert_oid
    assert unlnk_data["related_alerts"][0]["source"] == "CERT_INGESTION"


def test_33_checklist_persistence_and_lifecycle_preservation(client):
    """Checklist state persists to MongoDB, survives reads/reloads and case lifecycle mutations."""
    import pymongo
    from app.core.config import settings

    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    cr = client.post(
        "/api/v1/cases",
        json={"title": "Checklist Persistence Case", "severity": "MEDIUM", "priority": "HIGH"},
        headers=headers,
    )
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]
    assert cr.json()["investigation_checklist"] == {}

    # Initial GET checklist is empty
    g0 = client.get(f"/api/v1/cases/{case_id}/checklist", headers=headers)
    assert g0.status_code == 200
    assert g0.json()["case_id"] == case_id
    assert g0.json()["items"] == {}
    assert g0.json()["completed_count"] == 0

    # Mark step 0 and step 2 completed
    p1 = client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": 0, "completed": True, "step_text": "Review workstation endpoint logs."},
        headers=headers,
    )
    assert p1.status_code == 200
    assert p1.json()["completed_count"] == 1
    assert p1.json()["items"]["0"]["completed"] is True
    assert p1.json()["items"]["0"]["step_text"] == "Review workstation endpoint logs."
    assert p1.json()["items"]["0"]["updated_by"]["email"].startswith("analyst_")

    p2 = client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": 2, "completed": True, "step_text": "Audit domain controller auth logs."},
        headers=headers,
    )
    assert p2.status_code == 200
    assert p2.json()["completed_count"] == 2
    assert p2.json()["total_tracked"] == 2

    # Uncheck step 0 -> completed_count decrements cleanly
    p3 = client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": 0, "completed": False},
        headers=headers,
    )
    assert p3.status_code == 200
    assert p3.json()["completed_count"] == 1
    assert p3.json()["items"]["0"]["completed"] is False
    assert p3.json()["items"]["2"]["completed"] is True

    # Lifecycle mutations (status, note, resolve, close, reopen) must not overwrite checklist
    assert client.patch(f"/api/v1/cases/{case_id}/status", json={"status": "INVESTIGATING"}, headers=headers).status_code == 200
    assert client.post(f"/api/v1/cases/{case_id}/notes", json={"text": "Checked AD logs"}, headers=headers).status_code == 200
    assert client.post(
        f"/api/v1/cases/{case_id}/resolve",
        json={"resolution_type": "BENIGN", "summary": "Approved maintenance"},
        headers=headers,
    ).status_code == 200
    assert client.post(f"/api/v1/cases/{case_id}/close", headers=headers).status_code == 200
    reopen_res = client.post(f"/api/v1/cases/{case_id}/reopen", json={"reason": "Verify logs"}, headers=headers)
    assert reopen_res.status_code == 200
    assert reopen_res.json()["investigation_checklist"]["2"]["completed"] is True

    # Verify directly in MongoDB (isolated test DB)
    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        db_doc = mongo_client[settings.MONGODB_DATABASE]["cases"].find_one({"case_id": case_id})
        assert db_doc is not None
        assert db_doc["investigation_checklist"]["2"]["completed"] is True
        assert db_doc["investigation_checklist"]["0"]["completed"] is False
    finally:
        mongo_client.close()


def test_34_checklist_auth_and_rbac_enforcement(client):
    """Unauthenticated gets 401; VIEWER can read (200) but cannot mutate (403); ANALYST/ADMIN succeed."""
    analyst_tok = get_analyst_token(client)
    admin_tok = get_admin_token()
    viewer_tok = get_viewer_token(client)

    cr = client.post(
        "/api/v1/cases",
        json={"title": "Checklist RBAC Test"},
        headers={"Authorization": f"Bearer {analyst_tok}"},
    )
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    # Unauthenticated
    assert client.get(f"/api/v1/cases/{case_id}/checklist").status_code == 401
    assert client.patch(f"/api/v1/cases/{case_id}/checklist", json={"step_index": 0, "completed": True}).status_code == 401

    # VIEWER: read allowed, write forbidden
    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}
    assert client.get(f"/api/v1/cases/{case_id}/checklist", headers=viewer_hdr).status_code == 200
    v_patch = client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": 0, "completed": True},
        headers=viewer_hdr,
    )
    assert v_patch.status_code == 403

    # ADMIN allowed
    a_patch = client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": 0, "completed": True},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert a_patch.status_code == 200
    assert a_patch.json()["items"]["0"]["completed"] is True


def test_35_checklist_isolation_between_cases(client):
    """Toggling checklist steps on one case must never affect another case's checklist."""
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    c1 = client.post("/api/v1/cases", json={"title": "Checklist Case A"}, headers=headers).json()["case_id"]
    c2 = client.post("/api/v1/cases", json={"title": "Checklist Case B"}, headers=headers).json()["case_id"]

    p1 = client.patch(
        f"/api/v1/cases/{c1}/checklist",
        json={"step_index": 0, "completed": True, "step_text": "Case A step"},
        headers=headers,
    )
    assert p1.status_code == 200

    # Case B remains untouched
    g2 = client.get(f"/api/v1/cases/{c2}/checklist", headers=headers)
    assert g2.status_code == 200
    assert g2.json()["items"] == {}
    assert g2.json()["completed_count"] == 0

    # Update Case B step 1 -> Case A stays untouched with only step 0
    p2 = client.patch(
        f"/api/v1/cases/{c2}/checklist",
        json={"step_index": 1, "completed": True, "step_text": "Case B step"},
        headers=headers,
    )
    assert p2.status_code == 200

    g1 = client.get(f"/api/v1/cases/{c1}/checklist", headers=headers)
    assert g1.status_code == 200
    assert list(g1.json()["items"].keys()) == ["0"]
    assert g1.json()["items"]["0"]["step_text"] == "Case A step"


def test_36_checklist_error_handling(client):
    """Checklist endpoints return 404 for unknown cases, 422 for invalid payloads, and 503 when DB fails."""
    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    assert client.get("/api/v1/cases/CASE-NONEXISTENT-9999/checklist", headers=headers).status_code == 404
    assert client.patch(
        "/api/v1/cases/CASE-NONEXISTENT-9999/checklist",
        json={"step_index": 0, "completed": True},
        headers=headers,
    ).status_code == 404

    cr = client.post("/api/v1/cases", json={"title": "Checklist Validation Case"}, headers=headers)
    case_id = cr.json()["case_id"]

    assert client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": -1, "completed": True},
        headers=headers,
    ).status_code == 422
    assert client.patch(
        f"/api/v1/cases/{case_id}/checklist",
        json={"step_index": 101, "completed": True},
        headers=headers,
    ).status_code == 422

    from app.services.case_service import case_service
    from app.db.repositories import DatabaseNotAvailableException
    with patch.object(case_service, "update_checklist_step", side_effect=DatabaseNotAvailableException("DB offline")):
        res_503 = client.patch(
            f"/api/v1/cases/{case_id}/checklist",
            json={"step_index": 0, "completed": True},
            headers=headers,
        )
        assert res_503.status_code == 503


def test_37_case_source_filter_consistency_with_stats(client):
    """Verify source=CERT/MANUAL/SIMULATOR/MIXED filters match get_case_stats and handle legacy unlinked CERT rows."""
    import pymongo
    from app.core.config import settings

    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}
    tag = uuid.uuid4().hex[:6]

    mongo_client = pymongo.MongoClient(settings.MONGODB_URI)
    try:
        db = mongo_client[settings.MONGODB_DATABASE]

        # Seed genuine CERT alert, SIMULATOR alert, and create linked CERT, SIMULATOR, MIXED, and MANUAL cases
        cert_oid = str(db["anomaly_alerts"].insert_one({
            "user_id": f"CERT_FLT_{tag}",
            "date": "2011-06-01",
            "anomaly_score": 91.0,
            "severity": "CRITICAL",
            "is_anomaly": True,
            "status": "OPEN",
            "source": "CERT_INGESTION",
            "is_simulated": False,
            "user_type": "CERT",
        }).inserted_id)

        sim_oid = str(db["anomaly_alerts"].insert_one({
            "user_id": f"SIM_FLT_{tag}",
            "date": "2011-06-01",
            "anomaly_score": 85.0,
            "severity": "HIGH",
            "is_anomaly": True,
            "status": "OPEN",
            "source": "SIMULATOR",
            "is_simulated": True,
            "user_type": "SIMULATED",
        }).inserted_id)

        legacy_empty_id = f"CASE-LEGEMPTY-{tag}"
        legacy_missing_id = f"CASE-LEGMISS-{tag}"
        base_doc = {
            "description": "",
            "severity": "MEDIUM",
            "status": "OPEN",
            "priority": "HIGH",
            "assigned_to": None,
            "created_by": {"user_id": "USR_1A59625E", "email": "admin@sentinel.ai", "name": "Admin", "role": "ADMIN"},
            "affected_user_ids": [],
            "source": "CERT",
            "is_simulated": False,
            "tags": [],
            "notes": [],
            "timeline": [],
            "resolution": None,
            "created_at": "2026-12-04T10:00:00+00:00",
            "updated_at": "2026-12-04T10:00:00+00:00",
        }
        # Legacy case with source=CERT and related_alert_ids=[]
        db["cases"].insert_one({
            **base_doc,
            "case_id": legacy_empty_id,
            "title": f"Legacy Empty CERT {tag}",
            "related_alert_ids": [],
        })
        # Legacy case with source=CERT and related_alert_ids omitted completely
        db["cases"].insert_one({
            **base_doc,
            "case_id": legacy_missing_id,
            "title": f"Legacy Missing CERT {tag}",
        })
    finally:
        mongo_client.close()

    cert_case = client.post(
        "/api/v1/cases",
        json={"title": f"Genuine CERT {tag}", "related_alert_ids": [cert_oid]},
        headers=headers,
    )
    assert cert_case.status_code == 201
    genuine_cert_id = cert_case.json()["case_id"]
    assert cert_case.json()["source"] == "CERT"

    manual_case = client.post(
        "/api/v1/cases",
        json={"title": f"Explicit Manual {tag}"},
        headers=headers,
    )
    assert manual_case.status_code == 201
    explicit_manual_id = manual_case.json()["case_id"]
    assert manual_case.json()["source"] == "MANUAL"

    sim_case = client.post(
        "/api/v1/cases",
        json={"title": f"Simulated Case {tag}", "related_alert_ids": [sim_oid]},
        headers=headers,
    )
    assert sim_case.status_code == 201
    sim_case_id = sim_case.json()["case_id"]
    assert sim_case.json()["source"] == "SIMULATOR"

    mixed_case = client.post(
        "/api/v1/cases",
        json={"title": f"Mixed Case {tag}", "related_alert_ids": [cert_oid, sim_oid]},
        headers=headers,
    )
    assert mixed_case.status_code == 201
    mixed_case_id = mixed_case.json()["case_id"]
    assert mixed_case.json()["source"] == "MIXED"

    # 1. Filter by source=CERT with search tag -> only genuine linked CERT case
    r_cert = client.get(f"/api/v1/cases?source=CERT&search={tag}&limit=100", headers=headers)
    assert r_cert.status_code == 200
    cert_ids = [c["case_id"] for c in r_cert.json()["items"]]
    assert cert_ids == [genuine_cert_id]
    assert r_cert.json()["items"][0]["source"] == "CERT"

    # 2. Filter by source=MANUAL with search tag -> explicit MANUAL + both legacy unlinked CERT cases
    r_manual = client.get(f"/api/v1/cases?source=MANUAL&search={tag}&limit=100", headers=headers)
    assert r_manual.status_code == 200
    manual_items = r_manual.json()["items"]
    manual_ids = {c["case_id"] for c in manual_items}
    assert manual_ids == {explicit_manual_id, legacy_empty_id, legacy_missing_id}
    assert all(c["source"] == "MANUAL" for c in manual_items)

    # 3. SIMULATOR and MIXED filters remain intact
    r_sim = client.get(f"/api/v1/cases?source=SIMULATOR&search={tag}&limit=100", headers=headers)
    assert r_sim.status_code == 200
    assert [c["case_id"] for c in r_sim.json()["items"]] == [sim_case_id]

    r_mixed = client.get(f"/api/v1/cases?source=MIXED&search={tag}&limit=100", headers=headers)
    assert r_mixed.status_code == 200
    assert [c["case_id"] for c in r_mixed.json()["items"]] == [mixed_case_id]

    # 4. Global totals per source agree exactly with /cases/stats
    stats = client.get("/api/v1/cases/stats", headers=headers).json()
    for src in ("CERT", "MANUAL", "SIMULATOR", "MIXED"):
        src_res = client.get(f"/api/v1/cases?source={src}&limit=100", headers=headers).json()
        assert src_res["total"] == stats["by_source"][src]
        assert all(c["source"] == src for c in src_res["items"])


def test_38_checklist_reconciliation_on_brief_regeneration_and_ws_sync(client):
    """Verify checklist reconciliation on changed/unchanged/failed regeneration and WebSocket checklist sync."""
    import json
    from unittest.mock import MagicMock
    from app.services.gemini_service import gemini_service

    analyst_tok = get_analyst_token(client)
    headers = {"Authorization": f"Bearer {analyst_tok}"}

    cr = client.post("/api/v1/cases", json={"title": "Checklist Regen Case"}, headers=headers)
    assert cr.status_code == 201
    case_id = cr.json()["case_id"]

    def _make_gemini_resp(steps):
        mock_resp = MagicMock()
        mock_resp.text = json.dumps({
            "incident_summary": "Summary",
            "what_happened": "What happened",
            "ml_detection_explanation": "ML explanation",
            "key_indicators": [],
            "behavioral_story": "Story",
            "possible_risk_categories": [
                {"category": "unusual_access", "evidence": "Manual case", "confidence": 0.5}
            ],
            "evidence_supporting_concern": ["Case created"],
            "evidence_gaps": ["Missing telemetry"],
            "recommended_investigation_steps": steps,
            "analyst_questions": ["Question 1?"],
            "confidence": 0.5,
            "knowledge_sources": [],
            "retrieved_knowledge_summary": "",
            "disclaimer": "Advisory only.",
        })
        return mock_resp

    initial_steps = ["Step A: Review auth logs", "Step B: Verify USB asset", "Step C: Interview manager"]
    same_steps = list(initial_steps)
    updated_steps = ["Step A (Revised): Audit VPN endpoints", "Step B: Verify USB asset", "Step C: Interview manager"]

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = [
        _make_gemini_resp(initial_steps),
        _make_gemini_resp(same_steps),
        _make_gemini_resp(updated_steps),
    ]

    with patch.dict("os.environ", {"GEMINI_API_KEY": "AIzaSyValidMockKey"}), \
         patch("google.genai.Client", return_value=mock_client):
        r_init = client.post(f"/api/v1/cases/{case_id}/investigate", headers=headers)
        assert r_init.status_code == 200
        assert r_init.json()["brief"]["recommended_investigation_steps"] == initial_steps

        # Toggle step 0 (without step_text -> backend auto-captures Step A from persisted brief) and step 1
        with client.websocket_connect(f"/api/v1/ws/alerts?token={analyst_tok}") as ws:
            _ = ws.receive_json()  # greeting

            p0 = client.patch(
                f"/api/v1/cases/{case_id}/checklist",
                json={"step_index": 0, "completed": True},
                headers=headers,
            )
            assert p0.status_code == 200
            assert p0.json()["items"]["0"]["step_text"] == "Step A: Review auth logs"

            ws_ev0 = ws.receive_json()
            assert ws_ev0["type"] == "CASE_CHECKLIST_UPDATED"
            assert ws_ev0["case_id"] == case_id
            assert ws_ev0["case"]["investigation_checklist"]["0"]["completed"] is True

            p1 = client.patch(
                f"/api/v1/cases/{case_id}/checklist",
                json={"step_index": 1, "completed": True, "step_text": "Step B: Verify USB asset"},
                headers=headers,
            )
            assert p1.status_code == 200
            assert p1.json()["completed_count"] == 2
            ws_ev1 = ws.receive_json()
            assert ws_ev1["type"] == "CASE_CHECKLIST_UPDATED"
            assert ws_ev1["case"]["investigation_checklist"]["1"]["completed"] is True

            # 1. Regenerate with IDENTICAL steps -> checklist preserved completely
            r_same = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
            assert r_same.status_code == 200

            chk_same = client.get(f"/api/v1/cases/{case_id}/checklist", headers=headers).json()
            assert chk_same["completed_count"] == 2
            assert chk_same["items"]["0"]["completed"] is True
            assert chk_same["items"]["1"]["completed"] is True

            # 2. Failed regeneration (raises RuntimeError -> 500) -> checklist NOT reset
            with patch.object(gemini_service, "investigate_case", side_effect=RuntimeError("Gemini failed")):
                r_fail = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
                assert r_fail.status_code == 500

            chk_after_fail = client.get(f"/api/v1/cases/{case_id}/checklist", headers=headers).json()
            assert chk_after_fail["completed_count"] == 2
            assert chk_after_fail["items"]["0"]["completed"] is True
            assert chk_after_fail["items"]["1"]["completed"] is True

            # 3. Regenerate with CHANGED wording on step 0 & unchanged step 1 -> stale step 0 cleared, step 1 preserved, WS emitted
            r_changed = client.post(f"/api/v1/cases/{case_id}/investigate?force_regenerate=true", headers=headers)
            assert r_changed.status_code == 200

            chk_changed = client.get(f"/api/v1/cases/{case_id}/checklist", headers=headers).json()
            assert chk_changed["completed_count"] == 1
            assert "0" not in chk_changed["items"]
            assert chk_changed["items"]["1"]["completed"] is True

            ws_ev_reconciled = ws.receive_json()
            assert ws_ev_reconciled["type"] == "CASE_CHECKLIST_UPDATED"
            assert "0" not in ws_ev_reconciled["case"]["investigation_checklist"]
            assert ws_ev_reconciled["case"]["investigation_checklist"]["1"]["completed"] is True
