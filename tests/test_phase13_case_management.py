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
