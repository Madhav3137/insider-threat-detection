"""Comprehensive Regression Tests for Self-Service Account Deletion & Anonymization."""

import sys
import uuid
from pathlib import Path

import pymongo
import pytest
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.core.config import settings
from app.main import app


def _test_db():
    client = pymongo.MongoClient(settings.MONGODB_URI, serverSelectionTimeoutMS=2000)
    return client, client[settings.MONGODB_DATABASE]


def test_account_deletion_requires_auth_and_reauthentication_and_blocks_cross_user():
    """Unauthenticated, wrong-password, bad-confirmation, and cross-user deletion attempts are rejected."""
    tag = uuid.uuid4().hex[:6]
    email_a = f"del_a_{tag}@sentinel.test"
    email_b = f"del_b_{tag}@sentinel.test"
    pw = "SecureDeletePass!2026"

    with TestClient(app) as client:
        # 1. Unauthorized without token
        r_unauth = client.post(
            "/api/v1/auth/account/delete",
            json={"password": pw, "confirmation": "DELETE"},
        )
        assert r_unauth.status_code == 401

        reg_a = client.post("/api/v1/auth/register", json={"name": "Alice Delete", "email": email_a, "password": pw}).json()
        reg_b = client.post("/api/v1/auth/register", json={"name": "Bob Bystander", "email": email_b, "password": pw}).json()
        tok_a = reg_a["access_token"]
        uid_a = reg_a["user"]["user_id"]
        uid_b = reg_b["user"]["user_id"]
        hdrs_a = {"Authorization": f"Bearer {tok_a}"}

        # 2. Wrong confirmation phrase
        r_bad_conf = client.post(
            "/api/v1/auth/account/delete",
            headers=hdrs_a,
            json={"password": pw, "confirmation": "YES"},
        )
        assert r_bad_conf.status_code == 400

        # 3. Incorrect password rejected (401) without deleting user A
        r_bad_pw = client.post(
            "/api/v1/auth/account/delete",
            headers=hdrs_a,
            json={"password": "WrongPassword!99", "confirmation": "DELETE"},
        )
        assert r_bad_pw.status_code == 401
        assert client.get("/api/v1/auth/me", headers=hdrs_a).status_code == 200

        # 4. Attempt to delete another user rejected (403) and Bob remains intact
        r_cross = client.post(
            "/api/v1/auth/account/delete",
            headers=hdrs_a,
            json={"password": pw, "confirmation": "DELETE", "target_user_id": uid_b},
        )
        assert r_cross.status_code == 403
        r_cross_2 = client.post(
            "/api/v1/auth/account/delete",
            headers=hdrs_a,
            json={"password": pw, "confirmation": "DELETE", "user_id": uid_b},
        )
        assert r_cross_2.status_code == 403

        tok_b = reg_b["access_token"]
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_b}"}).status_code == 200
        assert client.get("/api/v1/auth/me", headers=hdrs_a).status_code == 200
        assert uid_a != uid_b


def test_self_service_deletion_anonymizes_history_revokes_jwt_and_releases_email():
    """Deletion removes user credentials, revokes tokens (even after email reuse), preserves & anonymizes evidence."""
    tag = uuid.uuid4().hex[:6]
    email = f"del_full_{tag}@sentinel.test"
    full_name = "Jane Investigator"
    pw = "DeleteFlowPass!2026"
    other_email = f"colleague_{tag}@sentinel.test"

    with TestClient(app) as client:
        # Register subject operator + colleague (existing auth/RBAC user)
        reg = client.post("/api/v1/auth/register", json={"name": full_name, "email": email, "password": pw}).json()
        tok = reg["access_token"]
        uid = reg["user"]["user_id"]
        hdrs = {"Authorization": f"Bearer {tok}"}

        reg_other = client.post("/api/v1/auth/register", json={"name": "Colleague Two", "email": other_email, "password": pw}).json()
        tok_other = reg_other["access_token"]
        hdrs_other = {"Authorization": f"Bearer {tok_other}"}

        # Create real alert via simulator
        sim = client.post("/api/v1/simulator/run", headers=hdrs, json={"scenario": "multi_action_risk", "user_id": f"MON_{tag}"}).json()
        alert_id = sim["alert_id"]

        # Create case, assign to self, add note, check checklist step, and resolve case -> rich identity trail
        c_create = client.post("/api/v1/cases", headers=hdrs, json={
            "title": f"Preservation Case {tag}",
            "description": "Case created before operator deletion",
            "severity": "CRITICAL",
            "related_alerts": [alert_id],
        }).json()
        case_id = c_create["case_id"]

        assert client.patch(f"/api/v1/cases/{case_id}/status", headers=hdrs, json={"status": "INVESTIGATING"}).status_code == 200
        assert client.patch(f"/api/v1/cases/{case_id}/assign", headers=hdrs, json={"assigned_to_user_id": uid}).status_code == 200
        assert client.post(f"/api/v1/cases/{case_id}/notes", headers=hdrs, json={"text": "Forensic finding preserved."}).status_code == 200
        assert client.patch(f"/api/v1/cases/{case_id}/checklist", headers=hdrs, json={"step_index": 0, "completed": True, "step_text": "Inspect logs"}).status_code == 200
        assert client.post(f"/api/v1/cases/{case_id}/resolve", headers=hdrs, json={
            "resolution_type": "CONFIRMED_INCIDENT",
            "summary": "Confirmed USB exfiltration.",
        }).status_code == 200

        # Execute self-service account deletion
        r_del = client.post(
            "/api/v1/auth/account/delete",
            headers=hdrs,
            json={"password": pw, "confirmation": "DELETE"},
        )
        assert r_del.status_code == 200
        del_body = r_del.json()
        assert del_body["success"] is True
        assert del_body["preserved_records"]["cases_anonymized"] >= 1
        assert del_body["preserved_records"]["alerts_preserved"] is True

        # 1. Verify old JWT rejected on REST and WebSocket immediately
        assert client.get("/api/v1/auth/me", headers=hdrs).status_code == 401
        assert client.get("/api/v1/alerts", headers=hdrs).status_code == 401
        with pytest.raises(Exception):
            with client.websocket_connect(f"/api/v1/ws/alerts?token={tok}"):
                pass

        # 2. Old credentials cannot log in
        assert client.post("/api/v1/auth/login", json={"email": email, "password": pw}).status_code == 401

        # 3. Verify credentials/user doc gone from MongoDB & audit event logged
        mc, db = _test_db()
        try:
            assert db["users"].find_one({"user_id": uid}) is None
            assert db["users"].find_one({"email": email}) is None
            audit_doc = db["security_audit_logs"].find_one({"event_type": "SELF_SERVICE_ACCOUNT_DELETED", "actor_ref": uid})
            assert audit_doc is not None
        finally:
            mc.close()

        # 4. Historical alert and case + notes + checklist + timeline preserved AND anonymized
        r_alert = client.get(f"/api/v1/alerts/{alert_id}", headers=hdrs_other)
        assert r_alert.status_code == 200

        r_case = client.get(f"/api/v1/cases/{case_id}", headers=hdrs_other)
        assert r_case.status_code == 200
        case_data = r_case.json()
        assert case_data["created_by"]["name"] == "Deleted User"
        assert case_data["created_by"]["email"] == "deleted@redacted.invalid"
        assert case_data["assigned_to"]["name"] == "Deleted User"
        assert case_data["notes"][0]["text"] == "Forensic finding preserved."
        assert case_data["notes"][0]["author"]["name"] == "Deleted User"
        assert case_data["notes"][0]["author"]["email"] == "deleted@redacted.invalid"
        assert case_data["resolution"]["resolved_by"]["name"] == "Deleted User"
        assert case_data["investigation_checklist"]["0"]["updated_by"]["name"] == "Deleted User"
        assert len(case_data["timeline"]) >= 4
        for evt in case_data["timeline"]:
            if evt["performed_by"]["user_id"] == uid:
                assert evt["performed_by"]["name"] == "Deleted User"
                assert evt["performed_by"]["email"] == "deleted@redacted.invalid"
            if isinstance(evt.get("metadata", {}).get("assigned_to"), dict):
                assert evt["metadata"]["assigned_to"]["name"] == "Deleted User"

        # 5. Re-registering the released email succeeds, AND old deleted-user JWT remains revoked!
        re_reg = client.post("/api/v1/auth/register", json={"name": "Reborn User", "email": email, "password": "NewPass!2026"})
        assert re_reg.status_code == 201
        reborn_tok = re_reg.json()["access_token"]
        assert re_reg.json()["user"]["user_id"] != uid

        # Old JWT for deleted account MUST NOT hijack the newly re-registered account with the same email
        assert client.get("/api/v1/auth/me", headers=hdrs).status_code == 401
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {reborn_tok}"}).status_code == 200

        # Colleague's existing session and RBAC remain completely unaffected
        assert client.get("/api/v1/auth/me", headers=hdrs_other).status_code == 200
        assert client.get("/api/v1/alerts", headers=hdrs_other).status_code == 200
