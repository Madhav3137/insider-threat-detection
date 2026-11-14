"""Comprehensive Unit and Integration Tests for Phase 8 Authentication, RBAC, and Security.

Covers all 16 required test scenarios:
1. Successful registration
2. Duplicate email registration rejection (409)
3. Password hashing & verification
4. Successful login (returns JWT token)
5. Incorrect password rejection (401)
6. Invalid JWT rejection (401)
7. Expired JWT rejection (401)
8. Current user verification (/auth/me)
9. Logout endpoint
10. Unauthenticated API access rejection (401)
11. Analyst permissions (investigate & status allowed; user management denied 403)
12. Viewer permissions (read-only; status mutation denied 403)
13. Admin permissions (user management & role mutation allowed)
14. User activation/deactivation toggle (deactivated user denied 401)
15. Role update (/users/{id}/role)
16. Secret exposure checks (password hashes and JWT secret never leaked)
"""

import sys
import uuid
import pytest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from fastapi.testclient import TestClient

# Add project root and backend directory to path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.main import app
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
)
from app.core.config import settings


# -----------------------------------------------------------------------------
# Test 1 & 2: Registration & Duplicate Email Rejection
# -----------------------------------------------------------------------------

def test_1_and_2_registration_and_duplicate_email():
    with TestClient(app) as client:
        unique_email = f"analyst_{uuid.uuid4().hex[:6]}@sentinel.ai"
        payload = {
            "name": "Test Analyst One",
            "email": unique_email,
            "password": "StrongPassword123!",
        }

        # 1. Successful registration
        r = client.post("/api/v1/auth/register", json=payload)
        assert r.status_code == 201
        data = r.json()
        assert "access_token" in data
        assert data["token_type"] == "bearer"
        assert data["user"]["email"] == unique_email
        assert data["user"]["role"] == "ANALYST"  # Defaults to ANALYST
        assert "password_hash" not in data["user"]

        # 2. Duplicate email rejection
        r_dup = client.post("/api/v1/auth/register", json=payload)
        assert r_dup.status_code == 409
        assert "already exists" in r_dup.json()["detail"]


# -----------------------------------------------------------------------------
# Test 3: Password Hashing and Verification
# -----------------------------------------------------------------------------

def test_3_password_hashing_and_verification():
    raw_pass = "ComplexSecurityPass2026@"
    hashed = hash_password(raw_pass)

    assert hashed != raw_pass
    assert hashed.startswith("$2b$") or hashed.startswith("$2a$")
    assert verify_password(raw_pass, hashed) is True
    assert verify_password("WrongPassword123!", hashed) is False
    assert verify_password("", hashed) is False


# -----------------------------------------------------------------------------
# Test 4 & 5: Login Success and Incorrect Password Rejection
# -----------------------------------------------------------------------------

def test_4_and_5_login_success_and_failure():
    with TestClient(app) as client:
        email = f"login_{uuid.uuid4().hex[:6]}@sentinel.ai"
        password = "ValidPassword2026!"

        # Register user
        reg_resp = client.post("/api/v1/auth/register", json={
            "name": "Login Tester",
            "email": email,
            "password": password,
        })
        assert reg_resp.status_code == 201

        # 4. Successful login
        r_success = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        assert r_success.status_code == 200
        data = r_success.json()
        assert "access_token" in data
        assert data["user"]["email"] == email

        # 5. Incorrect password rejection
        r_fail = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword!"})
        assert r_fail.status_code == 401
        assert "Incorrect email or password" in r_fail.json()["detail"]


# -----------------------------------------------------------------------------
# Test 6 & 7: Invalid and Expired JWT Handling
# -----------------------------------------------------------------------------

def test_6_and_7_invalid_and_expired_jwt():
    with TestClient(app) as client:
        # 6. Malformed token
        r_invalid = client.get("/api/v1/alerts", headers={"Authorization": "Bearer not_a_valid_jwt_token"})
        assert r_invalid.status_code == 401

        # 7. Expired token
        expired_token = create_access_token(
            {"sub": "USR_EXPIRED", "email": "exp@sentinel.ai", "role": "ANALYST"},
            expires_delta=timedelta(seconds=-10),
        )
        r_exp = client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {expired_token}"})
        assert r_exp.status_code == 401
        assert "expired" in r_exp.json()["detail"].lower()


# -----------------------------------------------------------------------------
# Test 8 & 9: /auth/me and /auth/logout
# -----------------------------------------------------------------------------

def test_8_and_9_auth_me_and_logout():
    with TestClient(app) as client:
        email = f"me_{uuid.uuid4().hex[:6]}@sentinel.ai"
        r_reg = client.post("/api/v1/auth/register", json={
            "name": "Me Tester",
            "email": email,
            "password": "Password123!",
        })
        assert r_reg.status_code == 201
        token = r_reg.json()["access_token"]

        # 8. GET /auth/me
        r_me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r_me.status_code == 200
        assert r_me.json()["email"] == email
        assert r_me.json()["role"] == "ANALYST"

        # 9. POST /auth/logout
        r_logout = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert r_logout.status_code == 200
        assert r_logout.json()["success"] is True


# -----------------------------------------------------------------------------
# Test 10: Unauthenticated Dashboard/Alerts Rejection
# -----------------------------------------------------------------------------

def test_10_unauthenticated_api_access_rejection():
    with TestClient(app) as client:
        # Endpoints must reject without Authorization header
        assert client.get("/api/v1/alerts").status_code == 401
        assert client.get("/api/v1/alerts/stats").status_code == 401
        assert client.get("/api/v1/alerts/any_id").status_code == 401
        assert client.get("/api/v1/model/info").status_code == 401
        assert client.post("/api/v1/detection/predict", json={}).status_code == 401

        # Public health check remains open
        assert client.get("/api/v1/health").status_code == 200


# -----------------------------------------------------------------------------
# Test 11, 12, & 13: Role-Based Access Control (RBAC)
# -----------------------------------------------------------------------------

def test_11_12_13_rbac_permissions():
    with TestClient(app) as client:
        tag = uuid.uuid4().hex[:6]
        # 1. Register analyst
        r_analyst = client.post("/api/v1/auth/register", json={
            "name": "Analyst Role User",
            "email": f"analyst_{tag}@sentinel.ai",
            "password": "Password123!",
        })
        assert r_analyst.status_code == 201
        analyst_token = r_analyst.json()["access_token"]

        # Register viewer candidate
        r_viewer = client.post("/api/v1/auth/register", json={
            "name": "Viewer Role User",
            "email": f"viewer_{tag}@sentinel.ai",
            "password": "Password123!",
        })
        assert r_viewer.status_code == 201
        viewer_id = r_viewer.json()["user"]["user_id"]

        # Obtain an admin token for privileged operations
        admin_token = create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})

        # Update viewer's role using admin API
        r_set_viewer = client.patch(
            f"/api/v1/users/{viewer_id}/role",
            json={"role": "VIEWER"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r_set_viewer.status_code == 200

        # Log in as viewer to get token with VIEWER role
        viewer_token = client.post("/api/v1/auth/login", json={"email": f"viewer_{tag}@sentinel.ai", "password": "Password123!"}).json()["access_token"]

        # Fetch an alert id
        alerts = client.get("/api/v1/alerts?limit=1", headers={"Authorization": f"Bearer {admin_token}"}).json()["items"]
        if alerts:
            alert_id = alerts[0]["alert_id"]

            # Test 11: Analyst can update alert status, but cannot list/manage users
            r_analyst_update = client.patch(
                f"/api/v1/alerts/{alert_id}/status",
                json={"status": "INVESTIGATING"},
                headers={"Authorization": f"Bearer {analyst_token}"},
            )
            assert r_analyst_update.status_code == 200

            r_analyst_users = client.get("/api/v1/users", headers={"Authorization": f"Bearer {analyst_token}"})
            assert r_analyst_users.status_code == 403  # Denied user management

            # Test 12: Viewer is read-only. Denied status mutation
            r_viewer_update = client.patch(
                f"/api/v1/alerts/{alert_id}/status",
                json={"status": "RESOLVED"},
                headers={"Authorization": f"Bearer {viewer_token}"},
            )
            assert r_viewer_update.status_code == 403  # Forbidden for VIEWER

            # But viewer can read alerts and stats
            assert client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 200
            assert client.get("/api/v1/alerts/stats", headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 200

            # Test 13: Admin can access user management
            r_admin_users = client.get("/api/v1/users", headers={"Authorization": f"Bearer {admin_token}"})
            assert r_admin_users.status_code == 200
            assert len(r_admin_users.json()) >= 3


# -----------------------------------------------------------------------------
# Test 14 & 15: User Activation/Deactivation and Role Updates
# -----------------------------------------------------------------------------

def test_14_and_15_user_status_and_role_updates():
    with TestClient(app) as client:
        # Admin token for privileged user management operations
        admin_token = create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})

        tag = uuid.uuid4().hex[:6]
        # Create user to deactivate
        user_reg = client.post("/api/v1/auth/register", json={
            "name": "Target User",
            "email": f"target_{tag}@sentinel.ai",
            "password": "Password123!",
        })
        assert user_reg.status_code == 201
        user_id = user_reg.json()["user"]["user_id"]
        user_token = user_reg.json()["access_token"]

        # 14. Deactivate user account
        r_deact = client.patch(
            f"/api/v1/users/{user_id}/status",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r_deact.status_code == 200
        assert r_deact.json()["is_active"] is False

        # Verify deactivated user's token is rejected with 401
        r_denied = client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {user_token}"})
        assert r_denied.status_code == 401
        assert "deactivated" in r_denied.json()["detail"].lower()

        # Verify deactivated user cannot log in
        r_login_denied = client.post("/api/v1/auth/login", json={"email": f"target_{tag}@sentinel.ai", "password": "Password123!"})
        assert r_login_denied.status_code == 401
        assert "deactivated" in r_login_denied.json()["detail"].lower()

        # Reactivate user
        client.patch(
            f"/api/v1/users/{user_id}/status",
            json={"is_active": True},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

        # 15. Role update
        r_role = client.patch(
            f"/api/v1/users/{user_id}/role",
            json={"role": "VIEWER"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r_role.status_code == 200
        assert r_role.json()["role"] == "VIEWER"


# -----------------------------------------------------------------------------
# Test 16: Secret Exposure Checks
# -----------------------------------------------------------------------------

def test_16_secret_exposure_checks():
    with TestClient(app) as client:
        # Admin token for privileged inspection
        admin_token = create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})

        # Fetch user list
        r_users = client.get("/api/v1/users", headers={"Authorization": f"Bearer {admin_token}"})
        users_text = r_users.text

        # Verify password_hash is never exposed
        assert "password_hash" not in users_text
        assert "$2b$" not in users_text
        assert "$2a$" not in users_text

        # Verify JWT_SECRET is never exposed
        assert settings.JWT_SECRET not in users_text
