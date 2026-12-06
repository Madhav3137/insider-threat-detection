"""Comprehensive Unit and Integration Tests for Email OTP Verification."""

import json
import logging
import smtplib
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pymongo
import pytest
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.core.config import Settings, settings
from app.core.security import (
    create_access_token,
    generate_numeric_otp,
    generate_otp_salt,
    hash_otp,
    hash_password,
    verify_otp_hash,
)
from app.main import app
from app.services.email_service import (
    EmailDeliveryError,
    GmailSmtpService,
    ResendEmailService,
    email_service,
)


def _test_db():
    client = pymongo.MongoClient(settings.MONGODB_URI, serverSelectionTimeoutMS=2000)
    return client, client[settings.MONGODB_DATABASE]


def test_otp_config_explicit_toggle_and_secret_validation(monkeypatch):
    """RESEND_API_KEY alone does not enable OTP verification; prod enforces distinct >=32-char OTP_HASH_SECRET."""
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("RESEND_API_KEY", "re_test_mock_key_123456")
    monkeypatch.delenv("EMAIL_VERIFICATION_ENABLED", raising=False)
    cfg = Settings()
    assert cfg.EMAIL_VERIFICATION_ENABLED is False

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET", "prod_jwt_secret_key_at_least_32_bytes_long_123")
    monkeypatch.setenv("EMAIL_VERIFICATION_ENABLED", "true")
    monkeypatch.delenv("OTP_HASH_SECRET", raising=False)
    with pytest.raises(ValueError, match="OTP_HASH_SECRET"):
        Settings()

    # Reusing JWT_SECRET for OTP_HASH_SECRET must be rejected in production
    monkeypatch.setenv("OTP_HASH_SECRET", "prod_jwt_secret_key_at_least_32_bytes_long_123")
    with pytest.raises(ValueError, match="distinct"):
        Settings()

    monkeypatch.setenv("OTP_HASH_SECRET", "prod_otp_hmac_secret_distinct_at_least_32_bytes")
    prod_cfg = Settings()
    assert prod_cfg.EMAIL_VERIFICATION_ENABLED is True


def test_otp_generation_hmac_isolation_and_constant_time_verify(monkeypatch):
    """OTP uses 6 digits, hashes with OTP_HASH_SECRET independently of JWT_SECRET, and validates constant-time."""
    otp = generate_numeric_otp(6)
    assert len(otp) == 6 and otp.isdigit()
    salt = generate_otp_salt()

    monkeypatch.setattr(settings, "OTP_HASH_SECRET", "dedicated_otp_secret_32_bytes_alpha_12345")
    digest_1 = hash_otp("Analyst@Sentinel.ai", otp, salt)
    assert otp not in digest_1

    # Changing JWT_SECRET does not change OTP HMAC digest
    monkeypatch.setattr(settings, "JWT_SECRET", "completely_different_jwt_secret_32_bytes")
    digest_2 = hash_otp("analyst@sentinel.ai", otp, salt)
    assert digest_1 == digest_2

    assert verify_otp_hash("analyst@sentinel.ai", otp, salt, digest_1) is True
    assert verify_otp_hash("analyst@sentinel.ai", "000000" if otp != "000000" else "999999", salt, digest_1) is False


@pytest.mark.anyio
async def test_resend_email_service_payload_and_secret_redaction(monkeypatch):
    """ResendEmailService sends expected HTTPS payload and redacts API keys on error."""
    svc = ResendEmailService()
    secret_key = "re_live_mock_secret_do_not_leak_998877"
    monkeypatch.setenv("RESEND_API_KEY", secret_key)
    monkeypatch.setenv("RESEND_FROM_EMAIL", "SentinelAI Security <security@example.com>")

    captured = {}

    class FakeResp:
        status_code = 200

        def json(self):
            return {"id": "email_123"}

    async def fake_post(self, url, json=None, headers=None):
        captured["url"] = url
        captured["json"] = json
        captured["headers"] = headers
        return FakeResp()

    with patch.object(httpx.AsyncClient, "post", fake_post):
        res = await svc.send_otp_email("analyst@example.com", "Alice", "482913", expires_minutes=5)

    assert res["sent"] is True
    assert res["message_id"] == "email_123"
    assert captured["url"] == "https://api.resend.com/emails"
    assert captured["headers"]["Authorization"] == f"Bearer {secret_key}"
    assert captured["json"]["to"] == ["analyst@example.com"]
    assert "482913" in captured["json"]["text"]

    # Transport error must raise EmailDeliveryError without exposing API key
    async def fail_post(self, url, json=None, headers=None):
        raise httpx.ConnectError(f"Failed request with Bearer {secret_key}")

    with patch.object(httpx.AsyncClient, "post", fail_post):
        with pytest.raises(EmailDeliveryError) as exc_info:
            await svc.send_otp_email("analyst@example.com", "Alice", "482913")
        assert secret_key not in str(exc_info.value)

    sanitized = svc._sanitize_error(f"Error Bearer {secret_key}")
    assert secret_key not in sanitized


def test_full_otp_registration_block_attempts_expiry_cooldown_and_verify(monkeypatch):
    """Tests strict OTP lifecycle end-to-end against isolated MongoDB test database."""
    monkeypatch.setattr(settings, "EMAIL_VERIFICATION_ENABLED", True)
    monkeypatch.setattr(settings, "OTP_EXPIRE_MINUTES", 5)
    monkeypatch.setattr(settings, "OTP_MAX_ATTEMPTS", 5)
    monkeypatch.setattr(settings, "OTP_RESEND_COOLDOWN_SECONDS", 60)

    sent_codes = []

    async def fake_send(to_email, recipient_name, otp_code, expires_minutes=5):
        sent_codes.append((to_email, otp_code))
        return {"sent": True, "message_id": f"msg_{len(sent_codes)}"}

    email = f"otp_{uuid.uuid4().hex[:8]}@sentinel.test"
    password = "StrongPassword123!"

    with patch.object(email_service, "is_configured", return_value=True), \
         patch.object(email_service, "send_otp_email", side_effect=fake_send):
        with TestClient(app) as client:
            # 1. Register unverified user -> no access token issued yet
            reg_res = client.post("/api/v1/auth/register", json={
                "name": "OTP Analyst",
                "email": email,
                "password": password,
            })
            assert reg_res.status_code == 201
            reg_data = reg_res.json()
            assert reg_data["verification_required"] is True
            assert reg_data["access_token"] is None
            assert reg_data["user"]["email_verified"] is False
            assert len(sent_codes) == 1
            first_otp = sent_codes[0][1]
            assert first_otp not in reg_res.text

            # Duplicate unverified registration rejected cleanly (409)
            dup_res = client.post("/api/v1/auth/register", json={
                "name": "OTP Analyst",
                "email": email,
                "password": password,
            })
            assert dup_res.status_code == 409

            # Verify hashed OTP stored in MongoDB without plaintext
            mc, db = _test_db()
            try:
                ver_doc = db["email_verifications"].find_one({"email": email})
                assert ver_doc is not None
                assert ver_doc["otp_hash"] != first_otp
                assert first_otp not in json.dumps(ver_doc, default=str)
            finally:
                mc.close()

            # 2. Unverified account blocked from /login (403) and protected routes
            login_blocked = client.post("/api/v1/auth/login", json={"email": email, "password": password})
            assert login_blocked.status_code == 403
            assert "not verified" in login_blocked.json()["detail"].lower()

            forged_tok = create_access_token({
                "sub": reg_data["user"]["user_id"],
                "email": email,
                "role": "ANALYST",
            })
            assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forged_tok}"}).status_code == 403

            # 3. Cooldown prevents immediate resend (429)
            resend_early = client.post("/api/v1/auth/resend-otp", json={"email": email})
            assert resend_early.status_code == 429
            assert "Retry-After" in resend_early.headers

            # 4. 5 wrong OTP attempts lock out current code
            wrong_otp = "000000" if first_otp != "000000" else "999999"
            for attempt in range(4):
                r_bad = client.post("/api/v1/auth/verify-email", json={"email": email, "otp": wrong_otp})
                assert r_bad.status_code == 400
                assert f"{4 - attempt} attempt(s) remaining" in r_bad.json()["detail"]

            r_lock = client.post("/api/v1/auth/verify-email", json={"email": email, "otp": wrong_otp})
            assert r_lock.status_code == 429

            # Even previously valid OTP must fail after lock
            r_locked_valid = client.post("/api/v1/auth/verify-email", json={"email": email, "otp": first_otp})
            assert r_locked_valid.status_code == 429

            # 5. Simulate cooldown elapsed -> resend fresh OTP
            mc, db = _test_db()
            try:
                db["email_verifications"].update_one(
                    {"email": email},
                    {"$set": {"last_sent_at": datetime.now(timezone.utc) - timedelta(seconds=65)}},
                )
            finally:
                mc.close()

            r_resend = client.post("/api/v1/auth/resend-otp", json={"email": email})
            assert r_resend.status_code == 200
            assert len(sent_codes) == 2
            second_otp = sent_codes[1][1]

            # 6. Simulate >5 minute expiry -> expired code rejected (400)
            mc, db = _test_db()
            try:
                db["email_verifications"].update_one(
                    {"email": email},
                    {"$set": {"expires_at": datetime.now(timezone.utc) - timedelta(seconds=10)}},
                )
            finally:
                mc.close()

            r_exp = client.post("/api/v1/auth/verify-email", json={"email": email, "otp": second_otp})
            assert r_exp.status_code == 400
            assert "expired" in r_exp.json()["detail"].lower()

            # Restore fresh expiry window for verification success
            mc, db = _test_db()
            try:
                db["email_verifications"].update_one(
                    {"email": email},
                    {"$set": {"expires_at": datetime.now(timezone.utc) + timedelta(minutes=5)}},
                )
            finally:
                mc.close()

            # 7. Valid OTP verifies account, issues JWT, cleans OTP record, and unblocks login + RBAC
            r_verify = client.post("/api/v1/auth/verify-email", json={"email": email, "otp": second_otp})
            assert r_verify.status_code == 200
            v_data = r_verify.json()
            assert v_data["access_token"]
            assert v_data["user"]["email_verified"] is True
            assert v_data["verification_required"] is False

            mc, db = _test_db()
            try:
                assert db["email_verifications"].find_one({"email": email}) is None
            finally:
                mc.close()

            r_login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
            assert r_login.status_code == 200
            tok = r_login.json()["access_token"]
            assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
            assert client.get("/api/v1/alerts", headers={"Authorization": f"Bearer {tok}"}).status_code == 200


def test_failed_email_delivery_rolls_back_registration_and_legacy_users_preserved(monkeypatch):
    """Failed email delivery rolls back user creation; legacy DB users without email_verified still log in."""
    monkeypatch.setattr(settings, "EMAIL_VERIFICATION_ENABLED", True)

    email = f"rollback_{uuid.uuid4().hex[:8]}@sentinel.test"
    legacy_email = f"legacy_{uuid.uuid4().hex[:8]}@sentinel.test"
    legacy_pw = "LegacyUser2026!"

    # Insert legacy account directly without email_verified field
    mc, db = _test_db()
    try:
        db["users"].insert_one({
            "user_id": f"USR_LEG_{uuid.uuid4().hex[:6].upper()}",
            "name": "Legacy Operator",
            "email": legacy_email,
            "password_hash": hash_password(legacy_pw),
            "role": "ANALYST",
            "is_active": True,
        })
    finally:
        mc.close()

    with patch.object(email_service, "is_configured", return_value=True), \
         patch.object(email_service, "send_otp_email", new_callable=AsyncMock, side_effect=EmailDeliveryError("SMTP/API error")):
        with TestClient(app) as client:
            # Registration email failure -> 503 and complete rollback
            r_fail = client.post("/api/v1/auth/register", json={
                "name": "Rollback Test",
                "email": email,
                "password": "StrongPassword123!",
            })
            assert r_fail.status_code == 503

            mc, db = _test_db()
            try:
                assert db["users"].find_one({"email": email}) is None
                assert db["email_verifications"].find_one({"email": email}) is None
            finally:
                mc.close()

            # Legacy user missing email_verified logs in cleanly even with EMAIL_VERIFICATION_ENABLED=True
            r_legacy = client.post("/api/v1/auth/login", json={"email": legacy_email, "password": legacy_pw})
            assert r_legacy.status_code == 200
            assert r_legacy.json()["access_token"]


@pytest.mark.anyio
async def test_gmail_smtp_dispatch_tls_and_secret_redaction(monkeypatch, caplog):
    """GmailSmtpService connects via TLS on port 587, authenticates, sends EmailMessage, and masks secrets."""
    svc = GmailSmtpService()
    secret_app_pw = "abcd efgh ijkl mnop"
    smtp_user = "soc.sender@gmail.com"
    monkeypatch.setenv("EMAIL_PROVIDER", "gmail")
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", smtp_user)
    monkeypatch.setenv("SMTP_PASSWORD", secret_app_pw)
    monkeypatch.setenv("SMTP_FROM_EMAIL", "SentinelAI Security <soc.sender@gmail.com>")

    assert svc.is_configured() is True
    assert email_service.provider == "gmail"
    assert email_service.is_configured() is True

    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            calls.append(("init", host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            calls.append(("exit",))

        def ehlo(self):
            calls.append(("ehlo",))

        def starttls(self, context=None):
            calls.append(("starttls", context is not None))

        def login(self, user, password):
            calls.append(("login", user, password))

        def send_message(self, msg):
            calls.append(("send_message", msg["To"], msg["From"], msg["Subject"], msg.get_body(preferencelist=("plain",)).get_content()))

    with patch("smtplib.SMTP", FakeSMTP), caplog.at_level(logging.INFO):
        res = await email_service.send_otp_email("analyst@example.com", "Alice", "739201", expires_minutes=5)

    assert res["sent"] is True
    assert res["provider"] == "gmail"
    assert ("starttls", True) in calls
    assert ("login", smtp_user, secret_app_pw) in calls
    sent_call = [c for c in calls if c[0] == "send_message"][0]
    assert sent_call[1] == "analyst@example.com"
    assert "739201" in sent_call[3]
    assert "739201" in sent_call[4]
    for stage in ("connect", "ehlo", "starttls", "ehlo_post_tls", "authenticate", "sendmail", "quit"):
        assert f"Gmail SMTP stage={stage}" in caplog.text
    assert "739201" not in caplog.text
    assert secret_app_pw not in caplog.text

    # Gmail-style AUTH PLAIN 535 followed by socket drop if LOGIN fallback were tried:
    # _authenticate must use single PLAIN exchange so 535 SMTPAuthenticationError is preserved.
    class GmailPlain535ThenDisconnectSMTP:
        def __init__(self, host, port, timeout=None):
            self.esmtp_features = {"auth": "LOGIN PLAIN XOAUTH2"}
            self.user = None
            self.password = None

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            pass

        def ehlo(self):
            pass

        def ehlo_or_helo_if_needed(self):
            pass

        def starttls(self, context=None):
            pass

        def auth_plain(self, challenge=None):
            return ""

        def auth(self, mechanism, authobject, initial_response_ok=True):
            assert mechanism == "PLAIN"
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")

        def login(self, user, password):
            raise smtplib.SMTPServerDisconnected("Connection unexpectedly closed")

        def send_message(self, msg):
            raise AssertionError("send_message must not be called after AUTH 535")

    caplog.clear()
    with patch("smtplib.SMTP", GmailPlain535ThenDisconnectSMTP), caplog.at_level(logging.INFO):
        with pytest.raises(EmailDeliveryError) as exc_info:
            await email_service.send_otp_email("analyst@example.com", "Alice", "739201")
        assert "authentication failed" in str(exc_info.value).lower()
        assert "Gmail SMTP authentication failed (stage=authenticate)" in caplog.text
        assert "Connection unexpectedly closed" not in caplog.text
        assert secret_app_pw not in caplog.text
        assert smtp_user not in caplog.text

    # Failure paths: auth, timeout, connection errors must raise EmailDeliveryError cleanly without leaking credentials
    class AuthFailSMTP(FakeSMTP):
        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, f"5.7.8 Username {user} and App Password {password} not accepted")

    class TimeoutSMTP(FakeSMTP):
        def starttls(self, context=None):
            raise TimeoutError(f"SMTP handshake timeout for {secret_app_pw}")

    class ConnFailSMTP(FakeSMTP):
        def __init__(self, host, port, timeout=None):
            raise smtplib.SMTPConnectError(421, f"Service unavailable ({secret_app_pw})")

    for smtp_cls in (AuthFailSMTP, TimeoutSMTP, ConnFailSMTP):
        caplog.clear()
        with patch("smtplib.SMTP", smtp_cls), caplog.at_level(logging.INFO):
            with pytest.raises(EmailDeliveryError) as exc_info:
                await email_service.send_otp_email("analyst@example.com", "Alice", "739201")
            assert secret_app_pw not in str(exc_info.value)
            assert secret_app_pw not in caplog.text
            assert smtp_user not in str(exc_info.value)
            assert smtp_user not in caplog.text


def test_gmail_smtp_registration_flow_and_rollback(monkeypatch, caplog):
    """End-to-end /register + /verify-email with Gmail SMTP and registration rollback on SMTP auth error."""
    monkeypatch.setattr(settings, "EMAIL_VERIFICATION_ENABLED", True)
    secret_app_pw = "zxcv bnmq wert yuio"
    monkeypatch.setenv("EMAIL_PROVIDER", "gmail")
    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USERNAME", "alerts.test@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", secret_app_pw)
    monkeypatch.setenv("SMTP_FROM_EMAIL", "SentinelAI Security <alerts.test@gmail.com>")

    # 1. Verify provider selection stays switched cleanly to Resend when configured
    monkeypatch.setenv("EMAIL_PROVIDER", "resend")
    assert email_service.provider == "resend"
    monkeypatch.setenv("EMAIL_PROVIDER", "gmail")
    assert email_service.provider == "gmail"

    sent_plain_bodies = []

    class SuccessSMTP:
        def __init__(self, host, port, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            pass

        def ehlo(self):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            pass

        def send_message(self, msg):
            sent_plain_bodies.append(msg.get_body(preferencelist=("plain",)).get_content())

    class FailingSMTP(SuccessSMTP):
        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, f"Auth failed {password}")

    fail_email = f"smtp_fail_{uuid.uuid4().hex[:8]}@sentinel.test"
    ok_email = f"smtp_ok_{uuid.uuid4().hex[:8]}@sentinel.test"
    password = "StrongPassword123!"

    with TestClient(app) as client:
        # Failure path: SMTP error triggers 503 and rolls back user + OTP without leaking SMTP credentials
        with patch("smtplib.SMTP", FailingSMTP), caplog.at_level(logging.INFO):
            r_fail = client.post("/api/v1/auth/register", json={
                "name": "SMTP Fail User",
                "email": fail_email,
                "password": password,
            })
        assert r_fail.status_code == 503
        assert secret_app_pw not in r_fail.text
        assert secret_app_pw not in caplog.text

        mc, db = _test_db()
        try:
            assert db["users"].find_one({"email": fail_email}) is None
            assert db["email_verifications"].find_one({"email": fail_email}) is None
        finally:
            mc.close()

        # Success path: mocked Gmail SMTP delivers 6-digit OTP -> /verify-email activates account
        with patch("smtplib.SMTP", SuccessSMTP):
            r_ok = client.post("/api/v1/auth/register", json={
                "name": "SMTP Success User",
                "email": ok_email,
                "password": password,
            })
        assert r_ok.status_code == 201
        assert r_ok.json()["verification_required"] is True
        assert len(sent_plain_bodies) == 1

        import re
        match = re.search(r"\b(\d{6})\b", sent_plain_bodies[0])
        assert match is not None
        otp_code = match.group(1)

        r_ver = client.post("/api/v1/auth/verify-email", json={"email": ok_email, "otp": otp_code})
        assert r_ver.status_code == 200
        assert r_ver.json()["access_token"]
        assert r_ver.json()["user"]["email_verified"] is True
