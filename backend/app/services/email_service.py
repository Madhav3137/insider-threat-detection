"""Transactional Email Service supporting Gmail SMTP and Resend REST API.

Delivers verification OTP emails securely without logging, caching, or exposing
SMTP credentials or RESEND_API_KEY in logs, exceptions, or API payloads.
"""

import asyncio
from email.message import EmailMessage
import html
import logging
import os
import re
import smtplib
import socket
import ssl
from typing import Any, Dict, Optional

import httpx

from app.core.config import settings

logger = logging.getLogger("insider_threat.email")

RESEND_EMAILS_URL = "https://api.resend.com/emails"
RESEND_REQUEST_TIMEOUT_SECONDS = 15.0
SMTP_REQUEST_TIMEOUT_SECONDS = 15.0

RESEND_PLACEHOLDERS = {"your_resend_api_key_here", "replace_with_resend_api_key"}
SMTP_PASSWORD_PLACEHOLDERS = {
    "your_gmail_app_password",
    "replace_with_gmail_app_password",
    "your_app_password_here",
}


class EmailDeliveryError(Exception):
    """Raised when transactional email delivery cannot be completed."""


def _resolve_str(env_name: str, settings_attr: str, default: str = "") -> str:
    env_val = os.getenv(env_name)
    if env_val is not None:
        return env_val.strip()
    return str(getattr(settings, settings_attr, default) or default).strip()


def _sanitize_email_error(message: Any, *secrets_to_mask: str) -> str:
    clean = str(message or "Unknown email delivery error")
    for secret_val in secrets_to_mask:
        if secret_val:
            clean = clean.replace(secret_val, "[REDACTED]")
    clean = re.sub(r"re_[A-Za-z0-9_]+", "[REDACTED_RESEND_KEY]", clean)
    clean = re.sub(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", "Bearer [REDACTED_TOKEN]", clean, flags=re.IGNORECASE)
    clean = re.sub(r"(AUTH\s+(?:PLAIN|LOGIN)\s+)[A-Za-z0-9+/=]+", r"\1[REDACTED]", clean, flags=re.IGNORECASE)
    return clean[:240]


class ResendEmailService:
    """Async Resend REST client for SentinelAI verification OTP delivery."""

    @property
    def api_key(self) -> str:
        return _resolve_str("RESEND_API_KEY", "RESEND_API_KEY")

    @property
    def from_email(self) -> str:
        val = _resolve_str("RESEND_FROM_EMAIL", "RESEND_FROM_EMAIL")
        return val or settings.RESEND_FROM_EMAIL

    def is_configured(self) -> bool:
        key = self.api_key
        return bool(key and key not in RESEND_PLACEHOLDERS)

    def _sanitize_error(self, message: str) -> str:
        return _sanitize_email_error(message, self.api_key)

    @staticmethod
    def build_otp_email_payload(
        to_email: str,
        recipient_name: str,
        otp_code: str,
        expires_minutes: int,
        from_email: str,
    ) -> Dict[str, Any]:
        safe_name = html.escape((recipient_name or "Analyst").strip())
        safe_code = html.escape(otp_code)
        subject = f"SentinelAI Verification Code: {otp_code}"
        text_body = (
            f"Hello {recipient_name or 'Analyst'},\n\n"
            f"Your SentinelAI verification code is: {otp_code}\n\n"
            f"This code expires in {expires_minutes} minutes. "
            f"If you did not request an account, you can safely ignore this message.\n"
        )
        html_body = (
            "<div style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; "
            "max-width: 480px; margin: 0 auto; padding: 24px; background: #0f172a; color: #e2e8f0; "
            "border-radius: 10px; border: 1px solid #1e293b;\">"
            "<h2 style=\"margin: 0 0 8px; color: #20b8a6; font-size: 18px;\">SentinelAI Security Verification</h2>"
            f"<p style=\"margin: 0 0 16px; font-size: 14px; color: #cbd5e1;\">Hello {safe_name},</p>"
            "<p style=\"margin: 0 0 16px; font-size: 14px; color: #cbd5e1;\">"
            "Use the 6-digit verification code below to activate your SOC analyst account:</p>"
            "<div style=\"margin: 20px 0; padding: 16px; text-align: center; background: #1e293b; "
            "border: 1px solid #334155; border-radius: 8px; font-family: ui-monospace, Menlo, monospace; "
            "font-size: 28px; font-weight: 700; letter-spacing: 8px; color: #ffffff;\">"
            f"{safe_code}</div>"
            f"<p style=\"margin: 0; font-size: 12px; color: #94a3b8;\">This code expires in {expires_minutes} minutes "
            "and is limited to 5 verification attempts.</p>"
            "</div>"
        )
        return {
            "from": from_email,
            "to": [to_email],
            "subject": subject,
            "html": html_body,
            "text": text_body,
        }

    async def send_otp_email(
        self,
        to_email: str,
        recipient_name: str,
        otp_code: str,
        expires_minutes: int = 5,
    ) -> Dict[str, Any]:
        """Dispatches a 6-digit verification OTP email through Resend REST API."""
        if not self.is_configured():
            raise EmailDeliveryError("Email verification service is not configured (missing RESEND_API_KEY).")

        payload = self.build_otp_email_payload(
            to_email=to_email,
            recipient_name=recipient_name,
            otp_code=otp_code,
            expires_minutes=expires_minutes,
            from_email=self.from_email,
        )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=RESEND_REQUEST_TIMEOUT_SECONDS) as client:
                response = await client.post(RESEND_EMAILS_URL, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            safe_msg = self._sanitize_error(str(exc))
            logger.error("Resend API transport error sending OTP email: %s", safe_msg)
            raise EmailDeliveryError("Unable to reach email verification provider.") from exc

        if response.status_code >= 400:
            err_detail = f"HTTP {response.status_code}"
            try:
                body = response.json()
                if isinstance(body, dict) and body.get("message"):
                    err_detail = f"HTTP {response.status_code}: {body['message']}"
            except Exception:
                pass
            logger.error("Resend API rejected verification email (%s).", self._sanitize_error(err_detail))
            raise EmailDeliveryError("Failed to deliver verification email. Please verify configuration or try again.")

        try:
            data = response.json()
        except Exception:
            data = {"id": None}
        logger.info("Dispatched verification OTP email via Resend (message_id=%s).", data.get("id"))
        return {"sent": True, "provider": "resend", "message_id": data.get("id")}


class GmailSmtpService:
    """Gmail SMTP TLS client using Python standard smtplib with App Password authentication."""

    @property
    def host(self) -> str:
        return _resolve_str("SMTP_HOST", "SMTP_HOST", "smtp.gmail.com") or "smtp.gmail.com"

    @property
    def port(self) -> int:
        raw = os.getenv("SMTP_PORT")
        if raw is not None and raw.strip():
            try:
                return max(1, int(raw.strip()))
            except ValueError:
                return 587
        return max(1, int(getattr(settings, "SMTP_PORT", 587)))

    @property
    def username(self) -> str:
        return _resolve_str("SMTP_USERNAME", "SMTP_USERNAME")

    @property
    def password(self) -> str:
        return _resolve_str("SMTP_PASSWORD", "SMTP_PASSWORD")

    @property
    def from_email(self) -> str:
        configured_from = _resolve_str("SMTP_FROM_EMAIL", "SMTP_FROM_EMAIL")
        if configured_from:
            return configured_from
        if self.username:
            return f"SentinelAI Security <{self.username}>"
        return "SentinelAI Security"

    def is_configured(self) -> bool:
        pwd = self.password
        return bool(
            self.host
            and self.port > 0
            and self.username
            and pwd
            and pwd not in SMTP_PASSWORD_PLACEHOLDERS
        )

    def _sanitize_error(self, message: Any) -> str:
        return _sanitize_email_error(message, self.password, self.username)

    @staticmethod
    def _authenticate(server: Any, username: str, password: str) -> None:
        """Authenticates with SMTP using a single PLAIN exchange when advertised.

        Avoids smtplib.SMTP.login()'s multi-method fallback (PLAIN -> LOGIN) on the
        same connection, which causes Gmail to drop the TCP socket after a 535
        and mask the real SMTPAuthenticationError with SMTPServerDisconnected.
        """
        esmtp_features = getattr(server, "esmtp_features", None)
        auth_advertised = (
            str(esmtp_features.get("auth", "")).upper().split()
            if isinstance(esmtp_features, dict)
            else []
        )
        if (
            "PLAIN" in auth_advertised
            and callable(getattr(server, "auth", None))
            and callable(getattr(server, "auth_plain", None))
        ):
            if callable(getattr(server, "ehlo_or_helo_if_needed", None)):
                server.ehlo_or_helo_if_needed()
            server.user = username
            server.password = password
            server.auth("PLAIN", server.auth_plain, initial_response_ok=True)
            return

        server.login(username, password)

    def _send_smtp_sync(
        self,
        msg: EmailMessage,
        host: str,
        port: int,
        username: str,
        password: str,
        stage_ref: Optional[Dict[str, str]] = None,
    ) -> None:
        def set_stage(name: str) -> None:
            if stage_ref is not None:
                stage_ref["stage"] = name
            logger.info("Gmail SMTP stage=%s (host=%s, port=%s).", name, host, port)

        tls_context = ssl.create_default_context()
        set_stage("connect")
        cm = (
            smtplib.SMTP_SSL(host, port, timeout=SMTP_REQUEST_TIMEOUT_SECONDS, context=tls_context)
            if port == 465
            else smtplib.SMTP(host, port, timeout=SMTP_REQUEST_TIMEOUT_SECONDS)
        )

        with cm as server:
            set_stage("ehlo")
            server.ehlo()

            if port != 465:
                set_stage("starttls")
                server.starttls(context=tls_context)
                set_stage("ehlo_post_tls")
                server.ehlo()

            set_stage("authenticate")
            self._authenticate(server, username, password)

            set_stage("sendmail")
            server.send_message(msg)

            set_stage("quit")
            if callable(getattr(server, "quit", None)):
                try:
                    server.quit()
                except smtplib.SMTPServerDisconnected:
                    pass

    async def send_otp_email(
        self,
        to_email: str,
        recipient_name: str,
        otp_code: str,
        expires_minutes: int = 5,
    ) -> Dict[str, Any]:
        """Dispatches a 6-digit verification OTP email over TLS via Gmail SMTP."""
        if not self.is_configured():
            raise EmailDeliveryError("Gmail SMTP email service is not configured (missing SMTP credentials).")

        payload = ResendEmailService.build_otp_email_payload(
            to_email=to_email,
            recipient_name=recipient_name,
            otp_code=otp_code,
            expires_minutes=expires_minutes,
            from_email=self.from_email,
        )

        msg = EmailMessage()
        msg["Subject"] = payload["subject"]
        msg["From"] = payload["from"]
        msg["To"] = to_email
        msg.set_content(payload["text"])
        msg.add_alternative(payload["html"], subtype="html")

        host = self.host
        port = self.port
        username = self.username
        password = self.password
        stage_ref = {"stage": "init"}

        try:
            await asyncio.to_thread(self._send_smtp_sync, msg, host, port, username, password, stage_ref)
        except smtplib.SMTPAuthenticationError as exc:
            logger.error(
                "Gmail SMTP authentication failed (stage=%s): %s",
                stage_ref["stage"],
                self._sanitize_error(exc),
            )
            raise EmailDeliveryError(
                "Email provider authentication failed. Verify Gmail App Password configuration."
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            logger.error(
                "Gmail SMTP connection timed out (stage=%s): %s",
                stage_ref["stage"],
                self._sanitize_error(exc),
            )
            raise EmailDeliveryError("Email verification service timed out. Please try again.") from exc
        except (smtplib.SMTPException, OSError) as exc:
            logger.error(
                "Gmail SMTP delivery error (stage=%s): %s",
                stage_ref["stage"],
                self._sanitize_error(exc),
            )
            raise EmailDeliveryError("Failed to deliver verification email via SMTP. Please try again.") from exc

        logger.info("Dispatched verification OTP email via Gmail SMTP (host=%s, port=%s).", host, port)
        return {"sent": True, "provider": "gmail", "message_id": None}


class MultiProviderEmailService:
    """Routes OTP emails to the active provider (Gmail SMTP or Resend REST API)."""

    def __init__(self) -> None:
        self.resend = ResendEmailService()
        self.gmail = GmailSmtpService()

    @property
    def provider(self) -> str:
        env_provider = os.getenv("EMAIL_PROVIDER")
        if env_provider is not None and env_provider.strip():
            norm = env_provider.strip().lower()
            return "gmail" if norm == "smtp" else norm

        cfg_provider = str(getattr(settings, "EMAIL_PROVIDER", "") or "").strip().lower()
        if cfg_provider:
            return "gmail" if cfg_provider == "smtp" else cfg_provider

        if self.gmail.is_configured() and not self.resend.is_configured():
            return "gmail"
        return "resend"

    def _get_provider_impl(self) -> Optional[Any]:
        p = self.provider
        if p == "gmail":
            return self.gmail
        if p == "resend":
            return self.resend
        return None

    def is_configured(self) -> bool:
        impl = self._get_provider_impl()
        return impl.is_configured() if impl is not None else False

    async def send_otp_email(
        self,
        to_email: str,
        recipient_name: str,
        otp_code: str,
        expires_minutes: int = 5,
    ) -> Dict[str, Any]:
        impl = self._get_provider_impl()
        if impl is None:
            raise EmailDeliveryError(f"Unsupported email provider configured: '{self.provider}'.")
        return await impl.send_otp_email(
            to_email=to_email,
            recipient_name=recipient_name,
            otp_code=otp_code,
            expires_minutes=expires_minutes,
        )


email_service = MultiProviderEmailService()
