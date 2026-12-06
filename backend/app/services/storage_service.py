"""Cloudflare R2 S3-Compatible Persistent Storage Service.

Provides secure upload, download, and deletion operations for uploaded CERT
telemetry CSV files using the S3-compatible Cloudflare R2 API (SigV4, region='auto').
Remains optional for local development when R2 environment variables are unset.
Never logs, returns, or exposes R2 credentials or secret keys.
"""

import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, Optional

from app.core.config import settings

logger = logging.getLogger("insider_threat.storage")

PLACEHOLDER_VALUES = {
    "",
    "your_r2_account_id",
    "your_r2_access_key_id",
    "your_r2_secret_access_key",
    "replace_with_r2_access_key_id",
    "replace_with_r2_secret_access_key",
}


class StorageServiceError(RuntimeError):
    """Raised when persistent object storage operations fail."""


class ObjectNotFoundError(FileNotFoundError):
    """Raised when a requested object key is missing from persistent storage."""


class R2StorageService:
    """S3-compatible object storage adapter for Cloudflare R2."""

    @staticmethod
    def _resolve_setting(env_name: str, settings_attr: str) -> str:
        env_val = os.getenv(env_name)
        if env_val is not None:
            return env_val.strip()
        return str(getattr(settings, settings_attr, "") or "").strip()

    @property
    def account_id(self) -> str:
        return self._resolve_setting("R2_ACCOUNT_ID", "R2_ACCOUNT_ID")

    @property
    def access_key_id(self) -> str:
        return self._resolve_setting("R2_ACCESS_KEY_ID", "R2_ACCESS_KEY_ID")

    @property
    def secret_access_key(self) -> str:
        return self._resolve_setting("R2_SECRET_ACCESS_KEY", "R2_SECRET_ACCESS_KEY")

    @property
    def bucket_name(self) -> str:
        return self._resolve_setting("R2_BUCKET_NAME", "R2_BUCKET_NAME")

    @property
    def endpoint_url(self) -> str:
        explicit = self._resolve_setting("R2_ENDPOINT_URL", "R2_ENDPOINT_URL")
        if explicit:
            return explicit.rstrip("/")
        acct = self.account_id
        if acct:
            return f"https://{acct}.r2.cloudflarestorage.com"
        return ""

    def is_r2_configured(self) -> bool:
        """Returns True only when all required Cloudflare R2 settings are configured."""
        required = (
            self.endpoint_url,
            self.access_key_id,
            self.secret_access_key,
            self.bucket_name,
        )
        return all(val and val not in PLACEHOLDER_VALUES for val in required)

    def _sanitize_error(self, message: Any) -> str:
        clean = str(message or "Unknown storage error")
        for secret_val in (self.secret_access_key, self.access_key_id):
            if secret_val:
                clean = clean.replace(secret_val, "[REDACTED]")
        clean = re.sub(r"(X-Amz-Credential|X-Amz-Signature|AWSAccessKeyId|Signature)=[^&\s]+", r"\1=[REDACTED]", clean)
        clean = re.sub(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", "Bearer [REDACTED]", clean, flags=re.IGNORECASE)
        return clean[:240]

    def _get_client(self):
        """Constructs a SigV4 S3-compatible boto3 client targeting Cloudflare R2."""
        if not self.is_r2_configured():
            raise StorageServiceError("Cloudflare R2 storage is not configured.")

        try:
            import boto3
        except ImportError as exc:
            raise StorageServiceError("boto3 package is required for Cloudflare R2 storage.") from exc

        client_kwargs: Dict[str, Any] = {
            "service_name": "s3",
            "endpoint_url": self.endpoint_url,
            "aws_access_key_id": self.access_key_id,
            "aws_secret_access_key": self.secret_access_key,
            "region_name": "auto",
        }

        try:
            from botocore.config import Config
            client_kwargs["config"] = Config(signature_version="s3v4")
        except ImportError:
            pass

        return boto3.client(**client_kwargs)

    @staticmethod
    def _is_not_found_error(exc: Exception) -> bool:
        response = getattr(exc, "response", None)
        if isinstance(response, dict):
            err = response.get("Error") or {}
            code = str(err.get("Code", "")).strip()
            http_status = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code in {"404", "NoSuchKey", "NotFound"} or http_status == 404:
                return True
        msg = str(exc).lower()
        return "nosuchkey" in msg or "not found" in msg or "(404)" in msg

    def upload_file(self, local_path: Path, object_key: str, content_type: str = "text/csv") -> Dict[str, Any]:
        """Uploads a local file to Cloudflare R2 under object_key."""
        src = Path(local_path)
        if not src.is_file():
            raise StorageServiceError(f"Source file missing for upload: {src.name}")

        bucket = self.bucket_name
        try:
            client = self._get_client()
            client.upload_file(
                str(src),
                bucket,
                object_key,
                ExtraArgs={"ContentType": content_type},
            )
            logger.info("Uploaded telemetry artifact to Cloudflare R2 (key=%s).", object_key)
            return {"bucket": bucket, "key": object_key}
        except StorageServiceError:
            raise
        except Exception as exc:
            safe_msg = self._sanitize_error(exc)
            logger.error("Failed to upload object '%s' to Cloudflare R2: %s", object_key, safe_msg)
            raise StorageServiceError("Failed to persist uploaded telemetry file to object storage.") from exc

    def download_file(self, object_key: str, destination_path: Path) -> Path:
        """Downloads an object from Cloudflare R2 to destination_path."""
        dest = Path(destination_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        bucket = self.bucket_name

        try:
            client = self._get_client()
            client.download_file(bucket, object_key, str(dest))
            logger.info("Downloaded telemetry artifact from Cloudflare R2 (key=%s).", object_key)
            return dest
        except StorageServiceError:
            raise
        except Exception as exc:
            if self._is_not_found_error(exc):
                logger.warning("Telemetry object missing in Cloudflare R2 (key=%s).", object_key)
                raise ObjectNotFoundError(
                    f"Telemetry object '{object_key}' was not found in persistent storage."
                ) from exc
            safe_msg = self._sanitize_error(exc)
            logger.error("Failed to download object '%s' from Cloudflare R2: %s", object_key, safe_msg)
            raise StorageServiceError("Failed to retrieve telemetry file from persistent storage.") from exc

    def delete_object(self, object_key: str) -> bool:
        """Deletes an object from Cloudflare R2 (used for rollback cleanup)."""
        if not object_key:
            return False
        bucket = self.bucket_name
        try:
            client = self._get_client()
            client.delete_object(Bucket=bucket, Key=object_key)
            logger.info("Deleted telemetry artifact from Cloudflare R2 (key=%s).", object_key)
            return True
        except StorageServiceError:
            raise
        except Exception as exc:
            safe_msg = self._sanitize_error(exc)
            logger.error("Failed to delete object '%s' from Cloudflare R2: %s", object_key, safe_msg)
            raise StorageServiceError("Failed to delete object from persistent storage.") from exc


storage_service = R2StorageService()
