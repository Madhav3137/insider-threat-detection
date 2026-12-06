"""Regression tests for Cloudflare R2 persistent telemetry ingestion storage.

Covers (with mocked boto3/S3 client and isolated test DB):
- Successful R2 upload, key layout, MongoDB metadata, and hidden internal fields
- Invalid CSV validation before R2 upload (zero R2 calls)
- Temporary /tmp file cleanup on success and failure paths
- R2 download & batch detection processing
- Retry / idempotency while retaining R2 object
- Missing R2 object (NoSuchKey / 404 handling)
- 25 MB / configurable upload size enforcement (Content-Length + body size -> 413)
- R2 upload failure & MongoDB persistence failure rollback (delete_object cleanup)
- Credential & secret non-exposure in logs and API responses
- Local filesystem fallback compatibility & legacy stored_path job processing
"""

import logging
import os
import sys
import types
import uuid
from pathlib import Path
from unittest.mock import patch

import pymongo
import pytest
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))
sys.path.insert(0, str(BASE_DIR / "backend"))

from app.main import app  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.db.repositories import ingestion_job_repository  # noqa: E402
from app.services.ingestion_service import ingestion_service  # noqa: E402


def _get_sync_db():
    client = pymongo.MongoClient(settings.MONGODB_URI)
    return client, client[settings.MONGODB_DATABASE]


SAMPLE_ANOMALOUS_LOGON_CSV = (
    "id,date,user,pc,activity\n"
    + "\n".join(
        [
            f"{{R2EVT-{i}}},01/05/2010 02:{i % 60:02d}:00,R2_ANOM_USR_01,PC-{1000 + i % 5},Logon"
            for i in range(45)
        ]
    )
    + "\n"
)

SAMPLE_VALID_LOGON_CSV = (
    "id,date,user,pc,activity\n"
    "{R2A1},01/02/2010 09:05:00,R2_USR_01,PC-1001,Logon\n"
    "{R2A2},01/02/2010 22:15:00,R2_USR_01,PC-1002,Logon\n"
)


def _analyst_headers(client: TestClient) -> dict:
    tag = uuid.uuid4().hex[:8]
    r = client.post(
        "/api/v1/auth/register",
        json={
            "name": f"R2 Analyst {tag}",
            "email": f"r2_analyst_{tag}@sentinel.ai",
            "password": "Password123!",
        },
    )
    assert r.status_code == 201, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class InMemoryFakeS3Client:
    """In-memory S3/R2 fake simulating boto3 S3 client behavior."""

    def __init__(self, fail_upload: bool = False, fail_download: bool = False):
        self.objects: dict[tuple[str, str], bytes] = {}
        self.upload_calls: list[dict] = []
        self.download_calls: list[dict] = []
        self.delete_calls: list[dict] = []
        self.fail_upload = fail_upload
        self.fail_download = fail_download

    def upload_file(self, filename: str, bucket: str, key: str, ExtraArgs=None):
        self.upload_calls.append(
            {"filename": filename, "bucket": bucket, "key": key, "extra": ExtraArgs}
        )
        if self.fail_upload:
            raise RuntimeError(
                "Simulated S3 failure with aws_secret_access_key=SUPER_SECRET_R2_KEY_123 "
                "X-Amz-Signature=deadbeef1234"
            )
        with open(filename, "rb") as f:
            self.objects[(bucket, key)] = f.read()

    def download_file(self, bucket: str, key: str, filename: str):
        self.download_calls.append({"bucket": bucket, "key": key, "filename": filename})
        if self.fail_download:
            raise RuntimeError("Simulated S3 download transport error SUPER_SECRET_R2_KEY_123")
        if (bucket, key) not in self.objects:
            err = Exception("An error occurred (NoSuchKey) when calling GetObject operation")
            err.response = {
                "Error": {"Code": "NoSuchKey", "Message": "Not Found"},
                "ResponseMetadata": {"HTTPStatusCode": 404},
            }
            raise err
        with open(filename, "wb") as f:
            f.write(self.objects[(bucket, key)])

    def delete_object(self, Bucket: str, Key: str):
        self.delete_calls.append({"bucket": Bucket, "key": Key})
        self.objects.pop((Bucket, Key), None)
        return {"ResponseMetadata": {"HTTPStatusCode": 204}}


def _install_fake_boto3(fake_client: InMemoryFakeS3Client):
    captured_client_kwargs: list[dict] = []
    fake_boto3 = types.ModuleType("boto3")

    def _client(**kwargs):
        captured_client_kwargs.append(kwargs)
        return fake_client

    fake_boto3.client = _client
    return fake_boto3, captured_client_kwargs


def _r2_env(extra: dict | None = None) -> dict:
    env = {
        "R2_ACCOUNT_ID": "test_acct_123456",
        "R2_ACCESS_KEY_ID": "TEST_R2_ACCESS_KEY_XYZ",
        "R2_SECRET_ACCESS_KEY": "SUPER_SECRET_R2_KEY_123",
        "R2_BUCKET_NAME": "sentinelai-test-bucket",
        "R2_ENDPOINT_URL": "",
        "INGESTION_MAX_FILE_SIZE_MB": "25",
    }
    if extra:
        env.update(extra)
    return env


def _snapshot_sentinel_tmp() -> set[str]:
    if not os.path.isdir("/tmp"):
        return set()
    return {name for name in os.listdir("/tmp") if name.startswith("sentinel_ing_")}


def test_1_r2_upload_metadata_temp_cleanup_and_no_secret_exposure(caplog):
    fake_s3 = InMemoryFakeS3Client()
    fake_boto3, client_kwargs = _install_fake_boto3(fake_s3)
    before_tmp = _snapshot_sentinel_tmp()

    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ), caplog.at_level(logging.INFO):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("r2_logon.csv", SAMPLE_VALID_LOGON_CSV.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )

            assert res.status_code == 201
            body = res.json()
            assert body["success"] is True
            job_id = body["job"]["ingestion_id"]

            # Public API response must NOT leak R2 fields or credentials
            assert "r2_key" not in body["job"]
            assert "r2_bucket" not in body["job"]
            assert "storage_backend" not in body["job"]
            assert "stored_path" not in body["job"]
            res_text = res.text
            assert "TEST_R2_ACCESS_KEY_XYZ" not in res_text
            assert "SUPER_SECRET_R2_KEY_123" not in res_text

            # Verify GET /jobs hides R2 internals too
            list_res = client.get("/api/v1/ingestion/jobs?limit=5", headers=headers)
            assert list_res.status_code == 200
            assert "TEST_R2_ACCESS_KEY_XYZ" not in list_res.text
            assert "SUPER_SECRET_R2_KEY_123" not in list_res.text

            # Verify boto3 client used R2 S3-compatible endpoint and region 'auto'
            assert len(client_kwargs) == 1
            assert client_kwargs[0]["endpoint_url"] == "https://test_acct_123456.r2.cloudflarestorage.com"
            assert client_kwargs[0]["region_name"] == "auto"

            # Verify object uploaded under ingestion/{ingestion_id}/{filename}
            expected_key = f"ingestion/{job_id}/r2_logon.csv"
            assert ("sentinelai-test-bucket", expected_key) in fake_s3.objects

            # Verify MongoDB metadata persisted properly via sync MongoClient
            sync_cli, sync_db = _get_sync_db()
            try:
                db_doc = sync_db["ingestion_jobs"].find_one({"ingestion_id": job_id})
                assert db_doc is not None
                assert db_doc["storage_backend"] == "r2"
                assert db_doc["r2_bucket"] == "sentinelai-test-bucket"
                assert db_doc["r2_key"] == expected_key
                assert db_doc["stored_path"] is None
            finally:
                sync_cli.close()

            # Temp directory cleaned up immediately after upload
            assert _snapshot_sentinel_tmp() == before_tmp

            # Logs never leak R2 secrets
            assert "SUPER_SECRET_R2_KEY_123" not in caplog.text
            assert "TEST_R2_ACCESS_KEY_XYZ" not in caplog.text


def test_2_invalid_csv_rejected_before_r2_upload():
    fake_s3 = InMemoryFakeS3Client()
    fake_boto3, _ = _install_fake_boto3(fake_s3)
    before_tmp = _snapshot_sentinel_tmp()

    bad_csv = b"wrong_col_a,wrong_col_b\n1,2\n"
    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ):
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("logon_bad.csv", bad_csv, "text/csv")},
                data={"file_type": "logon"},
                headers=_analyst_headers(client),
            )
            assert res.status_code == 400
            assert len(fake_s3.upload_calls) == 0
            assert len(fake_s3.objects) == 0
            assert _snapshot_sentinel_tmp() == before_tmp


def test_3_r2_download_processing_retry_idempotency_and_temp_cleanup():
    fake_s3 = InMemoryFakeS3Client()
    fake_boto3, _ = _install_fake_boto3(fake_s3)
    before_tmp = _snapshot_sentinel_tmp()

    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            up_res = client.post(
                "/api/v1/ingestion/upload",
                files={
                    "file": (
                        "r2_anom_logon.csv",
                        SAMPLE_ANOMALOUS_LOGON_CSV.encode("utf-8"),
                        "text/csv",
                    )
                },
                data={"file_type": "logon"},
                headers=headers,
            )
            assert up_res.status_code == 201
            ing_id = up_res.json()["job"]["ingestion_id"]
            r2_key = f"ingestion/{ing_id}/r2_anom_logon.csv"

            # First processing run
            p1 = client.post(f"/api/v1/ingestion/{ing_id}/process", headers=headers)
            assert p1.status_code == 200
            d1 = p1.json()
            assert d1["success"] is True
            assert d1["job"]["status"] == "COMPLETED"
            assert d1["job"]["observations_processed"] >= 1
            assert ("sentinelai-test-bucket", r2_key) in fake_s3.objects
            assert _snapshot_sentinel_tmp() == before_tmp

            # Retry processing run (idempotent alerts; R2 object retained)
            p2 = client.post(f"/api/v1/ingestion/{ing_id}/process", headers=headers)
            assert p2.status_code == 200
            assert len(fake_s3.download_calls) == 2
            assert _snapshot_sentinel_tmp() == before_tmp

            alerts_res = client.get("/api/v1/alerts?user_id=R2_ANOM_USR_01", headers=headers)
            assert alerts_res.status_code == 200
            alerts_body = alerts_res.json()
            assert alerts_body["total"] == 1
            assert alerts_body["items"][0]["source"] == "CERT_INGESTION"
            assert alerts_body["items"][0]["is_simulated"] is False


def test_4_temp_cleanup_on_extraction_exception():
    fake_s3 = InMemoryFakeS3Client()
    fake_boto3, _ = _install_fake_boto3(fake_s3)
    before_tmp = _snapshot_sentinel_tmp()

    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            up_res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("r2_fail_logon.csv", SAMPLE_VALID_LOGON_CSV.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )
            ing_id = up_res.json()["job"]["ingestion_id"]

            with patch.object(
                ingestion_service,
                "extract_features_from_file",
                side_effect=ValueError("Simulated parsing failure"),
            ):
                p_err = client.post(f"/api/v1/ingestion/{ing_id}/process", headers=headers)
                assert p_err.status_code == 503
                assert _snapshot_sentinel_tmp() == before_tmp


def test_5_missing_r2_object_returns_404():
    fake_s3 = InMemoryFakeS3Client()
    fake_boto3, _ = _install_fake_boto3(fake_s3)
    before_tmp = _snapshot_sentinel_tmp()

    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            up_res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("r2_missing_logon.csv", SAMPLE_VALID_LOGON_CSV.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )
            assert up_res.status_code == 201
            ing_id = up_res.json()["job"]["ingestion_id"]
            r2_key = f"ingestion/{ing_id}/r2_missing_logon.csv"
            fake_s3.objects.pop(("sentinelai-test-bucket", r2_key), None)

            proc_res = client.post(f"/api/v1/ingestion/{ing_id}/process", headers=headers)
            assert proc_res.status_code == 404
            assert "TEST_R2_ACCESS_KEY_XYZ" not in proc_res.text
            assert "SUPER_SECRET_R2_KEY_123" not in proc_res.text
            assert _snapshot_sentinel_tmp() == before_tmp


def test_6_upload_size_limit_returns_413_via_header_and_body():
    fake_s3 = InMemoryFakeS3Client()
    fake_boto3, _ = _install_fake_boto3(fake_s3)

    with patch.dict(os.environ, _r2_env({"INGESTION_MAX_FILE_SIZE_MB": "1"}), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            # A. Early Content-Length check
            headers_big = {**headers, "Content-Length": str(2 * 1024 * 1024)}
            r_hdr = client.post(
                "/api/v1/ingestion/upload",
                content=b"small_body",
                headers=headers_big,
            )
            assert r_hdr.status_code == 413
            assert len(fake_s3.upload_calls) == 0

            # B. Actual body > 1 MB
            oversized = ("id,date,user,pc,activity\n" + ("X,01/02/2010 09:00:00,U1,PC1,Logon\n" * 40000)).encode(
                "utf-8"
            )
            assert len(oversized) > 1024 * 1024
            r_body = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("oversized_logon.csv", oversized, "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )
            assert r_body.status_code == 413
            assert len(fake_s3.upload_calls) == 0


def test_7_r2_upload_failure_and_mongodb_rollback_cleanup(caplog):
    # A. R2 upload fails -> 503, no secret leaked in response or logs, temp cleaned
    failing_s3 = InMemoryFakeS3Client(fail_upload=True)
    fake_boto3, _ = _install_fake_boto3(failing_s3)
    before_tmp = _snapshot_sentinel_tmp()

    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3}
    ), caplog.at_level(logging.INFO):
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("r2_err_logon.csv", SAMPLE_VALID_LOGON_CSV.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=_analyst_headers(client),
            )
            assert res.status_code == 503
            assert "SUPER_SECRET_R2_KEY_123" not in res.text
            assert "SUPER_SECRET_R2_KEY_123" not in caplog.text
            assert "deadbeef1234" not in caplog.text
            assert _snapshot_sentinel_tmp() == before_tmp

    # B. MongoDB create_job fails after R2 upload -> best-effort delete_object invoked
    ok_s3 = InMemoryFakeS3Client()
    fake_boto3_ok, _ = _install_fake_boto3(ok_s3)

    with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
        sys.modules, {"boto3": fake_boto3_ok}
    ):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            with patch.object(
                ingestion_job_repository,
                "create_job",
                side_effect=RuntimeError("MongoDB write outage"),
            ):
                res_db_err = client.post(
                    "/api/v1/ingestion/upload",
                    files={
                        "file": ("r2_rollback_logon.csv", SAMPLE_VALID_LOGON_CSV.encode("utf-8"), "text/csv")
                    },
                    data={"file_type": "logon"},
                    headers=headers,
                )
                assert res_db_err.status_code == 500
                assert len(ok_s3.upload_calls) == 1
                assert len(ok_s3.delete_calls) == 1
                assert ok_s3.delete_calls[0]["key"] == ok_s3.upload_calls[0]["key"]
                assert len(ok_s3.objects) == 0


def test_8_local_fallback_and_legacy_stored_path_jobs(tmp_path):
    no_r2_env = {
        "R2_ACCOUNT_ID": "",
        "R2_ACCESS_KEY_ID": "",
        "R2_SECRET_ACCESS_KEY": "",
        "R2_BUCKET_NAME": "",
        "R2_ENDPOINT_URL": "",
    }
    created_local_path: Path | None = None

    with patch.dict(os.environ, no_r2_env, clear=False):
        with TestClient(app) as client:
            headers = _analyst_headers(client)
            # 1. Local fallback upload works when R2 is unconfigured
            res_up = client.post(
                "/api/v1/ingestion/upload",
                files={"file": ("local_fallback_logon.csv", SAMPLE_VALID_LOGON_CSV.encode("utf-8"), "text/csv")},
                data={"file_type": "logon"},
                headers=headers,
            )
            assert res_up.status_code == 201
            local_ing_id = res_up.json()["job"]["ingestion_id"]

            sync_cli, sync_db = _get_sync_db()
            try:
                db_doc = sync_db["ingestion_jobs"].find_one({"ingestion_id": local_ing_id})
                assert db_doc is not None
                assert db_doc["storage_backend"] == "local"
                assert db_doc["stored_path"]
                created_local_path = Path(db_doc["stored_path"])
                assert created_local_path.exists()

                res_proc_local = client.post(
                    f"/api/v1/ingestion/{local_ing_id}/process", headers=headers
                )
                assert res_proc_local.status_code == 200

                # 2. Legacy job record (stored_path only, no storage_backend/r2_key) works even with R2 enabled
                legacy_csv = tmp_path / "legacy_logon.csv"
                legacy_csv.write_text(SAMPLE_VALID_LOGON_CSV, encoding="utf-8")
                legacy_id = f"ING_LEGACY_{uuid.uuid4().hex[:6].upper()}"
                sync_db["ingestion_jobs"].insert_one(
                    {
                        "ingestion_id": legacy_id,
                        "filename": "legacy_logon.csv",
                        "stored_path": str(legacy_csv),
                        "file_type": "logon",
                        "file_size": len(SAMPLE_VALID_LOGON_CSV),
                        "rows_processed": 2,
                        "users_discovered": 1,
                        "date_range": {"start": "2010-01-02", "end": "2010-01-02"},
                        "status": "COMPLETED",
                    }
                )
            finally:
                sync_cli.close()

            fake_s3 = InMemoryFakeS3Client()
            fake_boto3, _ = _install_fake_boto3(fake_s3)
            with patch.dict(os.environ, _r2_env(), clear=False), patch.dict(
                sys.modules, {"boto3": fake_boto3}
            ):
                res_legacy = client.post(
                    f"/api/v1/ingestion/{legacy_id}/process", headers=headers
                )
                assert res_legacy.status_code == 200
                assert len(fake_s3.download_calls) == 0

    if created_local_path and created_local_path.exists():
        created_local_path.unlink(missing_ok=True)
