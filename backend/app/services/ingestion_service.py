"""CERT Telemetry Data Ingestion and Batch Threat Detection Service.

Processes real CERT r4.2 telemetry streams (logon, device, file, email, http),
performs strict CSV validation and schema verification, extracts the exact 20
production behavioral features using existing preprocessing utilities, runs
inference via InsiderThreatPredictor and RobustScaler, and generates idempotent
anomalous alerts marked with source='CERT_INGESTION'.
"""

import contextlib
import os
import re
import uuid
import time
import math
import logging
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Set
from collections import defaultdict

import pandas as pd
import numpy as np

from app.core.config import settings
from app.db.repositories import (
    ingestion_job_repository,
    detection_job_repository,
    alert_repository,
    DatabaseNotAvailableException,
)
from app.services.alert_service import alert_service
from app.services.detection_service import detection_service
from app.services.storage_service import storage_service, StorageServiceError, ObjectNotFoundError
from app.ml.preprocessing import (
    normalize_user_id,
    extract_date_and_time_parts,
    check_external_recipients,
    extract_domain,
    extract_file_extension,
)

logger = logging.getLogger("insider_threat.ingestion_service")

# Production 20-Feature Schema (Strictly preserved, no additions, removals, or reordering)
PRODUCTION_FEATURES: List[str] = [
    "login_count",
    "unique_login_computers",
    "after_hours_login_count",
    "weekend_login_count",
    "usb_connect_count",
    "usb_disconnect_count",
    "unique_devices",
    "files_copied",
    "unique_files",
    "unique_file_types",
    "emails_sent",
    "external_email_count",
    "total_attachment_count",
    "emails_with_attachments",
    "after_hours_email_count",
    "large_email_count",
    "web_request_count",
    "unique_domains",
    "after_hours_web_count",
    "total_events",
]

SUPPORTED_FILE_TYPES: Set[str] = {"logon", "device", "file", "email", "http"}

REQUIRED_COLUMNS: Dict[str, List[str]] = {
    "logon": ["date", "user", "pc", "activity"],
    "device": ["date", "user", "pc", "activity"],
    "file": ["date", "user", "pc", "filename"],
    "email": ["date", "user", "to"],
    "http": ["date", "user", "url"],
}

# Upload storage directory
UPLOAD_DIR = settings.BASE_DIR / "backend" / "data" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


class PayloadTooLargeError(ValueError):
    """Raised when an uploaded telemetry file exceeds INGESTION_MAX_FILE_SIZE_MB."""


class IngestionService:
    """Service handling CERT telemetry validation, ingestion, and batch threat detection."""

    def __init__(self):
        self.upload_dir = UPLOAD_DIR
        self.upload_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _temp_root_dir() -> Optional[str]:
        return "/tmp" if os.path.isdir("/tmp") else None

    @staticmethod
    def get_max_upload_limits() -> Tuple[int, int]:
        """Returns (max_mb, max_bytes) configured for telemetry uploads."""
        env_raw = os.getenv("INGESTION_MAX_FILE_SIZE_MB")
        if env_raw is not None and env_raw.strip():
            try:
                max_mb = max(1, int(env_raw.strip()))
            except ValueError:
                max_mb = max(1, int(getattr(settings, "INGESTION_MAX_FILE_SIZE_MB", 25)))
        else:
            max_mb = max(1, int(getattr(settings, "INGESTION_MAX_FILE_SIZE_MB", 25)))
        return max_mb, max_mb * 1024 * 1024

    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """Sanitizes filename and prevents directory traversal attacks."""
        if not filename or not isinstance(filename, str):
            raise ValueError("Invalid filename provided.")

        # Strip directory components and dangerous characters
        clean_name = os.path.basename(filename).strip()
        clean_name = re.sub(r"[^\w\.\-\_]", "_", clean_name)

        if not clean_name or clean_name.startswith("."):
            clean_name = f"telemetry_{uuid.uuid4().hex[:6]}.csv"

        if not clean_name.lower().endswith(".csv"):
            raise ValueError(f"Unsupported file format '{clean_name}'. Only CSV files (.csv) are accepted.")

        return clean_name

    @staticmethod
    def detect_file_type(filename: str, explicit_type: Optional[str] = None) -> str:
        """Identifies CERT log type based on explicit parameter or filename pattern."""
        if explicit_type:
            norm_type = explicit_type.strip().lower()
            if norm_type in SUPPORTED_FILE_TYPES:
                return norm_type
            raise ValueError(
                f"Unsupported file type '{explicit_type}'. Supported types: {', '.join(sorted(SUPPORTED_FILE_TYPES))}"
            )

        lower_name = filename.lower()
        for ftype in ["logon", "device", "file", "email", "http"]:
            if ftype in lower_name:
                return ftype

        raise ValueError(
            f"Could not automatically determine CERT telemetry type for '{filename}'. "
            f"Please specify one of: {', '.join(sorted(SUPPORTED_FILE_TYPES))}."
        )

    def validate_csv_content(self, file_path: Path, file_type: str) -> Tuple[List[str], int]:
        """Validates CSV formatting, non-empty structure, and required columns."""
        if not file_path.exists() or file_path.stat().st_size == 0:
            raise ValueError("Uploaded file is empty or missing.")

        try:
            # Read first line to inspect headers
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                header_line = f.readline()

            if not header_line or not header_line.strip():
                raise ValueError("Uploaded CSV contains no header row or data.")

            headers = [h.strip().lower() for h in header_line.strip().split(",") if h.strip()]
            if not headers:
                raise ValueError("Uploaded CSV has malformed or empty headers.")

            # Validate required columns
            expected_cols = REQUIRED_COLUMNS.get(file_type, [])
            missing_cols = [col for col in expected_cols if col not in headers]
            if missing_cols:
                raise ValueError(
                    f"CSV schema validation failed for {file_type}. Missing required columns: {', '.join(missing_cols)}. "
                    f"Found headers: {', '.join(headers)}"
                )

            # Quick row count estimate without loading everything into memory
            row_count = 0
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                for idx, line in enumerate(f):
                    if idx > 0 and line.strip():
                        row_count += 1

            if row_count == 0:
                raise ValueError("Uploaded CSV contains a header but no telemetry data rows.")

            return headers, row_count
        except UnicodeDecodeError:
            raise ValueError("Uploaded file is not a valid text-encoded CSV file.")
        except pd.errors.ParserError as e:
            raise ValueError(f"Malformed CSV structure: {str(e)}")

    @staticmethod
    def _extract_upload_metadata(csv_path: Path, filename_label: str) -> Tuple[Set[str], Optional[str], Optional[str]]:
        """Streams preview metadata (users, date range) without storing raw telemetry in DB."""
        users_discovered: Set[str] = set()
        min_date: Optional[str] = None
        max_date: Optional[str] = None

        try:
            for chunk in pd.read_csv(
                csv_path,
                usecols=["date", "user"],
                chunksize=50_000,
                on_bad_lines="skip",
            ):
                if "user" in chunk.columns:
                    clean_users = chunk["user"].dropna().astype(str).str.strip().str.upper()
                    users_discovered.update(clean_users.unique())

                if "date" in chunk.columns:
                    dates, _, _ = extract_date_and_time_parts(chunk["date"])
                    c_min = dates.min()
                    c_max = dates.max()
                    if min_date is None or c_min < min_date:
                        min_date = str(c_min)
                    if max_date is None or c_max > max_date:
                        max_date = str(c_max)
        except Exception as e:
            logger.warning("Telemetry metadata extraction error on %s: %s", filename_label, str(e))

        return users_discovered, min_date, max_date

    async def create_ingestion_job(
        self,
        file_bytes: bytes,
        original_filename: str,
        user_id: str,
        explicit_file_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Validates, stores uploaded CSV telemetry (R2 when configured, local fallback otherwise),
        and registers an IngestionJob record.
        """
        max_mb, max_bytes = self.get_max_upload_limits()
        if len(file_bytes) > max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded file exceeds maximum allowed size of {max_mb} MB."
            )

        # 1. Filename Sanitization & Path Traversal Security
        clean_filename = self.sanitize_filename(original_filename)
        file_type = self.detect_file_type(clean_filename, explicit_file_type)

        ingestion_id = f"ING_{uuid.uuid4().hex[:10].upper()}"
        stored_filename = f"{ingestion_id}_{clean_filename}"
        use_r2 = storage_service.is_r2_configured()

        now = datetime.now(timezone.utc)
        file_size = len(file_bytes)

        if use_r2:
            r2_key = f"ingestion/{ingestion_id}/{clean_filename}"
            with tempfile.TemporaryDirectory(prefix="sentinel_ing_up_", dir=self._temp_root_dir()) as tmp_dir:
                tmp_path = Path(tmp_dir) / stored_filename
                try:
                    with open(tmp_path, "wb") as f:
                        f.write(file_bytes)
                except Exception as e:
                    logger.error("Failed to write temporary upload file: %s", str(e))
                    raise RuntimeError(f"Failed to stage upload for validation: {str(e)}")

                # Validate CSV structure BEFORE uploading to Cloudflare R2
                try:
                    _, row_count = self.validate_csv_content(tmp_path, file_type)
                except Exception as e:
                    logger.warning("Rejected invalid upload %s: %s", original_filename, str(e))
                    raise ValueError(str(e))

                users_discovered, min_date, max_date = self._extract_upload_metadata(tmp_path, stored_filename)
                upload_meta = storage_service.upload_file(tmp_path, r2_key, content_type="text/csv")

            job_doc = {
                "ingestion_id": ingestion_id,
                "filename": clean_filename,
                "stored_path": None,
                "storage_backend": "r2",
                "r2_bucket": upload_meta["bucket"],
                "r2_key": upload_meta["key"],
                "file_type": file_type,
                "file_size": file_size,
                "rows_processed": row_count,
                "users_discovered": len(users_discovered),
                "date_range": {
                    "start": min_date,
                    "end": max_date,
                },
                "status": "COMPLETED",  # File ingested and validated successfully
                "created_at": now,
                "started_at": now,
                "completed_at": now,
                "error": None,
                "uploaded_by": user_id,
            }

            try:
                saved = await ingestion_job_repository.create_job(job_doc)
            except Exception as db_exc:
                # Best-effort delete orphaned R2 object if MongoDB persistence fails
                try:
                    storage_service.delete_object(upload_meta["key"])
                except Exception as cleanup_exc:
                    logger.warning(
                        "Best-effort R2 rollback cleanup failed for key '%s': %s",
                        upload_meta["key"],
                        str(cleanup_exc),
                    )
                raise db_exc

            logger.info(
                "Created R2 IngestionJob %s: %s (%s, %d rows, %d users)",
                ingestion_id,
                clean_filename,
                file_type,
                row_count,
                len(users_discovered),
            )
            return saved

        # Local filesystem fallback (development and offline tests)
        stored_path = self.upload_dir / stored_filename

        try:
            with open(stored_path, "wb") as f:
                f.write(file_bytes)
        except Exception as e:
            logger.error("Failed to write uploaded file to disk: %s", str(e))
            raise RuntimeError(f"Failed to securely save upload: {str(e)}")

        try:
            _, row_count = self.validate_csv_content(stored_path, file_type)
        except Exception as e:
            if stored_path.exists():
                try:
                    stored_path.unlink()
                except Exception:
                    pass
            logger.warning("Rejected invalid upload %s: %s", original_filename, str(e))
            raise ValueError(str(e))

        users_discovered, min_date, max_date = self._extract_upload_metadata(stored_path, stored_filename)

        job_doc = {
            "ingestion_id": ingestion_id,
            "filename": clean_filename,
            "stored_path": str(stored_path),
            "storage_backend": "local",
            "file_type": file_type,
            "file_size": file_size,
            "rows_processed": row_count,
            "users_discovered": len(users_discovered),
            "date_range": {
                "start": min_date,
                "end": max_date,
            },
            "status": "COMPLETED",  # File ingested and validated successfully
            "created_at": now,
            "started_at": now,
            "completed_at": now,
            "error": None,
            "uploaded_by": user_id,
        }

        saved = await ingestion_job_repository.create_job(job_doc)
        logger.info(
            "Created IngestionJob %s: %s (%s, %d rows, %d users)",
            ingestion_id,
            clean_filename,
            file_type,
            row_count,
            len(users_discovered),
        )
        return saved

    async def get_ingestion_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Lists recent ingestion jobs."""
        return await ingestion_job_repository.list_jobs(limit=limit)

    async def get_ingestion_job_by_id(self, ingestion_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves an ingestion job by ID."""
        return await ingestion_job_repository.get_job_by_id(ingestion_id)

    async def get_detection_jobs(self, ingestion_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        """Lists recent detection jobs."""
        return await detection_job_repository.list_jobs(ingestion_id=ingestion_id, limit=limit)

    async def get_detection_job_by_id(self, detection_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a detection job by ID."""
        return await detection_job_repository.get_job_by_id(detection_id)

    def extract_features_from_file(self, file_path: Path, file_type: str) -> pd.DataFrame:
        """Extracts user-day behavioral feature vectors using existing production preprocessing.
        
        Guarantees the resulting DataFrame conforms strictly to the exact 20 production features.
        """
        if not file_path.exists():
            raise FileNotFoundError(f"Telemetry file not found at: {file_path}")

        t0 = time.time()
        logger.info("Extracting %s features from %s...", file_type, file_path.name)

        if file_type == "logon":
            df = pd.read_csv(file_path, usecols=["date", "user", "pc", "activity"])
            norm_date, hour, is_weekend = extract_date_and_time_parts(df["date"])
            df["date"] = norm_date
            df["user_id"] = normalize_user_id(df["user"])
            is_logon = (df["activity"] == "Logon").astype(int)
            df["is_logon"] = is_logon
            df["is_after_hours_logon"] = (is_logon & ((hour < 8) | (hour >= 18))).astype(int)
            df["is_weekend_logon"] = (is_logon & is_weekend).astype(int)
            df["login_pc"] = df["pc"].where(df["is_logon"] == 1, np.nan)

            agg = df.groupby(["user_id", "date"]).agg(
                login_count=("is_logon", "sum"),
                unique_login_computers=("login_pc", lambda s: s.dropna().nunique()),
                after_hours_login_count=("is_after_hours_logon", "sum"),
                weekend_login_count=("is_weekend_logon", "sum"),
            ).reset_index()

        elif file_type == "device":
            df = pd.read_csv(file_path, usecols=["date", "user", "pc", "activity"])
            norm_date, _, _ = extract_date_and_time_parts(df["date"])
            df["date"] = norm_date
            df["user_id"] = normalize_user_id(df["user"])
            df["is_connect"] = (df["activity"] == "Connect").astype(int)
            df["is_disconnect"] = (df["activity"] == "Disconnect").astype(int)

            agg = df.groupby(["user_id", "date"]).agg(
                usb_connect_count=("is_connect", "sum"),
                usb_disconnect_count=("is_disconnect", "sum"),
                unique_devices=("pc", "nunique"),
            ).reset_index()

        elif file_type == "file":
            df = pd.read_csv(file_path, usecols=["date", "user", "pc", "filename"])
            norm_date, _, _ = extract_date_and_time_parts(df["date"])
            df["date"] = norm_date
            df["user_id"] = normalize_user_id(df["user"])
            df["file_ext"] = extract_file_extension(df["filename"])

            agg = df.groupby(["user_id", "date"]).agg(
                files_copied=("filename", "count"),
                unique_files=("filename", "nunique"),
                unique_file_types=("file_ext", "nunique"),
            ).reset_index()

        elif file_type == "email":
            # Load with flexible available columns
            sample_df = pd.read_csv(file_path, nrows=0)
            avail_cols = [c for c in ["date", "user", "to", "cc", "bcc", "size", "attachments"] if c in sample_df.columns]
            df = pd.read_csv(file_path, usecols=avail_cols)

            norm_date, hour, _ = extract_date_and_time_parts(df["date"])
            df["date"] = norm_date
            df["user_id"] = normalize_user_id(df["user"])

            to_col = df["to"] if "to" in df.columns else pd.Series([""] * len(df))
            cc_col = df["cc"] if "cc" in df.columns else pd.Series([""] * len(df))
            bcc_col = df["bcc"] if "bcc" in df.columns else pd.Series([""] * len(df))

            df["is_external"] = check_external_recipients(to_col, cc_col, bcc_col)
            attachments = df["attachments"] if "attachments" in df.columns else pd.Series([0] * len(df))
            df["attachments_clean"] = pd.to_numeric(attachments, errors="coerce").fillna(0).astype(int)
            df["has_attachment"] = (df["attachments_clean"] > 0).astype(int)
            df["is_after_hours"] = ((hour < 8) | (hour >= 18)).astype(int)
            sizes = pd.to_numeric(df["size"], errors="coerce").fillna(0) if "size" in df.columns else pd.Series([0] * len(df))
            df["is_large_email"] = ((sizes > 50000) & (df["has_attachment"] > 0)).astype(int)

            agg = df.groupby(["user_id", "date"]).agg(
                emails_sent=("user_id", "count"),
                external_email_count=("is_external", "sum"),
                total_attachment_count=("attachments_clean", "sum"),
                emails_with_attachments=("has_attachment", "sum"),
                after_hours_email_count=("is_after_hours", "sum"),
                large_email_count=("is_large_email", "sum"),
            ).reset_index()

        elif file_type == "http":
            # Stream in chunks to safely process web browsing logs
            counts_dict: Dict[Tuple[str, str], List[int]] = defaultdict(lambda: [0, 0])
            domains_dict: Dict[Tuple[str, str], Set[str]] = defaultdict(set)

            for chunk in pd.read_csv(file_path, usecols=["date", "user", "url"], chunksize=50_000):
                norm_date, hour, _ = extract_date_and_time_parts(chunk["date"])
                user_id = normalize_user_id(chunk["user"])
                domain = extract_domain(chunk["url"])
                is_after_hours = ((hour < 8) | (hour >= 18)).astype(int)

                chunk["u_id"] = user_id
                chunk["dt"] = norm_date
                chunk["dom"] = domain
                chunk["ah"] = is_after_hours

                chunk_agg = chunk.groupby(["u_id", "dt"]).agg(
                    web_count=("url", "count"),
                    ah_count=("ah", "sum"),
                )

                for (u, d), row in chunk_agg.iterrows():
                    c = counts_dict[(u, d)]
                    c[0] += row["web_count"]
                    c[1] += row["ah_count"]

                domain_groups = chunk.groupby(["u_id", "dt"])["dom"].unique()
                for (u, d), doms in domain_groups.items():
                    domains_dict[(u, d)].update(doms)

            rows = []
            for (u, d), c in counts_dict.items():
                rows.append({
                    "user_id": u,
                    "date": d,
                    "web_request_count": c[0],
                    "unique_domains": len(domains_dict[(u, d)]),
                    "after_hours_web_count": c[1],
                })
            agg = pd.DataFrame(rows)
            if agg.empty:
                agg = pd.DataFrame(columns=["user_id", "date", "web_request_count", "unique_domains", "after_hours_web_count"])
        else:
            raise ValueError(f"Unsupported file type: {file_type}")

        # Ensure all 20 PRODUCTION_FEATURES are present
        for col in PRODUCTION_FEATURES:
            if col not in agg.columns:
                agg[col] = 0

        # Calculate composite total_events feature
        agg["total_events"] = (
            agg["login_count"] +
            agg["usb_connect_count"] +
            agg["usb_disconnect_count"] +
            agg["files_copied"] +
            agg["emails_sent"] +
            agg["web_request_count"]
        ).astype(int)

        logger.info(
            "Feature extraction completed in %.2fs. Created %d user-day vectors.",
            time.time() - t0,
            len(agg),
        )
        return agg

    async def process_batch_threat_detection(self, ingestion_id: str) -> Dict[str, Any]:
        """Executes batch detection pipeline on ingested CERT telemetry.
        
        Pipeline:
        CERT CSV telemetry
             ↓
        Existing Feature Engineering (app.ml.preprocessing)
             ↓
        Exact 20 Production Features
             ↓
        Existing Scaler (models/scaler.joblib)
             ↓
        Existing Isolation Forest (models/isolation_forest_primary.joblib)
             ↓
        Anomaly Score (0-100) & Severity Tier
             ↓
        Idempotent Alert Creation (AlertService with source="CERT_INGESTION")
             ↓
        MongoDB anomaly_alerts & detection_jobs
        """
        # 1. Fetch Ingestion Job
        job = await ingestion_job_repository.get_job_by_id(ingestion_id)
        if not job:
            raise ValueError(f"Ingestion job '{ingestion_id}' not found.")

        file_type = job["file_type"]
        r2_key = job.get("r2_key")
        is_r2_job = (job.get("storage_backend") == "r2") or bool(r2_key)

        tmp_dir_ctx = (
            tempfile.TemporaryDirectory(prefix="sentinel_ing_proc_", dir=self._temp_root_dir())
            if is_r2_job
            else contextlib.nullcontext()
        )

        with tmp_dir_ctx as tmp_dir:
            if is_r2_job:
                if not r2_key:
                    raise FileNotFoundError(f"Telemetry object key missing for ingestion job '{ingestion_id}'.")
                raw_filename = os.path.basename(job.get("filename") or "telemetry.csv")
                safe_name = re.sub(r"[^\w\.\-\_]", "_", raw_filename) or "telemetry.csv"
                working_path = Path(str(tmp_dir)) / f"{ingestion_id}_{safe_name}"
                storage_service.download_file(r2_key, working_path)
            else:
                stored_path_raw = job.get("stored_path")
                if not stored_path_raw:
                    raise FileNotFoundError(f"Telemetry file missing for ingestion job '{ingestion_id}'.")
                working_path = Path(stored_path_raw)
                if not working_path.exists():
                    raise FileNotFoundError(f"Telemetry file missing at: {working_path}")

            detection_id = await self._init_detection_job(job, ingestion_id)

            # 3. Model Readiness Verification
            if not detection_service.is_ready or detection_service.predictor is None:
                err_msg = "Isolation Forest model artifacts are offline or not loaded."
                await detection_job_repository.update_job(
                    detection_id,
                    {"status": "FAILED", "error": err_msg, "completion_time": datetime.now(timezone.utc)},
                )
                raise RuntimeError(err_msg)

            return await self._execute_detection_pipeline(
                job=job,
                working_path=working_path,
                ingestion_id=ingestion_id,
                detection_id=detection_id,
                file_type=file_type,
            )

    @staticmethod
    async def _init_detection_job(job: Dict[str, Any], ingestion_id: str) -> str:
        """Creates the initial PROCESSING DetectionJob record and returns its ID."""
        detection_id = f"DET_{uuid.uuid4().hex[:10].upper()}"
        start_time = datetime.now(timezone.utc)
        detection_doc = {
            "detection_id": detection_id,
            "ingestion_id": ingestion_id,
            "status": "PROCESSING",
            "records_processed": job.get("rows_processed", 0),
            "observations_processed": 0,
            "users_processed": 0,
            "anomalies_detected": 0,
            "anomaly_alerts_created": 0,
            "informational_alerts_created": 0,
            "start_time": start_time,
            "completion_time": None,
            "error": None,
        }
        await detection_job_repository.create_job(detection_doc)
        return detection_id

    async def _execute_detection_pipeline(
        self,
        job: Dict[str, Any],
        working_path: Path,
        ingestion_id: str,
        detection_id: str,
        file_type: str,
    ) -> Dict[str, Any]:
        """Runs feature extraction, Isolation Forest scoring, and alert creation on working_path."""
        predictor = detection_service.predictor
        start_time = datetime.now(timezone.utc)

        try:
            # 4. Feature Extraction using Existing Production Preprocessing
            feature_df = self.extract_features_from_file(working_path, file_type)
            n_observations = len(feature_df)
            n_users = feature_df["user_id"].nunique() if "user_id" in feature_df.columns else 0

            if n_observations == 0:
                await detection_job_repository.update_job(
                    detection_id,
                    {
                        "status": "COMPLETED",
                        "observations_processed": 0,
                        "users_processed": 0,
                        "anomalies_detected": 0,
                        "anomaly_alerts_created": 0,
                        "informational_alerts_created": 0,
                        "completion_time": datetime.now(timezone.utc),
                    },
                )
                return {
                    "detection_id": detection_id,
                    "ingestion_id": ingestion_id,
                    "status": "COMPLETED",
                    "observations_processed": 0,
                    "users_processed": 0,
                    "anomalies_detected": 0,
                    "alerts_created": 0,
                    "anomaly_alerts_created": 0,
                    "informational_alerts_created": 0,
                }

            # 5. Model Inference: Exact 20 Features, Existing Scaler & Isolation Forest
            ordered_df = feature_df[["user_id", "date"] + PRODUCTION_FEATURES].copy()

            _ = predictor.scale_features(ordered_df)
            scored_df = predictor.predict_dataframe(ordered_df)

            # 6. Alert Creation and Persistence
            alerts_created = 0
            anomaly_alerts_created = 0
            informational_alerts_created = 0
            anomalies_count = 0
            model_version = predictor.metadata.get("model_name", "v1.0-primary-20feat")

            for _, row in scored_df.iterrows():
                user_id = str(row["user_id"])
                date = str(row["date"])
                score = float(row["anomaly_score"])
                is_anomaly = bool(row["anomaly_flag"])
                severity = detection_service.calculate_severity(score)

                if is_anomaly:
                    anomalies_count += 1

                if is_anomaly or score >= 50.0:
                    deviations = predictor.explain_record(row)
                    formatted_deviations = [
                        {
                            "feature": dev["feature"],
                            "value": dev["current_value"],
                            "z_score": dev["std_deviation"],
                            "baseline_mean": dev["training_mean"],
                            "anomaly_signal": dev["anomaly_signal"],
                        }
                        for dev in deviations[:5]
                    ]

                    alert_features = {feat: float(row[feat]) for feat in PRODUCTION_FEATURES}
                    alert_type = "ANOMALY_ALERT" if is_anomaly else "INFORMATIONAL_OBSERVATION"
                    summary_reason = (
                        "Anomalous behavioral activity flagged by Isolation Forest"
                        if is_anomaly
                        else "Elevated behavioral score observation (below model anomaly threshold)"
                    )

                    alert_doc = {
                        "user_id": user_id,
                        "date": date,
                        "anomaly_score": score,
                        "severity": severity,
                        "is_anomaly": is_anomaly,
                        "alert_type": alert_type,
                        "summary_reason": summary_reason,
                        "features": alert_features,
                        "behavioral_deviations": formatted_deviations,
                        "model_version": model_version,
                        "source": "CERT_INGESTION",
                        "is_simulated": False,
                        "user_type": "CERT",
                        "detection_id": detection_id,
                        "ingestion_id": ingestion_id,
                        "status": "OPEN",
                    }

                    try:
                        await alert_service.create_alert(alert_doc)
                        alerts_created += 1
                        if is_anomaly:
                            anomaly_alerts_created += 1
                        else:
                            informational_alerts_created += 1
                    except Exception as e:
                        logger.warning("Failed to persist CERT alert for %s on %s: %s", user_id, date, str(e))

            # 7. Finalize Detection Job Status
            completion_time = datetime.now(timezone.utc)
            update_data = {
                "status": "COMPLETED",
                "observations_processed": n_observations,
                "users_processed": n_users,
                "anomalies_detected": anomalies_count,
                "anomaly_alerts_created": anomaly_alerts_created,
                "informational_alerts_created": informational_alerts_created,
                "completion_time": completion_time,
            }
            await detection_job_repository.update_job(detection_id, update_data)

            logger.info(
                "Batch detection %s completed: %d observations, %d users, %d model anomalies (%d anomaly alerts, %d informational observations persisted).",
                detection_id,
                n_observations,
                n_users,
                anomalies_count,
                anomaly_alerts_created,
                informational_alerts_created,
            )

            return {
                "detection_id": detection_id,
                "ingestion_id": ingestion_id,
                "status": "COMPLETED",
                "records_processed": job.get("rows_processed", 0),
                "observations_processed": n_observations,
                "users_processed": n_users,
                "anomalies_detected": anomalies_count,
                "alerts_created": alerts_created,
                "anomaly_alerts_created": anomaly_alerts_created,
                "informational_alerts_created": informational_alerts_created,
                "start_time": start_time,
                "completion_time": completion_time,
            }

        except Exception as e:
            logger.error("Detection job %s failed: %s", detection_id, str(e), exc_info=True)
            await detection_job_repository.update_job(
                detection_id,
                {
                    "status": "FAILED",
                    "error": str(e),
                    "completion_time": datetime.now(timezone.utc),
                },
            )
            raise RuntimeError(f"Batch detection failed: {str(e)}")


ingestion_service = IngestionService()
