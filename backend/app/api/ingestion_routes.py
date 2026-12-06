"""CERT Telemetry Data Ingestion and Threat Detection API Routes.

Exposes REST endpoints for uploading real CERT CSV telemetry, inspecting
ingestion job queues, triggering batch Isolation Forest detection jobs,
and monitoring anomaly generation progress.
Protected by Role-Based Access Control (RBAC):
- ADMIN: upload, process, view
- ANALYST: upload, process, view
- VIEWER: view only (upload/process denied with 403)
"""

import email
from email.message import Message
import logging
from typing import Any, List, Optional, Tuple
from fastapi import APIRouter, HTTPException, status, Depends, Request

from app.models.schemas import (
    IngestionJobSchema,
    IngestionUploadResponse,
    IngestionJobListResponse,
    DetectionJobSchema,
    DetectionJobResponse,
)
from app.services.ingestion_service import ingestion_service, PayloadTooLargeError
from app.services.storage_service import StorageServiceError
from app.api.deps import get_current_user, require_roles
from app.db.repositories import DatabaseNotAvailableException

logger = logging.getLogger("insider_threat.ingestion_routes")

router = APIRouter(prefix="/ingestion", tags=["Data Ingestion & Batch Detection"])


def parse_upload_payload(body: bytes, content_type: str, query_filename: Optional[str] = None) -> Tuple[str, bytes, Optional[str]]:
    """Extracts filename, file contents, and optional file_type from multipart or raw upload payloads."""
    content_type_lower = content_type.lower() if content_type else ""

    if "multipart/form-data" in content_type_lower:
        # Standard library MIME multipart parser
        header_bytes = f"Content-Type: {content_type}\r\n\r\n".encode("latin1")
        msg = email.message_from_bytes(header_bytes + body)
        filename: Optional[str] = None
        file_bytes: Optional[bytes] = None
        file_type: Optional[str] = None

        if msg.is_multipart():
            parts = msg.get_payload()
            if isinstance(parts, list):
                for part in parts:
                    if not isinstance(part, Message):
                        continue
                    cd = str(part.get("Content-Disposition", ""))
                    fn = part.get_filename()
                    if fn:
                        filename = fn
                        payload: Any = part.get_payload(decode=True)
                        if isinstance(payload, bytes):
                            file_bytes = payload
                        elif isinstance(payload, str):
                            file_bytes = payload.encode("utf-8")
                        else:
                            file_bytes = b""
                    elif 'name="file_type"' in cd or "name='file_type'" in cd:
                        raw_val: Any = part.get_payload(decode=True)
                        if isinstance(raw_val, bytes):
                            file_type = raw_val.decode("utf-8", errors="ignore").strip()
                        elif isinstance(raw_val, str):
                            file_type = raw_val.strip()

        if not filename or file_bytes is None:
            raise ValueError("No file found in multipart upload payload.")

        return filename, file_bytes, file_type

    # Raw CSV or Octet-stream fallback
    filename = query_filename or "telemetry.csv"
    return filename, body, None


@router.post("/upload", response_model=IngestionUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_cert_telemetry(
    request: Request,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Uploads and validates a CERT telemetry CSV file.

    Performs upload size enforcement, filename security sanitization, CSV schema checks,
    and registers a queued/completed IngestionJob.
    Note: Buffers the request payload up to INGESTION_MAX_FILE_SIZE_MB before parsing.
    Allowed Roles: ADMIN, ANALYST. VIEWER receives 403.
    """
    max_mb, max_bytes = ingestion_service.get_max_upload_limits()

    try:
        content_length_hdr = request.headers.get("content-length")
        if content_length_hdr is not None:
            try:
                if int(content_length_hdr) > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded file exceeds maximum allowed size of {max_mb} MB.",
                    )
            except ValueError:
                pass

        content_type = request.headers.get("content-type", "")
        query_filename = request.query_params.get("filename")
        body = await request.body()

        if len(body) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {max_mb} MB.",
            )

        if not body or len(body) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file is empty (0 bytes).",
            )

        filename, file_bytes, file_type = parse_upload_payload(
            body=body,
            content_type=content_type,
            query_filename=query_filename,
        )

        if len(file_bytes) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {max_mb} MB.",
            )

        if not file_bytes or len(file_bytes) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file contains no data.",
            )

        user_id = current_user.get("user_id", "ANALYST")
        job = await ingestion_service.create_ingestion_job(
            file_bytes=file_bytes,
            original_filename=filename,
            user_id=user_id,
            explicit_file_type=file_type,
        )

        return IngestionUploadResponse(
            success=True,
            message=f"Successfully ingested and validated '{job['filename']}' ({job['rows_processed']} rows).",
            job=IngestionJobSchema(**job),
        )

    except PayloadTooLargeError as e:
        raise HTTPException(
            status_code=413,
            detail=str(e),
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e),
        )
    except StorageServiceError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Persistent object storage is currently unavailable. Please try again later.",
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Ingestion job could not be saved.",
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Failed to process upload: %s", str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error processing upload.",
        )


@router.get("/jobs", response_model=IngestionJobListResponse)
async def list_ingestion_jobs(
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Retrieves list of recent telemetry ingestion jobs.
    
    Allowed Roles: ADMIN, ANALYST, VIEWER.
    """
    try:
        limit = max(1, min(limit, 100))
        jobs = await ingestion_service.get_ingestion_jobs(limit=limit)
        schemas = [IngestionJobSchema(**j) for j in jobs]
        return IngestionJobListResponse(jobs=schemas, total=len(schemas))
    except StorageServiceError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Persistent object storage is currently unavailable. Please try again later.",
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/jobs/{ingestion_id}", response_model=IngestionJobSchema)
async def get_ingestion_job_details(
    ingestion_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Retrieves single ingestion job metadata and status.
    
    Allowed Roles: ADMIN, ANALYST, VIEWER.
    """
    try:
        job = await ingestion_service.get_ingestion_job_by_id(ingestion_id)
        if not job:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Ingestion job '{ingestion_id}' not found.",
            )
        return IngestionJobSchema(**job)
    except StorageServiceError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Persistent object storage is currently unavailable. Please try again later.",
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.post("/{ingestion_id}/process", response_model=DetectionJobResponse)
async def process_batch_threat_detection(
    ingestion_id: str,
    current_user: dict = Depends(require_roles(["ADMIN", "ANALYST"])),
):
    """Triggers batch threat detection on an ingested CERT telemetry file.
    
    Runs existing production feature extraction (20 features), inference through
    trained Isolation Forest & Scaler, and creates deduplicated alerts with source='CERT_INGESTION'.
    Allowed Roles: ADMIN, ANALYST. VIEWER receives 403.
    """
    try:
        res = await ingestion_service.process_batch_threat_detection(ingestion_id)
        det_job = await ingestion_service.get_detection_job_by_id(res["detection_id"])
        if not det_job:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Detection job metadata could not be retrieved.",
            )

        return DetectionJobResponse(
            success=True,
            message=(
                f"Batch detection finished: {res['anomalies_detected']} model anomalies and "
                f"{res.get('informational_alerts_created', 0)} informational observation(s) across "
                f"{res['observations_processed']} user-days."
            ),
            job=DetectionJobSchema(**det_job),
            alerts_created=res.get("alerts_created", 0),
            anomaly_alerts_created=res.get("anomaly_alerts_created", 0),
            informational_alerts_created=res.get("informational_alerts_created", 0),
        )

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )
    except FileNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(e),
        )
    except StorageServiceError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Persistent object storage is currently unavailable. Please try again later.",
        )
    except RuntimeError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(e),
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )
    except Exception as e:
        logger.error("Detection execution failed: %s", str(e), exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Detection execution failed: {str(e)}",
        )


@router.get("/detection/jobs", response_model=List[DetectionJobSchema])
async def list_detection_jobs(
    ingestion_id: Optional[str] = None,
    limit: int = 50,
    current_user: dict = Depends(get_current_user),
):
    """Lists recent batch detection jobs.
    
    Allowed Roles: ADMIN, ANALYST, VIEWER.
    """
    try:
        limit = max(1, min(limit, 100))
        jobs = await ingestion_service.get_detection_jobs(ingestion_id=ingestion_id, limit=limit)
        return [DetectionJobSchema(**j) for j in jobs]
    except StorageServiceError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Persistent object storage is currently unavailable. Please try again later.",
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )


@router.get("/detection/jobs/{detection_id}", response_model=DetectionJobSchema)
async def get_detection_job_details(
    detection_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Retrieves single detection job details by ID.
    
    Allowed Roles: ADMIN, ANALYST, VIEWER.
    """
    try:
        job = await ingestion_service.get_detection_job_by_id(detection_id)
        if not job:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection job '{detection_id}' not found.",
            )
        return DetectionJobSchema(**job)
    except StorageServiceError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Persistent object storage is currently unavailable. Please try again later.",
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable.",
        )
