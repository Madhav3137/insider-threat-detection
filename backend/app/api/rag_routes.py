"""
RAG Knowledge Base REST API endpoints for SentinelAI Phase 14B.
Enforces RBAC: Ingestion and Deletion require ADMIN; Query and Inspection accessible to ADMIN & ANALYST.
"""

import email
from email.message import Message
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.deps import get_current_user, require_roles
from app.db.repositories import rag_repository
from app.models.schemas import (
    RAGDocumentListResponse,
    RAGDocumentMetadata,
    RAGDocumentUploadResponse,
    RAGHealthResponse,
    RAGSearchRequest,
    RAGSearchResponse,
)
from app.services.rag_ingestion_service import rag_ingestion_service
from app.services.rag_retrieval_service import rag_retrieval_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/rag", tags=["RAG Knowledge Base"])


def parse_rag_upload_payload(body: bytes, content_type: str, query_params: Dict[str, Any]) -> Tuple[str, bytes, Dict[str, Any]]:
    """
    Standard-library multipart and raw payload parser (avoids python-multipart dependency).
    Extracts filename, raw bytes, and form metadata (category, source_type, author, tags, force_reindex).
    """
    metadata: Dict[str, Any] = {
        "category": query_params.get("category", "general"),
        "source_type": query_params.get("source_type", "playbook"),
        "author": query_params.get("author", "SOC Team"),
        "tags": [],
        "force_reindex": str(query_params.get("force_reindex", "false")).lower() in ("true", "1"),
        "title": query_params.get("title")
    }

    if "tags" in query_params and query_params["tags"]:
        raw_tags = query_params["tags"]
        if raw_tags.startswith("["):
            try:
                metadata["tags"] = json.loads(raw_tags)
            except Exception:
                metadata["tags"] = [t.strip() for t in raw_tags.split(",") if t.strip()]
        else:
            metadata["tags"] = [t.strip() for t in raw_tags.split(",") if t.strip()]

    content_type_lower = content_type.lower() if content_type else ""

    if "multipart/form-data" in content_type_lower:
        header_bytes = f"Content-Type: {content_type}\r\n\r\n".encode("latin1")
        msg = email.message_from_bytes(header_bytes + body)
        filename: Optional[str] = None
        file_bytes: Optional[bytes] = None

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
                    else:
                        # Check for form fields
                        name_part = None
                        for token in cd.split(";"):
                            token = token.strip()
                            if token.startswith("name="):
                                name_part = token.split("=", 1)[1].strip('"\'')
                        if name_part:
                            val: Any = part.get_payload(decode=True)
                            if isinstance(val, bytes):
                                val_str = val.decode("utf-8", errors="ignore").strip()
                            elif isinstance(val, str):
                                val_str = val.strip()
                            else:
                                val_str = ""
                            if name_part in ("category", "source_type", "author", "title"):
                                metadata[name_part] = val_str
                            elif name_part == "force_reindex":
                                metadata["force_reindex"] = val_str.lower() in ("true", "1")
                            elif name_part == "tags":
                                if val_str.startswith("["):
                                    try:
                                        metadata["tags"] = json.loads(val_str)
                                    except Exception:
                                        metadata["tags"] = [t.strip() for t in val_str.split(",") if t.strip()]
                                else:
                                    metadata["tags"] = [t.strip() for t in val_str.split(",") if t.strip()]

        if not filename or file_bytes is None:
            raise ValueError("No file found in upload payload.")

        return filename, file_bytes, metadata

    # Raw fallback
    filename = str(query_params.get("filename") or "playbook.md")
    return filename, body, metadata


@router.post("/documents", response_model=RAGDocumentUploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    current_user: dict = Depends(require_roles(["ADMIN"]))
):
    """
    Ingest and index a SOC playbook or security policy document.
    Restricted to ADMIN role.
    """
    content_type = request.headers.get("content-type", "")
    query_params = dict(request.query_params)
    body = await request.body()

    if not body or len(body) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty (0 bytes)."
        )

    try:
        filename, file_bytes, meta = parse_rag_upload_payload(body, content_type, query_params)
        if not file_bytes or len(file_bytes) == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Uploaded file '{filename}' contains no readable data."
            )

        result = await rag_ingestion_service.ingest_document(
            content_bytes=file_bytes,
            filename=filename,
            title=meta.get("title"),
            category=meta.get("category", "general"),
            source_type=meta.get("source_type", "playbook"),
            author=meta.get("author", "SOC Team"),
            tags=meta.get("tags", []),
            force_reindex=meta.get("force_reindex", False)
        )
        return result
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to ingest document: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Document ingestion failed: {str(e)}"
        )


@router.get("/documents", response_model=RAGDocumentListResponse)
async def list_documents(
    category: Optional[str] = Query(None, description="Filter by document category"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: dict = Depends(get_current_user)
):
    """
    List indexed knowledge documents. Accessible to authenticated users (ADMIN & ANALYST).
    """
    docs = await rag_repository.list_documents(category=category, skip=skip, limit=limit)
    total = len(docs)
    items = []
    for d in docs:
        items.append(RAGDocumentMetadata(
            document_id=d["document_id"],
            title=d["title"],
            filename=d["filename"],
            category=d.get("category", "GENERAL").upper(),
            source_type=d.get("source_type", "PLAYBOOK").upper(),
            source_name=d.get("source_name", "SentinelAI Project Knowledge Base"),
            version=d.get("version", "1.0"),
            checksum=d.get("checksum", ""),
            chunk_count=d.get("chunk_count", 0),
            language=d.get("language", "en"),
            status=d.get("status", "ACTIVE"),
            created_at=str(d.get("created_at", "")),
            updated_at=str(d.get("updated_at", ""))
        ))
    return {"total": total, "documents": items}


@router.get("/documents/{document_id}")
async def get_document_details(
    document_id: str,
    current_user: dict = Depends(get_current_user)
):
    """
    Retrieve document metadata along with its indexed chunk snippets.
    """
    doc = await rag_repository.get_document_by_id(document_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    chunks = await rag_repository.get_chunks(document_id=document_id, limit=100)
    return {
        "metadata": RAGDocumentMetadata(
            document_id=doc["document_id"],
            title=doc["title"],
            filename=doc["filename"],
            category=doc.get("category", "GENERAL").upper(),
            source_type=doc.get("source_type", "PLAYBOOK").upper(),
            source_name=doc.get("source_name", "SentinelAI Project Knowledge Base"),
            version=doc.get("version", "1.0"),
            checksum=doc.get("checksum", ""),
            chunk_count=doc.get("chunk_count", 0),
            language=doc.get("language", "en"),
            status=doc.get("status", "ACTIVE"),
            created_at=str(doc.get("created_at", "")),
            updated_at=str(doc.get("updated_at", ""))
        ),
        "chunks": chunks
    }


@router.delete("/documents/{document_id}")
async def delete_document(
    document_id: str,
    current_user: dict = Depends(require_roles(["ADMIN"]))
):
    """
    Delete a document and all its indexed chunks. Restricted to ADMIN.
    """
    existing = await rag_repository.get_document_by_id(document_id)
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    res = await rag_repository.delete_document(document_id)
    await rag_retrieval_service.refresh_index()

    return {
        "message": f"Document '{existing.get('title')}' ({document_id}) and its chunks were deleted.",
        "chunks_deleted": res.get("chunks_deleted", 0)
    }


@router.post("/search", response_model=RAGSearchResponse)
async def search_knowledge(
    payload: RAGSearchRequest,
    current_user: dict = Depends(get_current_user)
):
    """
    Execute semantic vector similarity search across security knowledge chunks.
    Accessible to authenticated users (ADMIN & ANALYST).
    """
    results = await rag_retrieval_service.search(
        query=payload.query,
        top_k=payload.top_k,
        category=payload.category,
        source_type=payload.source_type,
        document_id=payload.document_id
    )
    return results


@router.get("/health", response_model=RAGHealthResponse)
async def rag_health(
    current_user: dict = Depends(get_current_user)
):
    """
    Health check and readiness status for the RAG knowledge subsystem.
    """
    status_info = await rag_retrieval_service.get_health_status()
    return status_info
