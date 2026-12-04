"""
RAG Ingestion Service for SentinelAI Phase 14B.
Handles document validation, text extraction, semantic chunking, deduplication,
and indexing into MongoDB and local vector storage.
"""

import hashlib
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.db.repositories import rag_repository

logger = logging.getLogger(__name__)


class RAGIngestionService:
    def __init__(self):
        self.chunk_size = settings.RAG_CHUNK_SIZE
        self.chunk_overlap = settings.RAG_CHUNK_OVERLAP
        self.max_file_size_bytes = settings.RAG_MAX_DOCUMENT_SIZE_MB * 1024 * 1024
        self.supported_extensions = {".md", ".txt", ".pdf"}

    def compute_sha256(self, content_bytes: bytes) -> str:
        """Compute SHA-256 checksum of raw file bytes for deduplication."""
        hasher = hashlib.sha256()
        hasher.update(content_bytes)
        return hasher.hexdigest()

    def extract_text_from_bytes(self, content_bytes: bytes, filename: str) -> str:
        """Extract UTF-8 text from Markdown, TXT, or PDF bytes defensively."""
        ext = Path(filename).suffix.lower()
        if ext not in self.supported_extensions:
            raise ValueError(f"Unsupported file format '{ext}'. Supported: {', '.join(sorted(self.supported_extensions))}")

        if len(content_bytes) == 0:
            raise ValueError(f"Document '{filename}' is empty (0 bytes).")

        if len(content_bytes) > self.max_file_size_bytes:
            raise ValueError(f"Document '{filename}' exceeds maximum allowed size of {settings.RAG_MAX_DOCUMENT_SIZE_MB}MB.")

        if ext in {".md", ".txt"}:
            try:
                text = content_bytes.decode("utf-8")
            except UnicodeDecodeError:
                text = content_bytes.decode("latin-1", errors="replace")
            return text.strip()

        if ext == ".pdf":
            try:
                import io
                import pypdf
                reader = pypdf.PdfReader(io.BytesIO(content_bytes))
                extracted_pages = []
                for i, page in enumerate(reader.pages):
                    page_text = page.extract_text() or ""
                    if page_text.strip():
                        extracted_pages.append(page_text.strip())
                full_text = "\n\n".join(extracted_pages).strip()
                if not full_text:
                    raise ValueError(f"No readable text could be extracted from PDF '{filename}'.")
                return full_text
            except ImportError:
                raise ValueError("PDF parsing library (pypdf) is not installed. Please upload .md or .txt files.")
            except Exception as e:
                raise ValueError(f"Failed to extract text from PDF '{filename}': {str(e)}")

        raise ValueError(f"Unhandled file extension '{ext}'")

    def chunk_text(self, text: str, document_title: str) -> List[Dict[str, Any]]:
        """
        Split text into overlapping semantic chunks (~1000 chars, ~150 chars overlap)
        respecting markdown headings and paragraph boundaries where possible.
        """
        if not text or not text.strip():
            return []

        raw_lines = text.splitlines()
        blocks = []
        current_block = []

        for line in raw_lines:
            stripped = line.strip()
            if re.match(r'^#{1,4}\s+', stripped):
                if current_block:
                    blocks.append("\n".join(current_block).strip())
                    current_block = []
                blocks.append(stripped)
            elif not stripped:
                if current_block:
                    blocks.append("\n".join(current_block).strip())
                    current_block = []
            else:
                current_block.append(line)
        if current_block:
            blocks.append("\n".join(current_block).strip())

        blocks = [b for b in blocks if b]

        chunks: List[Dict[str, Any]] = []
        current_chunk = ""
        current_heading = document_title

        for b in blocks:
            heading_match = re.match(r'^(#{1,4})\s+(.+)$', b)
            if heading_match:
                current_heading = heading_match.group(2).strip()

            if len(b) > self.chunk_size:
                if current_chunk:
                    chunks.append({
                        "text": current_chunk.strip(),
                        "section_heading": current_heading
                    })
                    overlap_seed = current_chunk[-self.chunk_overlap:] if len(current_chunk) > self.chunk_overlap else current_chunk
                else:
                    overlap_seed = ""

                step = self.chunk_size - self.chunk_overlap
                start = 0
                while start < len(b):
                    end = min(len(b), start + self.chunk_size)
                    slice_content = b[start:end].strip()
                    if slice_content:
                        if start == 0 and overlap_seed:
                            slice_content = (overlap_seed + "\n\n" + slice_content)[:self.chunk_size + 100].strip()
                        chunks.append({
                            "text": slice_content,
                            "section_heading": current_heading
                        })
                    start += step
                current_chunk = ""
            elif len(current_chunk) + len(b) + 2 <= self.chunk_size:
                if current_chunk:
                    current_chunk += "\n\n" + b
                else:
                    current_chunk = b
            else:
                chunks.append({
                    "text": current_chunk.strip(),
                    "section_heading": current_heading
                })
                overlap = current_chunk[-self.chunk_overlap:] if len(current_chunk) > self.chunk_overlap else current_chunk
                current_chunk = (overlap + "\n\n" + b).strip()

        if current_chunk.strip():
            chunks.append({
                "text": current_chunk.strip(),
                "section_heading": current_heading
            })

        return chunks

    async def ingest_document(
        self,
        content_bytes: bytes,
        filename: str,
        title: Optional[str] = None,
        category: str = "general",
        source_type: str = "playbook",
        author: str = "SOC Team",
        tags: Optional[List[str]] = None,
        version: str = "1.0",
        force_reindex: bool = False
    ) -> Dict[str, Any]:
        """
        Ingest and index a document into SentinelAI's RAG knowledge store.
        Returns document metadata and chunk stats.
        """
        checksum = self.compute_sha256(content_bytes)

        # Check deduplication
        existing = await rag_repository.get_document_by_checksum(checksum)
        if existing and not force_reindex:
            logger.info(f"Document with checksum {checksum[:12]} already exists as ID {existing.get('document_id')}")
            created_str = existing.get("created_at")
            if isinstance(created_str, datetime):
                created_str = created_str.isoformat()
            updated_str = existing.get("updated_at", created_str)
            if isinstance(updated_str, datetime):
                updated_str = updated_str.isoformat()

            existing_meta = {
                "document_id": existing.get("document_id"),
                "title": existing.get("title"),
                "filename": existing.get("filename"),
                "category": existing.get("category", "GENERAL").upper(),
                "source_type": existing.get("source_type", "PLAYBOOK").upper(),
                "source_name": existing.get("source_name", "SentinelAI Project Knowledge Base"),
                "version": existing.get("version", "1.0"),
                "checksum": checksum,
                "chunk_count": existing.get("chunk_count", 0),
                "language": "en",
                "status": existing.get("status", "ACTIVE"),
                "created_at": str(created_str or datetime.now(timezone.utc).isoformat()),
                "updated_at": str(updated_str or datetime.now(timezone.utc).isoformat())
            }
            return {
                "document": existing_meta,
                "already_exists": True,
                "message": "Document already ingested with identical content hash."
            }

        # Extract text
        text = self.extract_text_from_bytes(content_bytes, filename)
        doc_title = title.strip() if title and title.strip() else Path(filename).stem.replace("_", " ").title()

        # Chunk text
        chunk_data = self.chunk_text(text, doc_title)
        if not chunk_data:
            raise ValueError(f"Document '{filename}' contains no extractable chunks.")

        document_id = f"doc_{uuid.uuid4().hex[:12]}"
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        # Construct chunks
        db_chunks = []
        for idx, item in enumerate(chunk_data):
            chunk_id = f"{document_id}_c{idx+1:03d}"
            c_text = item["text"]
            db_chunks.append({
                "chunk_id": chunk_id,
                "document_id": document_id,
                "document_title": doc_title,
                "chunk_index": idx,
                "text": c_text,
                "category": category.upper(),
                "source_type": source_type.upper(),
                "section_heading": item.get("section_heading", doc_title),
                "metadata": {
                    "token_count_est": max(1, len(c_text) // 4),
                    "author": author,
                    "tags": tags or []
                },
                "created_at": now_iso
            })

        # Save document metadata
        doc_record = {
            "document_id": document_id,
            "title": doc_title,
            "filename": filename,
            "category": category.upper(),
            "source_type": source_type.upper(),
            "source_name": "SentinelAI Project Knowledge Base",
            "author": author,
            "tags": tags or [],
            "version": version,
            "checksum": checksum,
            "file_size_bytes": len(content_bytes),
            "chunk_count": len(db_chunks),
            "language": "en",
            "status": "ACTIVE",
            "created_at": now_iso,
            "updated_at": now_iso
        }

        # If force_reindex and previous existed, delete old first
        existing_doc_id = existing.get("document_id") if existing else None
        if existing and force_reindex and existing_doc_id:
            await rag_repository.delete_document(str(existing_doc_id))

        await rag_repository.save_document(doc_record)
        await rag_repository.save_chunks(db_chunks)

        logger.info(f"Ingested document {document_id} ('{doc_title}') with {len(db_chunks)} chunks.")

        # Invalidate/refresh local retrieval cache
        from app.services.rag_retrieval_service import rag_retrieval_service
        await rag_retrieval_service.refresh_index()

        meta_out = {
            "document_id": document_id,
            "title": doc_title,
            "filename": filename,
            "category": category.upper(),
            "source_type": source_type.upper(),
            "source_name": "SentinelAI Project Knowledge Base",
            "version": version,
            "checksum": checksum,
            "chunk_count": len(db_chunks),
            "language": "en",
            "status": "ACTIVE",
            "created_at": now_iso,
            "updated_at": now_iso
        }

        return {
            "document": meta_out,
            "already_exists": False,
            "message": "Document successfully ingested and indexed."
        }

    async def ingest_file_path(
        self,
        filepath: str,
        category: str = "general",
        source_type: str = "playbook",
        author: str = "SOC Team",
        tags: Optional[List[str]] = None,
        force_reindex: bool = False
    ) -> Dict[str, Any]:
        """Ingest a file from disk path."""
        p = Path(filepath)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {filepath}")

        with open(p, "rb") as f:
            content_bytes = f.read()

        return await self.ingest_document(
            content_bytes=content_bytes,
            filename=p.name,
            title=p.stem.replace("_", " ").title(),
            category=category,
            source_type=source_type,
            author=author,
            tags=tags,
            force_reindex=force_reindex
        )


rag_ingestion_service = RAGIngestionService()
