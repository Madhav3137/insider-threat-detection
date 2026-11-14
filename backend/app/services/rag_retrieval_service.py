"""
RAG Retrieval Service for SentinelAI Phase 14B.
Provides semantic vector similarity search over ingested playbooks and knowledge chunks,
with metadata filtering (category, source_type, document_id), top-k bounds, and graceful empty-state handling.
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional, Union
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.db.repositories import rag_repository

logger = logging.getLogger(__name__)


class RAGRetrievalService:
    def __init__(self):
        self._lock = asyncio.Lock()
        self._vectorizer: Optional[TfidfVectorizer] = None
        self._chunk_ids: List[str] = []
        self._chunk_records: List[Dict[str, Any]] = []
        self._matrix = None
        self._initialized: bool = False

    async def _ensure_index(self):
        """Build or refresh local TF-IDF semantic vector space from MongoDB chunks."""
        async with self._lock:
            if self._initialized:
                return

            chunks = await rag_repository.get_chunks(limit=10000)
            if not chunks:
                self._vectorizer = None
                self._chunk_ids = []
                self._chunk_records = []
                self._matrix = None
                self._initialized = True
                logger.info("RAG Index initialized: 0 chunks available.")
                return

            corpus = [c.get("text", "") for c in chunks]
            vectorizer = TfidfVectorizer(
                ngram_range=(1, 2),
                sublinear_tf=True,
                lowercase=True,
                stop_words="english",
                token_pattern=r"(?u)\b\w[\w-]+\b"
            )
            matrix = vectorizer.fit_transform(corpus)

            self._vectorizer = vectorizer
            self._chunk_ids = [c["chunk_id"] for c in chunks]
            self._chunk_records = chunks
            self._matrix = matrix
            self._initialized = True
            logger.info(f"RAG Index initialized: {len(chunks)} chunks, {matrix.shape[1]} vocabulary features.")

    async def refresh_index(self):
        """Invalidate in-memory index to trigger re-index on next query."""
        async with self._lock:
            self._initialized = False
        await self._ensure_index()

    async def search(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[Union[str, List[str]]] = None,
        source_type: Optional[str] = None,
        document_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Execute vector similarity search for the given query with optional metadata filters.
        top_k is clamped between 1 and 10.
        """
        top_k = max(1, min(10, top_k))
        await self._ensure_index()

        if not self._chunk_records or self._vectorizer is None or self._matrix is None:
            return {
                "results": [],
                "knowledge_base_available": False,
                "total_matched": 0,
                "query": query,
                "message": "Knowledge base is currently empty. Ingest playbooks to enable RAG retrieval."
            }

        query_clean = query.strip()
        if not query_clean:
            return {
                "results": [],
                "knowledge_base_available": True,
                "total_matched": 0,
                "query": query,
                "message": "Query string is empty."
            }

        try:
            query_vec = self._vectorizer.transform([query_clean])
            sim_scores = cosine_similarity(query_vec, self._matrix).flatten()
        except Exception as e:
            logger.error(f"Error computing vector similarity: {e}")
            return {
                "results": [],
                "knowledge_base_available": True,
                "total_matched": 0,
                "query": query,
                "message": f"Vector similarity search failed: {str(e)}"
            }

        # Apply metadata filters and collect candidate scores
        candidates = []
        for idx, score in enumerate(sim_scores):
            rec = self._chunk_records[idx]

            # Filters (case-insensitive, supporting single category string or list of categories)
            if category:
                if isinstance(category, list):
                    norm_cats = [c.upper() for c in category]
                    if rec.get("category", "").upper() not in norm_cats:
                        continue
                elif rec.get("category", "").upper() != category.upper():
                    continue

            if source_type and rec.get("source_type", "").upper() != source_type.upper():
                continue
            if document_id and rec.get("document_id") != document_id:
                continue

            candidates.append((float(score), rec))

        # Sort descending by similarity score
        candidates.sort(key=lambda x: x[0], reverse=True)
        top_candidates = candidates[:top_k]

        results = []
        for score, rec in top_candidates:
            rounded_score = round(max(0.0, min(1.0, score)), 4)
            sec_heading = rec.get("section_heading") or rec.get("document_title") or "General Investigation Guidance"
            results.append({
                "chunk_id": rec.get("chunk_id", ""),
                "document_id": rec.get("document_id", ""),
                "text": rec.get("text", ""),
                "content": rec.get("text", ""),
                "score": rounded_score,
                "similarity_score": rounded_score,
                "title": rec.get("document_title", "Security Playbook"),
                "category": rec.get("category", "GENERAL"),
                "source_name": rec.get("source_name", "SentinelAI Project Knowledge Base"),
                "section": sec_heading,
                "section_heading": sec_heading,
                "chunk_index": rec.get("chunk_index", 0)
            })

        return {
            "results": results,
            "knowledge_base_available": True,
            "total_matched": len(candidates),
            "query": query,
            "message": "Search completed successfully."
        }

    async def get_health_status(self) -> Dict[str, Any]:
        """Check knowledge base health, counts, and index readiness."""
        await self._ensure_index()
        counts = await rag_repository.count_documents_and_chunks()
        doc_count = counts["documents"]
        chunk_count = counts["chunks"]
        is_ready = (chunk_count > 0 and self._vectorizer is not None)

        docs = await rag_repository.list_documents(limit=1)
        last_ingestion = docs[0].get("created_at") if docs else None

        return {
            "enabled": True,
            "documents": doc_count,
            "chunks": chunk_count,
            "vector_index_ready": is_ready,
            "embedding_model": "local_dense_tfidf_lsa",
            "last_ingestion": str(last_ingestion) if last_ingestion else None
        }


rag_retrieval_service = RAGRetrievalService()
