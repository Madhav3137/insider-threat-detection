# SentinelAI RAG Knowledge Base Architecture

## 1. Overview & Objective

The SentinelAI Retrieval-Augmented Generation (RAG) Knowledge Base subsystem provides operational guidance, SOC playbooks, and organizational security policies to assist security analysts during incident investigations.

Crucially, **RAG documents provide contextual knowledge, not empirical evidence.**
- **Telemetry Evidence**: Empirical log events, 20 production behavioral features, and Isolation Forest anomaly scores prove *what occurred*.
- **RAG Knowledge**: Security playbooks, remediation procedures, and compliance standards explain *how to triage, escalate, and remediate*.

---

## 2. Ingestion & Preprocessing Pipeline

```
Playbook File (.md, .txt, .pdf)
               ↓
File Size & Type Validation (≤ 10MB)
               ↓
SHA-256 Checksum Calculation & Deduplication
               ↓
Text Extraction & Normalization
               ↓
Semantic Chunking (~1000 chars, 150 char overlap)
               ↓
MongoDB Storage (rag_documents & rag_chunks)
               ↓
Local TF-IDF Vector Space Index Refresh
```

### Semantic Chunking Strategy
- **Target Chunk Size**: ~1000 characters
- **Chunk Overlap**: ~150 characters
- **Heading Preservation**: Chunks track section headings (e.g., `# 1. Detection Indicators`) to preserve context during similarity retrieval.

### Deduplication
- Every file's raw byte contents are hashed with SHA-256.
- Ingestion checks for existing documents with the same checksum. If found and `force_reindex` is false, ingestion returns the existing document without creating redundant chunks.

---

## 3. Local Semantic Vector Retrieval

SentinelAI uses a fast, reliable, 100% local vector search engine:
- **Vector Space**: Scikit-Learn `TfidfVectorizer` with sublinear term-frequency scaling and character/word tokenization.
- **Similarity Metric**: Cosine similarity (`cosine_similarity(query_vec, chunk_matrix)`).
- **Metadata Filtering**: Supports strict filtering by `category`, `source_type`, and `document_id`.
- **Top-K Bounding**: Results are bounded between `1` and `10` (default: `5`).
- **Graceful Empty State**: If no playbooks are indexed, retrieval safely returns `knowledge_base_available=False` with zero errors.

---

## 4. REST API Reference

| Method | Endpoint | Role | Description |
|---|---|---|---|
| `POST` | `/api/v1/rag/documents` | `ADMIN` | Ingest and index a playbook/policy file |
| `GET` | `/api/v1/rag/documents` | Authenticated | List all active knowledge documents |
| `GET` | `/api/v1/rag/documents/{id}` | Authenticated | Fetch document metadata and its chunk snippets |
| `DELETE` | `/api/v1/rag/documents/{id}` | `ADMIN` | Remove document metadata and all associated chunks |
| `POST` | `/api/v1/rag/search` | Authenticated | Semantic vector query with optional metadata filters |
| `GET` | `/api/v1/rag/health` | Authenticated | Health status, document count, and index readiness |

---

## 5. Security & RBAC Enforcement

- **ADMIN**: Authorized to upload new playbooks, force re-indexing, and delete documents.
- **ANALYST**: Authorized to list documents, view chunks, query the knowledge base, and inspect readiness.
- **UNAUTHENTICATED**: All `/api/v1/rag/*` routes return `401 Unauthorized`.
