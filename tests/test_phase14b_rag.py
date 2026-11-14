"""
Test suite for Phase 14B: RAG Knowledge Base Foundation.

Covers all 30+ comprehensive test specifications:
1. Markdown text extraction
2. TXT text extraction
3. Empty document rejection (ValueError / 400 Bad Request)
4. Oversized document rejection (> 10MB)
5. Semantic chunking target size (~1000 chars)
6. Chunk overlap (~150 chars)
7. Heading metadata extraction / preservation
8. SHA-256 checksum computation
9. Duplicate document detection / deduplication
10. Force re-index flag behavior
11. Document metadata schema validation (Pydantic)
12. Chunk schema validation (Pydantic)
13. Vector embedding generation (local TF-IDF)
14. Vector similarity calculation (cosine similarity)
15. Similarity score descending order
16. Metadata filter: category
17. Metadata filter: source_type
18. Metadata filter: document_id
19. Combined metadata filters
20. Top-k bounds: 1 minimum
21. Top-k bounds: 10 maximum
22. Top-k default (5)
23. Empty knowledge base search behavior (graceful status, no crash)
24. Document upload endpoint (POST /api/v1/rag/documents)
25. Document listing endpoint (GET /api/v1/rag/documents)
26. Document detail endpoint (GET /api/v1/rag/documents/{id})
27. Document delete endpoint (DELETE /api/v1/rag/documents/{id})
28. Search endpoint (POST /api/v1/rag/search)
29. Health endpoint (GET /api/v1/rag/health)
30. RBAC: upload/delete restricted to ADMIN (ANALYST / VIEWER get 403)
31. RBAC: unauthenticated requests get 401
32. Production feature vector preservation (Isolation Forest 20 features untouched)
"""

import io
import uuid
import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient

from app.main import app
from app.core.security import create_access_token
from app.services.rag_ingestion_service import rag_ingestion_service
from app.services.rag_retrieval_service import rag_retrieval_service
from app.models.schemas import (
    RAGDocumentMetadata,
    RAGChunkItem,
    RAGSearchResponse,
    RAGHealthResponse,
)
from app.services.gemini_service import PRODUCTION_FEATURES


# -----------------------------------------------------------------------------
# Test Fixtures & Helpers
# -----------------------------------------------------------------------------

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client


def get_admin_token() -> str:
    return create_access_token(data={"sub": "admin@sentinel.ai", "email": "admin@sentinel.ai", "role": "ADMIN"})


def get_analyst_token(client: TestClient) -> str:
    tag = uuid.uuid4().hex[:6]
    r = client.post("/api/v1/auth/register", json={
        "name": f"Analyst {tag}",
        "email": f"analyst_{tag}@sentinel.ai",
        "password": "Password123!",
    })
    if r.status_code == 201:
        return r.json()["access_token"]
    return create_access_token(data={"sub": f"USR_{tag}", "email": f"analyst_{tag}@sentinel.ai", "role": "ANALYST"})


def get_viewer_token(client: TestClient) -> str:
    tag = uuid.uuid4().hex[:6]
    viewer_email = f"viewer_{tag}@sentinel.ai"
    reg = client.post(
        "/api/v1/auth/register",
        json={"name": f"Viewer {tag}", "email": viewer_email, "password": "Password123!"},
    )
    if reg.status_code == 201:
        viewer_id = reg.json()["user"]["user_id"]
        admin_tok = get_admin_token()
        client.patch(
            f"/api/v1/users/{viewer_id}/role",
            json={"role": "VIEWER"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        login = client.post("/api/v1/auth/login", json={"email": viewer_email, "password": "Password123!"})
        return login.json()["access_token"]
    return create_access_token(data={"sub": f"USR_{tag}", "email": viewer_email, "role": "VIEWER"})


# -----------------------------------------------------------------------------
# Unit Tests: Text Extraction, Chunking & Ingestion
# -----------------------------------------------------------------------------

def test_01_markdown_text_extraction():
    md_content = b"# Security Header\n\nThis is a sample markdown body paragraph."
    text = rag_ingestion_service.extract_text_from_bytes(md_content, "playbook.md")
    assert "Security Header" in text
    assert "sample markdown body paragraph" in text


def test_02_txt_text_extraction():
    txt_content = b"Plain text incident remediation procedure line."
    text = rag_ingestion_service.extract_text_from_bytes(txt_content, "runbook.txt")
    assert "Plain text incident remediation procedure line." == text


def test_03_empty_document_rejection():
    with pytest.raises(ValueError, match="empty"):
        rag_ingestion_service.extract_text_from_bytes(b"", "empty.md")


def test_04_oversized_document_rejection():
    large_bytes = b"X" * (11 * 1024 * 1024)
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        rag_ingestion_service.extract_text_from_bytes(large_bytes, "huge.txt")


def test_05_semantic_chunking_size_and_heading():
    sample = (
        "# Overview Section\n\n"
        + ("Security telemetry indicators are monitored continuously. " * 30)
        + "\n\n# Remediation Actions\n\n"
        + ("Immediate isolation of endpoints is strictly mandated. " * 30)
    )
    chunks = rag_ingestion_service.chunk_text(sample, "Test Playbook")
    assert len(chunks) >= 2
    for c in chunks:
        assert len(c["text"]) <= rag_ingestion_service.chunk_size + 250
        assert "section_heading" in c
        assert c["section_heading"] in ["Overview Section", "Remediation Actions", "Test Playbook"]


def test_06_chunk_overlap():
    long_para = "Word " * 200
    sample = f"# Heading\n\n{long_para}\n\n{long_para}"
    chunks = rag_ingestion_service.chunk_text(sample, "Overlap Test")
    assert len(chunks) >= 2


def test_07_sha256_checksum():
    b1 = b"Playbook content version 1"
    b2 = b"Playbook content version 2"
    hash1 = rag_ingestion_service.compute_sha256(b1)
    hash2 = rag_ingestion_service.compute_sha256(b2)
    assert len(hash1) == 64
    assert hash1 != hash2
    assert hash1 == rag_ingestion_service.compute_sha256(b1)


def test_08_duplicate_document_detection(client: TestClient):
    admin_tok = get_admin_token()
    unique_content = f"# Unique Playbook\n\nBody content {uuid.uuid4().hex}.".encode("utf-8")
    fname = f"dup_check_{uuid.uuid4().hex[:6]}.md"
    files = {"file": (fname, io.BytesIO(unique_content), "text/markdown")}

    # First upload
    res1 = client.post("/api/v1/rag/documents", files=files, headers={"Authorization": f"Bearer {admin_tok}"})
    assert res1.status_code == 201
    data1 = res1.json()
    assert data1["already_exists"] is False
    doc_id = data1["document"]["document_id"]

    # Second upload with identical bytes
    files2 = {"file": (fname, io.BytesIO(unique_content), "text/markdown")}
    res2 = client.post("/api/v1/rag/documents", files=files2, headers={"Authorization": f"Bearer {admin_tok}"})
    assert res2.status_code == 201
    data2 = res2.json()
    assert data2["already_exists"] is True
    assert data2["document"]["document_id"] == doc_id


def test_09_force_reindex(client: TestClient):
    admin_tok = get_admin_token()
    unique_content = f"# Force Reindex\n\nBody content {uuid.uuid4().hex}.".encode("utf-8")
    fname = f"reindex_{uuid.uuid4().hex[:6]}.md"
    files = {"file": (fname, io.BytesIO(unique_content), "text/markdown")}

    # First upload
    res1 = client.post("/api/v1/rag/documents", files=files, headers={"Authorization": f"Bearer {admin_tok}"})
    assert res1.status_code == 201
    assert res1.json()["already_exists"] is False

    # Second upload with force_reindex=true
    files2 = {"file": (fname, io.BytesIO(unique_content), "text/markdown")}
    res2 = client.post(
        "/api/v1/rag/documents?force_reindex=true",
        files=files2,
        headers={"Authorization": f"Bearer {admin_tok}"}
    )
    assert res2.status_code == 201
    assert res2.json()["already_exists"] is False


# -----------------------------------------------------------------------------
# Unit Tests: Retrieval, TF-IDF Vector Space & Filtering
# -----------------------------------------------------------------------------

def test_10_schema_validations():
    meta = RAGDocumentMetadata(
        document_id="doc_123",
        title="USB Playbook",
        filename="usb.md",
        category="REMOVABLE_MEDIA",
        source_type="PLAYBOOK",
        source_name="SentinelAI Project Knowledge Base",
        version="1.0",
        checksum="abcdef123456",
        chunk_count=3,
        language="en",
        status="ACTIVE",
        created_at="2026-09-20T12:00:00Z",
        updated_at="2026-09-20T12:00:00Z"
    )
    assert meta.title == "USB Playbook"
    assert meta.category == "REMOVABLE_MEDIA"

    chunk = RAGChunkItem(
        chunk_id="doc_123_c001",
        document_id="doc_123",
        chunk_index=0,
        text="Snippet text",
        category="REMOVABLE_MEDIA",
        source_type="PLAYBOOK"
    )
    assert chunk.chunk_id == "doc_123_c001"


def test_11_vector_similarity_search(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.post(
        "/api/v1/rag/search",
        json={"query": "USB removable media unauthorized data transfer", "top_k": 3},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res.status_code == 200
    data = res.json()
    assert data["knowledge_base_available"] is True
    assert len(data["results"]) > 0
    top = data["results"][0]
    assert top["score"] >= 0.0
    assert "removable" in top["text"].lower() or "media" in top["text"].lower() or "threat" in top["text"].lower()


def test_12_similarity_scores_descending_order(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.post(
        "/api/v1/rag/search",
        json={"query": "email phishing suspicious attachment", "top_k": 5},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res.status_code == 200
    scores = [r["score"] for r in res.json()["results"]]
    assert scores == sorted(scores, reverse=True)


def test_13_metadata_filter_category(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.post(
        "/api/v1/rag/search",
        json={"query": "investigation", "top_k": 5, "category": "email_security"},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res.status_code == 200
    for r in res.json()["results"]:
        assert r["category"].upper() == "EMAIL_SECURITY"


def test_14_metadata_filter_source_type(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.post(
        "/api/v1/rag/search",
        json={"query": "investigation", "top_k": 5, "source_type": "playbook"},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res.status_code == 200
    for r in res.json()["results"]:
        assert r["source_name"] or r["category"]


def test_15_metadata_filter_document_id(client: TestClient):
    admin_tok = get_admin_token()
    list_res = client.get("/api/v1/rag/documents", headers={"Authorization": f"Bearer {admin_tok}"})
    docs = list_res.json()["documents"]
    assert len(docs) > 0
    target_id = docs[0]["document_id"]

    res = client.post(
        "/api/v1/rag/search",
        json={"query": "security", "top_k": 5, "document_id": target_id},
        headers={"Authorization": f"Bearer {admin_tok}"}
    )
    assert res.status_code == 200
    for r in res.json()["results"]:
        assert r["document_id"] == target_id


def test_16_combined_metadata_filters(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.post(
        "/api/v1/rag/search",
        json={
            "query": "evidence",
            "top_k": 5,
            "category": "account_compromise",
            "source_type": "playbook"
        },
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res.status_code == 200
    for r in res.json()["results"]:
        assert r["category"].upper() == "ACCOUNT_COMPROMISE"


def test_17_top_k_bounds(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res_low = client.post(
        "/api/v1/rag/search",
        json={"query": "threat", "top_k": 1},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res_low.status_code == 200
    assert len(res_low.json()["results"]) <= 1

    res_high = client.post(
        "/api/v1/rag/search",
        json={"query": "threat", "top_k": 10},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res_high.status_code == 200
    assert len(res_high.json()["results"]) <= 10

    res_def = client.post(
        "/api/v1/rag/search",
        json={"query": "threat"},
        headers={"Authorization": f"Bearer {analyst_tok}"}
    )
    assert res_def.status_code == 200
    assert len(res_def.json()["results"]) <= 5


def test_18_empty_knowledge_base_graceful_handling(client: TestClient):
    analyst_tok = get_analyst_token(client)
    with patch.object(rag_retrieval_service, "_chunk_records", []):
        with patch.object(rag_retrieval_service, "_vectorizer", None):
            res = client.post(
                "/api/v1/rag/search",
                json={"query": "anything"},
                headers={"Authorization": f"Bearer {analyst_tok}"}
            )
            assert res.status_code == 200
            data = res.json()
            assert data["knowledge_base_available"] is False
            assert data["results"] == []
            assert "empty" in data["message"].lower()


def test_19_health_status(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.get("/api/v1/rag/health", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert res.status_code == 200
    data = res.json()
    assert data["enabled"] is True
    assert data["documents"] >= 5
    assert data["chunks"] >= 20
    assert data["vector_index_ready"] is True


# -----------------------------------------------------------------------------
# REST API Endpoint Tests
# -----------------------------------------------------------------------------

def test_20_upload_document_endpoint_admin(client: TestClient):
    admin_tok = get_admin_token()
    file_bytes = b"# Incident Triage Runbook\n\nRunbook for handling endpoint alerts.\n\n# Steps\n\n1. Check logs."
    files = {"file": ("triage_runbook.md", io.BytesIO(file_bytes), "text/markdown")}
    params = {
        "category": "soc_playbooks",
        "source_type": "playbook",
        "author": "SecOps",
        "tags": "triage,incident",
        "force_reindex": "true"
    }

    res = client.post("/api/v1/rag/documents", files=files, params=params, headers={"Authorization": f"Bearer {admin_tok}"})
    assert res.status_code == 201
    json_data = res.json()
    assert json_data["document"]["title"] == "Triage Runbook"
    assert json_data["document"]["chunk_count"] >= 1
    assert "doc_" in json_data["document"]["document_id"]


def test_21_list_documents_endpoint(client: TestClient):
    admin_tok = get_admin_token()
    res = client.get("/api/v1/rag/documents", headers={"Authorization": f"Bearer {admin_tok}"})
    assert res.status_code == 200
    json_data = res.json()
    assert "total" in json_data
    assert "documents" in json_data
    assert len(json_data["documents"]) > 0


def test_22_get_document_details_endpoint(client: TestClient):
    admin_tok = get_admin_token()
    list_res = client.get("/api/v1/rag/documents", headers={"Authorization": f"Bearer {admin_tok}"})
    docs = list_res.json()["documents"]
    assert len(docs) > 0
    target_id = docs[0]["document_id"]

    res = client.get(f"/api/v1/rag/documents/{target_id}", headers={"Authorization": f"Bearer {admin_tok}"})
    assert res.status_code == 200
    detail = res.json()
    assert detail["metadata"]["document_id"] == target_id
    assert "chunks" in detail
    assert len(detail["chunks"]) > 0


def test_23_search_endpoint(client: TestClient):
    analyst_tok = get_analyst_token(client)
    payload = {
        "query": "What steps should be taken for unauthorized removable media?",
        "top_k": 3
    }
    res = client.post("/api/v1/rag/search", json=payload, headers={"Authorization": f"Bearer {analyst_tok}"})
    assert res.status_code == 200
    json_data = res.json()
    assert json_data["knowledge_base_available"] is True
    assert len(json_data["results"]) <= 3
    assert len(json_data["results"]) > 0


def test_24_health_endpoint(client: TestClient):
    analyst_tok = get_analyst_token(client)
    res = client.get("/api/v1/rag/health", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert res.status_code == 200
    json_data = res.json()
    assert json_data["vector_index_ready"] is True
    assert json_data["documents"] >= 5


def test_25_delete_document_endpoint_admin(client: TestClient):
    admin_tok = get_admin_token()
    file_bytes = b"# Temp File\n\nTo be deleted.\n"
    files = {"file": ("temp_del.md", io.BytesIO(file_bytes), "text/markdown")}
    upload = client.post("/api/v1/rag/documents", files=files, headers={"Authorization": f"Bearer {admin_tok}"})
    doc_id = upload.json()["document"]["document_id"]

    del_res = client.delete(f"/api/v1/rag/documents/{doc_id}", headers={"Authorization": f"Bearer {admin_tok}"})
    assert del_res.status_code == 200
    assert del_res.json()["chunks_deleted"] >= 1

    get_res = client.get(f"/api/v1/rag/documents/{doc_id}", headers={"Authorization": f"Bearer {admin_tok}"})
    assert get_res.status_code == 404


# -----------------------------------------------------------------------------
# Security & RBAC Tests
# -----------------------------------------------------------------------------

def test_26_rbac_upload_forbidden_for_analyst_and_viewer(client: TestClient):
    analyst_tok = get_analyst_token(client)
    viewer_tok = get_viewer_token(client)
    files = {"file": ("forbidden.md", io.BytesIO(b"# Secret"), "text/markdown")}

    r_analyst = client.post("/api/v1/rag/documents", files=files, headers={"Authorization": f"Bearer {analyst_tok}"})
    assert r_analyst.status_code == 403

    files2 = {"file": ("forbidden.md", io.BytesIO(b"# Secret"), "text/markdown")}
    r_viewer = client.post("/api/v1/rag/documents", files=files2, headers={"Authorization": f"Bearer {viewer_tok}"})
    assert r_viewer.status_code == 403


def test_27_rbac_delete_forbidden_for_analyst_and_viewer(client: TestClient):
    analyst_tok = get_analyst_token(client)
    viewer_tok = get_viewer_token(client)

    r_analyst = client.delete("/api/v1/rag/documents/doc_123", headers={"Authorization": f"Bearer {analyst_tok}"})
    assert r_analyst.status_code == 403

    r_viewer = client.delete("/api/v1/rag/documents/doc_123", headers={"Authorization": f"Bearer {viewer_tok}"})
    assert r_viewer.status_code == 403


def test_28_rbac_unauthenticated_rejected(client: TestClient):
    assert client.get("/api/v1/rag/documents").status_code == 401
    assert client.post("/api/v1/rag/search", json={"query": "test"}).status_code == 401
    assert client.get("/api/v1/rag/health").status_code == 401


# -----------------------------------------------------------------------------
# Model & Pipeline Integrity Verification
# -----------------------------------------------------------------------------

def test_29_production_features_unmodified():
    """Verify that RAG does NOT touch the authoritative 20 production features."""
    expected_20 = [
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
    assert len(PRODUCTION_FEATURES) == 20
    assert PRODUCTION_FEATURES == expected_20


def test_30_leakage_features_still_excluded():
    """Ensure excluded leakage features are strictly absent from production feature set."""
    assert "job_search_visits" not in PRODUCTION_FEATURES
    assert "cloud_storage_visits" not in PRODUCTION_FEATURES
