"""Pytest session isolation and deterministic test database seeding.

Redirects all test runs to a dedicated ``insider_threat_test`` database so
automated tests never pollute or alter the developer's local ``insider_threat``
MongoDB database.
"""

import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import pymongo
import pytest

BASE_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = BASE_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TEST_DB_NAME = "insider_threat_test"


def pytest_configure(config):
    """Force isolated test database and disable external email OTP gating before app initialization."""
    os.environ["MONGODB_DATABASE"] = TEST_DB_NAME
    os.environ["DATABASE_NAME"] = TEST_DB_NAME
    os.environ["EMAIL_VERIFICATION_ENABLED"] = "false"

    from app.core.config import settings

    settings.MONGODB_DATABASE = TEST_DB_NAME
    settings.DATABASE_NAME = TEST_DB_NAME
    settings.EMAIL_VERIFICATION_ENABLED = False
    assert settings.MONGODB_DATABASE == TEST_DB_NAME


def _seed_test_database() -> None:
    """Drops and seeds minimal baseline records inside ``insider_threat_test``.

    Single-worker sequential pytest execution is assumed; fails immediately if
    MongoDB is unreachable so test setup errors are never silently masked.
    """
    from app.core.config import settings
    from app.core.security import hash_password

    client = None
    try:
        client = pymongo.MongoClient(settings.MONGODB_URI, serverSelectionTimeoutMS=2000)
        client.admin.command("ping")
    except Exception as exc:
        if client is not None:
            client.close()
        raise RuntimeError(
            f"Test database setup failed: MongoDB must be running and reachable at "
            f"'{settings.MONGODB_URI}' (isolated test DB: '{TEST_DB_NAME}'). "
            f"Start MongoDB (e.g., `brew services start mongodb-community`) and retry. "
            f"Original error: {exc}"
        ) from exc

    try:
        client.drop_database(TEST_DB_NAME)
        db = client[TEST_DB_NAME]

        # Seed default test admin referenced by existing integration test tokens
        db["users"].insert_one({
            "user_id": "USR_1A59625E",
            "name": "Security Administrator",
            "email": "admin@sentinel.ai",
            "password_hash": hash_password("TestAdmin123!"),
            "role": "ADMIN",
            "is_active": True,
        })

        # Seed minimal CERT user-day alerts for Phase 12 analytics & Phase 6 tests
        csv_path = BASE_DIR / "reports" / "top_anomalies.csv"
        if csv_path.exists():
            df = pd.read_csv(csv_path).head(15)
            feature_cols = [
                "login_count", "unique_login_computers", "after_hours_login_count",
                "weekend_login_count", "usb_connect_count", "usb_disconnect_count",
                "unique_devices", "files_copied", "unique_files", "unique_file_types",
                "emails_sent", "external_email_count", "total_attachment_count",
                "emails_with_attachments", "after_hours_email_count", "large_email_count",
                "web_request_count", "unique_domains", "after_hours_web_count", "total_events",
            ]
            docs = []
            for idx, row in df.iterrows():
                score = float(row["anomaly_score"])
                severity = "CRITICAL" if score >= 80 else ("HIGH" if score >= 65 else ("MEDIUM" if score >= 50 else "LOW"))
                features = {c: float(row[c]) for c in feature_cols if c in row}
                docs.append({
                    "user_id": str(row["user_id"]).strip(),
                    "date": str(row["date"]).strip(),
                    "anomaly_score": round(score, 2),
                    "severity": severity,
                    "is_anomaly": True,
                    "model_version": "v1.0-primary-20feat",
                    "status": "OPEN",
                    "features": features,
                    "behavioral_deviations": [],
                    "source": "CERT_INGESTION",
                    "is_simulated": False,
                    "user_type": "CERT",
                    "detection_id": f"DET_SEED_{idx:04d}",
                    "ingestion_id": "ING_SEED_TOP_ANOMALIES",
                })
            if docs:
                db["anomaly_alerts"].insert_many(docs)

        # Seed baseline RAG knowledge playbooks from settings.RAG_KNOWLEDGE_DIR
        knowledge_root = Path(settings.RAG_KNOWLEDGE_DIR)
        if knowledge_root.exists():
            from app.services.rag_ingestion_service import rag_ingestion_service

            category_map = {
                "insider_threat": "insider_threat",
                "removable_media": "removable_media",
                "email_security": "email_security",
                "account_compromise": "account_compromise",
                "incident_response": "incident_response",
                "data_exfiltration": "data_exfiltration",
                "web_activity": "web_activity",
                "soc_playbooks": "soc_playbooks",
                "policies": "policies",
            }
            files_found = sorted(
                list(knowledge_root.rglob("*.md")) + list(knowledge_root.rglob("*.txt"))
            )
            now_iso = datetime.now(timezone.utc).isoformat()
            rag_docs = []
            rag_chunks = []
            for file_path in files_found:
                parent_dir = file_path.parent.name.lower()
                category = category_map.get(parent_dir, "general")
                if "policy" in file_path.name.lower() or "policies" in parent_dir:
                    source_type = "policy"
                elif "investigation" in file_path.name.lower() or "playbook" in file_path.name.lower():
                    source_type = "playbook"
                else:
                    source_type = "reference"

                content_bytes = file_path.read_bytes()
                checksum = rag_ingestion_service.compute_sha256(content_bytes)
                text = rag_ingestion_service.extract_text_from_bytes(content_bytes, file_path.name)
                doc_title = file_path.stem.replace("_", " ").title()
                chunk_data = rag_ingestion_service.chunk_text(text, doc_title)
                if not chunk_data:
                    continue

                document_id = f"doc_{uuid.uuid5(uuid.NAMESPACE_DNS, file_path.name).hex[:12]}"
                tags = [category, source_type]
                for idx, item in enumerate(chunk_data):
                    c_text = item["text"]
                    rag_chunks.append({
                        "chunk_id": f"{document_id}_c{idx+1:03d}",
                        "document_id": document_id,
                        "document_title": doc_title,
                        "chunk_index": idx,
                        "text": c_text,
                        "category": category.upper(),
                        "source_type": source_type.upper(),
                        "section_heading": item.get("section_heading", doc_title),
                        "metadata": {
                            "token_count_est": max(1, len(c_text) // 4),
                            "author": "SentinelAI Security Engineering",
                            "tags": tags,
                        },
                        "created_at": now_iso,
                    })

                rag_docs.append({
                    "document_id": document_id,
                    "title": doc_title,
                    "filename": file_path.name,
                    "category": category.upper(),
                    "source_type": source_type.upper(),
                    "source_name": "SentinelAI Project Knowledge Base",
                    "author": "SentinelAI Security Engineering",
                    "tags": tags,
                    "version": "1.0",
                    "checksum": checksum,
                    "file_size_bytes": len(content_bytes),
                    "chunk_count": len(chunk_data),
                    "language": "en",
                    "status": "ACTIVE",
                    "created_at": now_iso,
                    "updated_at": now_iso,
                })

            if rag_docs:
                db["rag_documents"].insert_many(rag_docs)
            if rag_chunks:
                db["rag_chunks"].insert_many(rag_chunks)
    finally:
        client.close()


def _drop_test_database() -> None:
    from app.core.config import settings

    try:
        client = pymongo.MongoClient(settings.MONGODB_URI, serverSelectionTimeoutMS=2000)
        client.drop_database(TEST_DB_NAME)
        client.close()
    except Exception:
        pass


@pytest.fixture(scope="session", autouse=True)
def isolated_test_database():
    """Creates an isolated single-worker test database for the session and cleans up afterwards."""
    from app.core.config import settings

    assert settings.MONGODB_DATABASE == TEST_DB_NAME
    _seed_test_database()
    try:
        yield
    finally:
        _drop_test_database()
