"""
CLI Script to Seed/Ingest Knowledge Base Playbooks into SentinelAI RAG System.
Usage:
    python backend/scripts/ingest_knowledge.py [--force]
"""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

# Add backend directory to sys.path
backend_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(backend_dir))

from app.core.config import settings
from app.db.database import db_manager
from app.services.rag_ingestion_service import rag_ingestion_service
from app.services.rag_retrieval_service import rag_retrieval_service

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("rag_seed")


CATEGORY_MAP = {
    "insider_threat": "insider_threat",
    "removable_media": "removable_media",
    "email_security": "email_security",
    "account_compromise": "account_compromise",
    "incident_response": "incident_response",
    "data_exfiltration": "data_exfiltration",
    "web_activity": "web_activity",
    "soc_playbooks": "soc_playbooks",
    "policies": "policies"
}


async def main(force: bool = False):
    logger.info("Initializing database connection for RAG knowledge seed...")
    await db_manager.connect(settings.MONGODB_URI, settings.MONGODB_DATABASE)

    knowledge_root = Path(settings.RAG_KNOWLEDGE_DIR)
    if not knowledge_root.exists():
        logger.error(f"Knowledge root directory '{knowledge_root}' does not exist.")
        await db_manager.close()
        sys.exit(1)

    logger.info(f"Scanning '{knowledge_root}' for security playbooks and policy documents...")
    files_found = list(knowledge_root.rglob("*.md")) + list(knowledge_root.rglob("*.txt"))
    logger.info(f"Found {len(files_found)} candidate files.")

    ingested_count = 0
    skipped_count = 0
    total_chunks = 0

    for file_path in sorted(files_found):
        parent_dir = file_path.parent.name.lower()
        category = CATEGORY_MAP.get(parent_dir, "general")

        # Determine source_type
        if "policy" in file_path.name.lower() or "policies" in parent_dir:
            source_type = "policy"
        elif "investigation" in file_path.name.lower() or "playbook" in file_path.name.lower():
            source_type = "playbook"
        else:
            source_type = "reference"

        with open(file_path, "rb") as f:
            content_bytes = f.read()

        title = file_path.stem.replace("_", " ").title()

        try:
            res = await rag_ingestion_service.ingest_document(
                content_bytes=content_bytes,
                filename=file_path.name,
                title=title,
                category=category,
                source_type=source_type,
                author="SentinelAI Security Engineering",
                tags=[category, source_type],
                force_reindex=force
            )
            if res.get("already_exists") and not force:
                logger.info(f"[EXISTS] {file_path.name} -> Doc ID: {res.get('document_id')} (Chunks: {res.get('chunks_created')})")
                skipped_count += 1
            else:
                logger.info(f"[INGESTED] {file_path.name} -> Doc ID: {res.get('document_id')} (Chunks: {res.get('chunks_created')})")
                ingested_count += 1
                total_chunks += res.get("chunks_created", 0)
        except Exception as e:
            logger.error(f"[FAILED] Error ingesting {file_path.name}: {e}")

    # Query health
    health = await rag_retrieval_service.get_health_status()
    logger.info("=" * 60)
    logger.info("RAG Knowledge Base Seeding Summary:")
    logger.info(f"  Ingested: {ingested_count}")
    logger.info(f"  Skipped (already exist): {skipped_count}")
    logger.info(f"  Total Documents in DB: {health['documents_indexed']}")
    logger.info(f"  Total Chunks in DB: {health['chunks_indexed']}")
    logger.info(f"  Status: {health['status'].upper()}")
    logger.info("=" * 60)

    await db_manager.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ingest playbooks into SentinelAI RAG store.")
    parser.add_argument("--force", action="store_true", help="Force re-indexing of existing documents")
    args = parser.parse_args()

    asyncio.run(main(force=args.force))
