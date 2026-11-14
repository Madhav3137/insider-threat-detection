"""MongoDB Database Manager using Motor (AsyncIO driver).

Manages connection lifecycle, graceful degradation when MongoDB is offline,
and initialization of collections and indexes for insider threat telemetry.
"""

import logging
from typing import Optional
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
import pymongo

logger = logging.getLogger("insider_threat.db")


class DatabaseManager:
    """Async MongoDB Connection and Lifecycle Manager."""

    def __init__(self):
        self.client: Optional[AsyncIOMotorClient] = None
        self.db: Optional[AsyncIOMotorDatabase] = None
        self.is_ready: bool = False

    async def connect(self, uri: str, db_name: str) -> bool:
        """Establishes an async connection to MongoDB and creates indexes.
        
        Gracefully handles offline or unreachable database without crashing.
        """
        try:
            logger.info("Attempting connection to MongoDB at %s...", uri)
            self.client = AsyncIOMotorClient(
                uri,
                serverSelectionTimeoutMS=2000,
                connectTimeoutMS=2000,
            )
            # Ping database to confirm connection
            await self.client.admin.command("ping")
            self.db = self.client[db_name]
            self.is_ready = True
            logger.info("Successfully connected to MongoDB database: %s", db_name)

            # Initialize collections and indexes
            await self._initialize_indexes()
            return True
        except Exception as e:
            self.is_ready = False
            self.client = None
            self.db = None
            logger.warning(
                "MongoDB is unavailable (%s). Application will run in degraded/mock mode.",
                str(e),
            )
            return False

    async def _initialize_indexes(self):
        """Creates required MongoDB indexes for fast filtering and deduplication."""
        if self.db is None:
            return

        try:
            # 1. anomaly_alerts indexes
            alerts_col = self.db["anomaly_alerts"]
            await alerts_col.create_index(
                [("user_id", pymongo.ASCENDING), ("date", pymongo.ASCENDING), ("model_version", pymongo.ASCENDING)],
                unique=True,
                name="uniq_alert_user_date_model",
            )
            await alerts_col.create_index([("user_id", pymongo.ASCENDING)], name="idx_alert_user_id")
            await alerts_col.create_index([("date", pymongo.ASCENDING)], name="idx_alert_date")
            await alerts_col.create_index([("anomaly_score", pymongo.DESCENDING)], name="idx_alert_score")
            await alerts_col.create_index([("severity", pymongo.ASCENDING)], name="idx_alert_severity")
            await alerts_col.create_index([("status", pymongo.ASCENDING)], name="idx_alert_status")
            await alerts_col.create_index([("source", pymongo.ASCENDING)], name="idx_alert_source")
            await alerts_col.create_index([("is_simulated", pymongo.ASCENDING)], name="idx_alert_is_simulated")
            await alerts_col.create_index([("created_at", pymongo.DESCENDING)], name="idx_alert_created_at")

            # 2. incident_briefs indexes
            briefs_col = self.db["incident_briefs"]
            await briefs_col.create_index(
                [("user_id", pymongo.ASCENDING), ("date", pymongo.ASCENDING), ("model_version", pymongo.ASCENDING)],
                unique=True,
                name="uniq_brief_user_date_model",
            )

            # 3. user_day_features indexes
            features_col = self.db["user_day_features"]
            await features_col.create_index(
                [("user_id", pymongo.ASCENDING), ("date", pymongo.ASCENDING)],
                unique=True,
                name="uniq_user_day_features",
            )

            # 4. users index
            users_col = self.db["users"]
            await users_col.create_index([("user_id", pymongo.ASCENDING)], unique=True, name="uniq_user_id")

            # 5. ingestion_jobs indexes
            ingestion_col = self.db["ingestion_jobs"]
            await ingestion_col.create_index([("ingestion_id", pymongo.ASCENDING)], unique=True, name="uniq_ingestion_id")
            await ingestion_col.create_index([("status", pymongo.ASCENDING)], name="idx_ingestion_status")
            await ingestion_col.create_index([("created_at", pymongo.DESCENDING)], name="idx_ingestion_created_at")

            # 6. detection_jobs indexes
            detection_col = self.db["detection_jobs"]
            await detection_col.create_index([("detection_id", pymongo.ASCENDING)], unique=True, name="uniq_detection_id")
            await detection_col.create_index([("ingestion_id", pymongo.ASCENDING)], name="idx_detection_ingestion_id")
            await detection_col.create_index([("status", pymongo.ASCENDING)], name="idx_detection_status")
            await detection_col.create_index([("created_at", pymongo.DESCENDING)], name="idx_detection_created_at")

            # 7. cases indexes (Phase 13)
            cases_col = self.db["cases"]
            await cases_col.create_index([("case_id", pymongo.ASCENDING)], unique=True, name="uniq_case_id")
            await cases_col.create_index([("status", pymongo.ASCENDING)], name="idx_case_status")
            await cases_col.create_index([("severity", pymongo.ASCENDING)], name="idx_case_severity")
            await cases_col.create_index([("priority", pymongo.ASCENDING)], name="idx_case_priority")
            await cases_col.create_index([("assigned_to.user_id", pymongo.ASCENDING)], name="idx_case_assigned_user")
            await cases_col.create_index([("affected_user_ids", pymongo.ASCENDING)], name="idx_case_affected_users")
            await cases_col.create_index([("source", pymongo.ASCENDING)], name="idx_case_source")
            await cases_col.create_index([("is_simulated", pymongo.ASCENDING)], name="idx_case_is_simulated")
            await cases_col.create_index([("created_at", pymongo.DESCENDING)], name="idx_case_created_at")
            await cases_col.create_index([("updated_at", pymongo.DESCENDING)], name="idx_case_updated_at")
            await cases_col.create_index([("related_alert_ids", pymongo.ASCENDING)], name="idx_case_related_alerts")

            # 8. case_counters collection (automatically uniquely indexed on _id by MongoDB)

            # 9. case_investigation_briefs indexes (Phase 14A)
            briefs_col = self.db["case_investigation_briefs"]
            await briefs_col.create_index([("case_id", pymongo.ASCENDING)], unique=True, name="uniq_case_brief_id")
            await briefs_col.create_index([("generated_at", pymongo.DESCENDING)], name="idx_case_brief_generated_at")

            # 10. rag_documents indexes (Phase 14B)
            rag_docs_col = self.db["rag_documents"]
            await rag_docs_col.create_index([("document_id", pymongo.ASCENDING)], unique=True, name="uniq_rag_doc_id")
            await rag_docs_col.create_index([("checksum", pymongo.ASCENDING)], unique=True, name="uniq_rag_doc_checksum")
            await rag_docs_col.create_index([("category", pymongo.ASCENDING)], name="idx_rag_doc_category")
            await rag_docs_col.create_index([("created_at", pymongo.DESCENDING)], name="idx_rag_doc_created_at")

            # 11. rag_chunks indexes (Phase 14B)
            rag_chunks_col = self.db["rag_chunks"]
            await rag_chunks_col.create_index([("chunk_id", pymongo.ASCENDING)], unique=True, name="uniq_rag_chunk_id")
            await rag_chunks_col.create_index([("document_id", pymongo.ASCENDING)], name="idx_rag_chunk_doc_id")
            await rag_chunks_col.create_index([("category", pymongo.ASCENDING)], name="idx_rag_chunk_category")

            logger.info("MongoDB collections and indexes initialized successfully.")
        except Exception as e:
            logger.warning("Error initializing MongoDB indexes: %s", str(e))

    async def ping(self) -> bool:
        """Pings the database to verify live connectivity."""
        if not self.client or not self.is_ready:
            return False
        try:
            await self.client.admin.command("ping")
            return True
        except Exception:
            return False

    async def close(self):
        """Closes the MongoDB connection pool."""
        if self.client:
            logger.info("Closing MongoDB connection pool...")
            self.client.close()
            self.client = None
            self.db = None
            self.is_ready = False
            logger.info("MongoDB connection closed.")


db_manager = DatabaseManager()

__all__ = ["DatabaseManager", "db_manager"]
