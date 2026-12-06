"""MongoDB Connection Handler."""

import logging
from typing import Optional
from app.db.database import sanitize_mongodb_uri

logger = logging.getLogger("insider_threat.db")

class MongoDBManager:
    def __init__(self):
        self.client = None
        self.db = None

    async def connect_to_database(self, uri: str, db_name: str):
        """Initializes the MongoDB client connection."""
        safe_uri = sanitize_mongodb_uri(uri)
        try:
            from motor.motor_asyncio import AsyncIOMotorClient
            logger.info("Connecting to MongoDB (%s, db=%s)...", safe_uri, db_name)
            self.client = AsyncIOMotorClient(
                uri,
                serverSelectionTimeoutMS=10000,
                connectTimeoutMS=10000,
            )
            self.db = self.client[db_name]
            logger.info("Connected to MongoDB database: %s (%s)", db_name, safe_uri)
        except ImportError:
            logger.warning("Motor is not installed yet. Skipping MongoDB initialization.")
        except Exception as e:
            safe_err = str(e).replace(uri, safe_uri) if uri else str(e)
            logger.warning("Could not connect to MongoDB (%s): %s", safe_uri, safe_err)

    async def close_database_connection(self):
        """Closes the MongoDB client connection."""
        if self.client:
            logger.info("Closing MongoDB connection...")
            self.client.close()
            logger.info("MongoDB connection closed.")

db_manager = MongoDBManager()
