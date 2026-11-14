"""MongoDB Connection Handler."""

import logging
from typing import Optional

logger = logging.getLogger("insider_threat.db")

class MongoDBManager:
    def __init__(self):
        self.client = None
        self.db = None

    async def connect_to_database(self, uri: str, db_name: str):
        """Initializes the MongoDB client connection."""
        try:
            from motor.motor_asyncio import AsyncIOMotorClient
            logger.info("Connecting to MongoDB at %s...", uri)
            self.client = AsyncIOMotorClient(uri, serverSelectionTimeoutMS=2000)
            self.db = self.client[db_name]
            logger.info("Connected to MongoDB database: %s", db_name)
        except ImportError:
            logger.warning("Motor is not installed yet. Skipping MongoDB initialization.")
        except Exception as e:
            logger.warning("Could not connect to MongoDB: %s", str(e))

    async def close_database_connection(self):
        """Closes the MongoDB client connection."""
        if self.client:
            logger.info("Closing MongoDB connection...")
            self.client.close()
            logger.info("MongoDB connection closed.")

db_manager = MongoDBManager()
