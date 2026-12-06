"""Database Repositories for Alerts, Incident Briefs, and Behavioral Telemetry.

Encapsulates all MongoDB CRUD operations, aggregations, deduplication,
and indexing helpers with graceful offline exception handling.
"""

import logging
import re
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Tuple, overload
from bson import ObjectId
import pymongo
import pymongo.errors

from app.db.database import db_manager

logger = logging.getLogger("insider_threat.repositories")


class DatabaseNotAvailableException(Exception):
    """Raised when an operation requires MongoDB but the database is disconnected."""
    pass


class AlertRepository:
    """Repository handling CRUD operations for anomaly_alerts collection."""

    def __init__(self, collection_name: str = "anomaly_alerts"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    @staticmethod
    def _format_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
        """Ensures document is JSON serializable with a string alert_id."""
        if not doc:
            return doc
        doc = dict(doc)
        if "_id" in doc:
            doc["alert_id"] = str(doc["_id"])
            doc["_id"] = str(doc["_id"])
        elif "alert_id" not in doc:
            doc["alert_id"] = ""
        is_anom = doc.get("is_anomaly")
        if is_anom is False and not doc.get("alert_type"):
            doc["alert_type"] = "INFORMATIONAL_OBSERVATION"
        elif is_anom is True and not doc.get("alert_type"):
            doc["alert_type"] = "ANOMALY_ALERT"
        return doc

    async def create_or_update_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Idempotently creates or updates an alert based on (user_id, date, model_version)."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)

        user_id = alert_data["user_id"]
        date = alert_data["date"]
        model_version = alert_data.get("model_version", "v1.0-primary-20feat")
        is_anomaly = bool(alert_data.get("is_anomaly", False))
        alert_type = alert_data.get("alert_type") or (
            "ANOMALY_ALERT" if is_anomaly else "INFORMATIONAL_OBSERVATION"
        )

        query = {
            "user_id": user_id,
            "date": date,
            "model_version": model_version,
        }
        if "source" in alert_data:
            query["source"] = alert_data["source"]

        update_doc = {
            "$setOnInsert": {
                "created_at": alert_data.get("created_at", now),
                "status": alert_data.get("status", "OPEN"),
            },
            "$set": {
                "user_id": user_id,
                "date": date,
                "model_version": model_version,
                "anomaly_score": float(alert_data.get("anomaly_score", 0.0)),
                "severity": alert_data.get("severity", "LOW"),
                "is_anomaly": is_anomaly,
                "alert_type": alert_type,
                "features": alert_data.get("features", {}),
                "behavioral_deviations": alert_data.get("behavioral_deviations", []),
                "updated_at": now,
            },
        }

        if "incident_brief" in alert_data and alert_data["incident_brief"]:
            update_doc["$set"]["incident_brief"] = alert_data["incident_brief"]

        if "is_simulated" in alert_data:
            update_doc["$set"]["is_simulated"] = bool(alert_data["is_simulated"])
        if "scenario" in alert_data:
            update_doc["$set"]["scenario"] = alert_data["scenario"]
        if "user_type" in alert_data:
            update_doc["$set"]["user_type"] = alert_data["user_type"]
        if "source" in alert_data:
            update_doc["$set"]["source"] = alert_data["source"]
        if "summary_reason" in alert_data and alert_data["summary_reason"]:
            update_doc["$set"]["summary_reason"] = alert_data["summary_reason"]
        if "detection_id" in alert_data and alert_data["detection_id"]:
            update_doc["$set"]["detection_id"] = alert_data["detection_id"]
        if "ingestion_id" in alert_data and alert_data["ingestion_id"]:
            update_doc["$set"]["ingestion_id"] = alert_data["ingestion_id"]

        existing_doc = await collection.find_one(query)
        result = await collection.update_one(query, update_doc, upsert=True)
        saved_doc = await collection.find_one(query)

        if result.upserted_id is not None or existing_doc is None:
            upsert_action = "inserted"
        else:
            meaningful_changed = any([
                round(float(existing_doc.get("anomaly_score", 0.0)), 6)
                != round(float(alert_data.get("anomaly_score", 0.0)), 6),
                existing_doc.get("severity", "LOW") != alert_data.get("severity", "LOW"),
                bool(existing_doc.get("is_anomaly", False)) != is_anomaly,
                existing_doc.get("alert_type") != alert_type,
                (existing_doc.get("features") or {}) != (alert_data.get("features") or {}),
                (existing_doc.get("behavioral_deviations") or []) != (alert_data.get("behavioral_deviations") or []),
                bool("summary_reason" in alert_data and alert_data["summary_reason"] and existing_doc.get("summary_reason") != alert_data["summary_reason"]),
                bool("scenario" in alert_data and existing_doc.get("scenario") != alert_data.get("scenario")),
                bool("incident_brief" in alert_data and alert_data["incident_brief"] and existing_doc.get("incident_brief") != alert_data["incident_brief"]),
            ])
            upsert_action = "updated" if meaningful_changed else "unchanged"

        formatted = self._format_doc(saved_doc) if saved_doc is not None else self._format_doc(alert_data)
        if formatted is not None:
            formatted["_upsert_action"] = upsert_action
        return formatted

    async def get_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        user_id: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        is_anomaly: Optional[bool] = None,
        page: int = 1,
        limit: int = 20,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Retrieves paginated alerts matching optional filter criteria."""
        collection = self._get_collection()

        query: Dict[str, Any] = {}
        if status:
            query["status"] = status.upper()
        if severity:
            query["severity"] = severity.upper()
        if is_anomaly is not None:
            query["is_anomaly"] = is_anomaly
        if user_id:
            query["user_id"] = {"$regex": f"^{user_id.strip()}", "$options": "i"}
        if start_date or end_date:
            date_filter = {}
            if start_date:
                date_filter["$gte"] = start_date
            if end_date:
                date_filter["$lte"] = end_date
            query["date"] = date_filter

        total = await collection.count_documents(query)

        skip = max(0, (page - 1) * limit)
        cursor = collection.find(query).sort("anomaly_score", pymongo.DESCENDING).skip(skip).limit(limit)

        items = []
        async for doc in cursor:
            items.append(self._format_doc(doc))

        return items, total

    async def get_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single alert by its string or ObjectId representation."""
        collection = self._get_collection()

        query: Dict[str, Any] = {}
        if ObjectId.is_valid(alert_id):
            query = {"$or": [{"_id": ObjectId(alert_id)}, {"alert_id": alert_id}]}
        else:
            query = {"alert_id": alert_id}

        doc = await collection.find_one(query)
        if not doc and not ObjectId.is_valid(alert_id):
            # Fallback check if stored as string _id
            doc = await collection.find_one({"_id": alert_id})

        return self._format_doc(doc) if doc else None

    async def update_status(self, alert_id: str, new_status: str) -> Optional[Dict[str, Any]]:
        """Updates the investigative status of an existing alert."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)

        query: Dict[str, Any] = {}
        if ObjectId.is_valid(alert_id):
            query = {"$or": [{"_id": ObjectId(alert_id)}, {"alert_id": alert_id}]}
        else:
            query = {"alert_id": alert_id}

        result = await collection.find_one_and_update(
            query,
            {"$set": {"status": new_status.upper(), "updated_at": now}},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(result) if result else None

    async def get_stats(self) -> Dict[str, Any]:
        """Calculates aggregate alert statistics across status, severity, and timeline."""
        collection = self._get_collection()

        total = await collection.count_documents({})
        if total == 0:
            return {
                "total_alerts": 0,
                "anomaly_alerts": 0,
                "informational_observations": 0,
                "open_alerts": 0,
                "investigating_alerts": 0,
                "resolved_alerts": 0,
                "false_positives": 0,
                "high_severity": 0,
                "medium_severity": 0,
                "low_severity": 0,
                "alerts_by_date": [],
            }

        # Aggregation for status counts
        status_pipeline = [
            {"$group": {"_id": "$status", "count": {"$sum": 1}}}
        ]
        status_counts = {}
        async for entry in collection.aggregate(status_pipeline):
            status_counts[entry["_id"]] = entry["count"]

        # Aggregation for severity counts
        severity_pipeline = [
            {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
        ]
        severity_counts = {}
        async for entry in collection.aggregate(severity_pipeline):
            severity_counts[entry["_id"]] = entry["count"]

        # Aggregation for alerts by date (chronological)
        date_pipeline = [
            {"$group": {"_id": "$date", "count": {"$sum": 1}}},
            {"$sort": {"_id": 1}},
        ]
        alerts_by_date = []
        async for entry in collection.aggregate(date_pipeline):
            alerts_by_date.append({"date": entry["_id"], "count": entry["count"]})

        # Telemetry source breakdown
        cert_query = {"$or": [{"source": "CERT_INGESTION"}, {"is_simulated": False}]}
        sim_query = {"$or": [{"source": "SIMULATOR"}, {"is_simulated": True}]}

        cert_total = await collection.count_documents(cert_query)
        sim_total = await collection.count_documents(sim_query)
        cert_high = await collection.count_documents({
            "$and": [cert_query, {"severity": {"$in": ["HIGH", "CRITICAL"]}}]
        })
        cert_critical = await collection.count_documents({
            "$and": [cert_query, {"severity": "CRITICAL"}]
        })
        cert_anomalies = await collection.count_documents({
            "$and": [cert_query, {"is_anomaly": True}]
        })

        anomaly_total = await collection.count_documents({"is_anomaly": True})
        informational_total = await collection.count_documents({"is_anomaly": False})

        return {
            "total_alerts": total,
            "anomaly_alerts": anomaly_total,
            "informational_observations": informational_total,
            "open_alerts": status_counts.get("OPEN", 0),
            "investigating_alerts": status_counts.get("INVESTIGATING", 0),
            "resolved_alerts": status_counts.get("RESOLVED", 0),
            "false_positives": status_counts.get("FALSE_POSITIVE", 0),
            "high_severity": severity_counts.get("HIGH", 0) + severity_counts.get("CRITICAL", 0),
            "medium_severity": severity_counts.get("MEDIUM", 0),
            "low_severity": severity_counts.get("LOW", 0),
            "alerts_by_date": alerts_by_date,
            "cert_alerts": cert_total,
            "simulated_alerts": sim_total,
            "cert_high_alerts": cert_high,
            "cert_critical_alerts": cert_critical,
            "cert_anomalies": cert_anomalies,
        }

    async def delete_simulated_alerts(self) -> int:
        """Deletes only simulated alerts marked with is_simulated=True or user_type='SIMULATED' or SIM_ prefix.
        
        Guarantees that production CERT records and real alerts are never removed.
        """
        collection = self._get_collection()
        res = await collection.delete_many({
            "$or": [
                {"is_simulated": True},
                {"user_type": "SIMULATED"},
                {"user_id": {"$regex": "^SIM_"}}
            ]
        })
        return res.deleted_count



class IncidentBriefRepository:
    """Repository handling CRUD operations for incident_briefs collection."""

    def __init__(self, collection_name: str = "incident_briefs"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    async def save_brief(
        self,
        user_id: str,
        date: str,
        model_version: str,
        brief_data: Dict[str, Any],
        source: str = "gemini",
    ) -> Dict[str, Any]:
        """Persists or updates an incident brief in MongoDB."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)

        query = {"user_id": user_id, "date": date, "model_version": model_version}
        update = {
            "$setOnInsert": {"created_at": now},
            "$set": {
                "user_id": user_id,
                "date": date,
                "model_version": model_version,
                "source": source,
                "brief": brief_data,
                "updated_at": now,
            },
        }
        await collection.update_one(query, update, upsert=True)
        doc = await collection.find_one(query)
        if doc is not None:
            if "_id" in doc:
                doc["_id"] = str(doc["_id"])
            return doc
        return {"user_id": user_id, "date": date, "model_version": model_version, "brief": brief_data}

    async def get_brief(self, user_id: str, date: str, model_version: str) -> Optional[Dict[str, Any]]:
        """Retrieves an existing cached incident brief."""
        collection = self._get_collection()
        query = {"user_id": user_id, "date": date, "model_version": model_version}
        doc = await collection.find_one(query)
        if doc and "_id" in doc:
            doc["_id"] = str(doc["_id"])
        return doc

    async def delete_simulated_briefs(self) -> int:
        """Deletes incident briefs created for simulated user activities."""
        collection = self._get_collection()
        res = await collection.delete_many({
            "$or": [
                {"user_type": "SIMULATED"},
                {"user_id": {"$regex": "^SIM_"}}
            ]
        })
        return res.deleted_count



class UserRepository:
    """Repository handling CRUD operations and role/status mutations for users collection."""

    def __init__(self, collection_name: str = "users"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    @overload
    @staticmethod
    def _format_user(doc: None, include_password_hash: bool = False) -> None: ...

    @overload
    @staticmethod
    def _format_user(doc: Dict[str, Any], include_password_hash: bool = False) -> Dict[str, Any]: ...

    @staticmethod
    def _format_user(doc: Optional[Dict[str, Any]], include_password_hash: bool = False) -> Optional[Dict[str, Any]]:
        if not doc:
            return None
        formatted = dict(doc)
        if "_id" in formatted:
            formatted["_id"] = str(formatted["_id"])
        if not include_password_hash:
            formatted.pop("password_hash", None)
        return formatted

    async def create_user(
        self,
        name: str,
        email: str,
        password_hash: str,
        role: str = "ANALYST",
        email_verified: bool = True,
    ) -> Dict[str, Any]:
        """Creates a new user record in MongoDB."""
        collection = self._get_collection()
        norm_email = email.strip().lower()

        # Verify uniqueness
        existing = await collection.find_one({"email": norm_email})
        if existing:
            raise ValueError(f"User with email '{norm_email}' already exists.")

        import uuid
        now = datetime.now(timezone.utc)
        user_id = f"USR_{uuid.uuid4().hex[:8].upper()}"

        user_doc = {
            "user_id": user_id,
            "name": name.strip(),
            "email": norm_email,
            "password_hash": password_hash,
            "role": role.upper().strip(),
            "is_active": True,
            "email_verified": bool(email_verified),
            "email_verified_at": now if email_verified else None,
            "created_at": now,
            "updated_at": now,
        }

        try:
            await collection.insert_one(user_doc)
        except pymongo.errors.DuplicateKeyError as exc:
            raise ValueError(f"User with email '{norm_email}' already exists.") from exc
        formatted = self._format_user(user_doc, include_password_hash=False)
        return formatted or user_doc

    async def mark_email_verified(self, email: str) -> Optional[Dict[str, Any]]:
        """Marks an existing user's email address as verified."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)
        norm_email = email.strip().lower()
        result = await collection.find_one_and_update(
            {"email": norm_email},
            {"$set": {"email_verified": True, "email_verified_at": now, "updated_at": now}},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_user(result, include_password_hash=False)

    async def delete_user_by_id(self, user_id: str) -> bool:
        """Removes a newly provisioned user record (used for failed delivery rollback)."""
        collection = self._get_collection()
        res = await collection.delete_one({"user_id": user_id})
        return res.deleted_count > 0

    async def get_by_email(self, email: str, include_password_hash: bool = False) -> Optional[Dict[str, Any]]:
        """Finds user by normalized email."""
        collection = self._get_collection()
        norm_email = email.strip().lower()
        doc = await collection.find_one({"email": norm_email})
        return self._format_user(doc, include_password_hash=include_password_hash)

    async def get_by_id(self, user_id: str, include_password_hash: bool = False) -> Optional[Dict[str, Any]]:
        """Finds user by user_id."""
        collection = self._get_collection()
        doc = await collection.find_one({"user_id": user_id})
        return self._format_user(doc, include_password_hash=include_password_hash)

    async def list_users(self) -> List[Dict[str, Any]]:
        """Lists all registered users (never exposing password_hash)."""
        collection = self._get_collection()
        users = []
        async for doc in collection.find({}).sort("created_at", pymongo.DESCENDING):
            formatted = self._format_user(doc, include_password_hash=False)
            if formatted:
                users.append(formatted)
        return users

    async def update_role(self, user_id: str, new_role: str) -> Optional[Dict[str, Any]]:
        """Updates user's RBAC role (ADMIN, ANALYST, VIEWER)."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)
        norm_role = new_role.upper().strip()

        result = await collection.find_one_and_update(
            {"user_id": user_id},
            {"$set": {"role": norm_role, "updated_at": now}},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_user(result, include_password_hash=False)

    async def update_status(self, user_id: str, is_active: bool) -> Optional[Dict[str, Any]]:
        """Activates or deactivates a user account."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)

        result = await collection.find_one_and_update(
            {"user_id": user_id},
            {"$set": {"is_active": is_active, "updated_at": now}},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_user(result, include_password_hash=False)


class EmailVerificationRepository:
    """Repository managing hashed OTP records with expiry, attempt limits, and cooldowns."""

    def __init__(self, collection_name: str = "email_verifications"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    async def upsert_otp(
        self,
        email: str,
        otp_hash: str,
        otp_salt: str,
        expires_at: datetime,
        sent_at: datetime,
    ) -> Dict[str, Any]:
        """Stores or replaces a hashed OTP verification record for an email."""
        collection = self._get_collection()
        norm_email = email.strip().lower()
        doc = await collection.find_one_and_update(
            {"email": norm_email},
            {
                "$set": {
                    "email": norm_email,
                    "otp_hash": otp_hash,
                    "otp_salt": otp_salt,
                    "expires_at": expires_at,
                    "attempts": 0,
                    "locked": False,
                    "last_sent_at": sent_at,
                    "updated_at": sent_at,
                },
                "$setOnInsert": {"created_at": sent_at},
            },
            upsert=True,
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return dict(doc) if doc else {}

    async def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        """Retrieves the active OTP verification record for an email."""
        collection = self._get_collection()
        norm_email = email.strip().lower()
        doc = await collection.find_one({"email": norm_email})
        return dict(doc) if doc else None

    async def increment_attempts(self, email: str, max_attempts: int) -> Optional[Dict[str, Any]]:
        """Atomically increments failed verification attempts and locks OTP when limit reached."""
        collection = self._get_collection()
        norm_email = email.strip().lower()
        now = datetime.now(timezone.utc)
        updated = await collection.find_one_and_update(
            {"email": norm_email},
            {"$inc": {"attempts": 1}, "$set": {"updated_at": now}},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        if not updated:
            return None
        if int(updated.get("attempts", 0)) >= max_attempts:
            updated = await collection.find_one_and_update(
                {"email": norm_email},
                {"$set": {"locked": True, "otp_hash": "", "updated_at": now}},
                return_document=pymongo.ReturnDocument.AFTER,
            )
        return dict(updated) if updated else None

    async def delete_by_email(self, email: str) -> bool:
        """Deletes verification state after successful verification or rollback."""
        collection = self._get_collection()
        norm_email = email.strip().lower()
        res = await collection.delete_one({"email": norm_email})
        return res.deleted_count > 0


alert_repository = AlertRepository()
incident_brief_repository = IncidentBriefRepository()
user_repository = UserRepository()
email_verification_repository = EmailVerificationRepository()


class IngestionJobRepository:
    """Repository handling metadata and lifecycle for CERT CSV telemetry ingestion jobs."""

    def __init__(self, collection_name: str = "ingestion_jobs"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    @staticmethod
    def _format_doc(doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not doc:
            return None
        formatted = dict(doc)
        if "_id" in formatted:
            formatted["_id"] = str(formatted["_id"])
        return formatted

    async def create_job(self, job_data: Dict[str, Any]) -> Dict[str, Any]:
        """Persists a new ingestion job record."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)
        doc = dict(job_data)
        if "created_at" not in doc or doc["created_at"] is None:
            doc["created_at"] = now
        await collection.insert_one(doc)
        return self._format_doc(doc) or doc

    async def get_job_by_id(self, ingestion_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves an ingestion job by ingestion_id."""
        collection = self._get_collection()
        doc = await collection.find_one({"ingestion_id": ingestion_id})
        return self._format_doc(doc)

    async def list_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Lists recent ingestion jobs sorted chronologically descending."""
        collection = self._get_collection()
        jobs = []
        cursor = collection.find({}).sort("created_at", pymongo.DESCENDING).limit(limit)
        async for doc in cursor:
            formatted = self._format_doc(doc)
            if formatted:
                jobs.append(formatted)
        return jobs

    async def update_job(self, ingestion_id: str, update_dict: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Updates fields of an existing ingestion job."""
        collection = self._get_collection()
        res = await collection.find_one_and_update(
            {"ingestion_id": ingestion_id},
            {"$set": update_dict},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)


class DetectionJobRepository:
    """Repository handling batch threat detection execution metadata and results."""

    def __init__(self, collection_name: str = "detection_jobs"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    @staticmethod
    def _format_doc(doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not doc:
            return None
        formatted = dict(doc)
        if "_id" in formatted:
            formatted["_id"] = str(formatted["_id"])
        return formatted

    async def create_job(self, job_data: Dict[str, Any]) -> Dict[str, Any]:
        """Persists a new detection job record."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc)
        doc = dict(job_data)
        if "created_at" not in doc or doc["created_at"] is None:
            doc["created_at"] = now
        await collection.insert_one(doc)
        return self._format_doc(doc) or doc

    async def get_job_by_id(self, detection_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a detection job by detection_id."""
        collection = self._get_collection()
        doc = await collection.find_one({"detection_id": detection_id})
        return self._format_doc(doc)

    async def list_jobs(self, ingestion_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        """Lists recent detection jobs, optionally filtered by ingestion_id."""
        collection = self._get_collection()
        query: Dict[str, Any] = {}
        if ingestion_id:
            query["ingestion_id"] = ingestion_id
        jobs = []
        cursor = collection.find(query).sort("created_at", pymongo.DESCENDING).limit(limit)
        async for doc in cursor:
            formatted = self._format_doc(doc)
            if formatted:
                jobs.append(formatted)
        return jobs

    async def update_job(self, detection_id: str, update_dict: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Updates fields of an existing detection job."""
        collection = self._get_collection()
        res = await collection.find_one_and_update(
            {"detection_id": detection_id},
            {"$set": update_dict},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)


ingestion_job_repository = IngestionJobRepository()
detection_job_repository = DetectionJobRepository()


class CaseRepository:
    """Repository handling CRUD operations and workflows for cases collection."""

    def __init__(self, collection_name: str = "cases"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    @staticmethod
    def _format_doc(doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Formats case document for JSON serialization and ensures standard fields."""
        if not doc:
            return None
        formatted = dict(doc)
        if "_id" in formatted:
            formatted["_id"] = str(formatted["_id"])

        # Ensure array fields default to lists
        for list_field in ["related_alert_ids", "affected_user_ids", "tags", "notes", "timeline"]:
            if list_field not in formatted or formatted[list_field] is None:
                formatted[list_field] = []

        # Convert datetimes to ISO strings
        for dt_field in ["created_at", "updated_at", "resolved_at", "closed_at"]:
            val = formatted.get(dt_field)
            if isinstance(val, datetime):
                formatted[dt_field] = val.isoformat()

        # Format notes
        for note in formatted.get("notes", []):
            if isinstance(note.get("created_at"), datetime):
                note["created_at"] = note["created_at"].isoformat()

        # Format timeline
        for event in formatted.get("timeline", []):
            if isinstance(event.get("timestamp"), datetime):
                event["timestamp"] = event["timestamp"].isoformat()

        # Format resolution
        if formatted.get("resolution") and isinstance(formatted["resolution"].get("resolved_at"), datetime):
            formatted["resolution"]["resolved_at"] = formatted["resolution"]["resolved_at"].isoformat()

        if not isinstance(formatted.get("investigation_checklist"), dict):
            formatted["investigation_checklist"] = {}

        return formatted

    async def generate_next_case_id(self, date_obj: Optional[datetime] = None) -> str:
        """Generates an atomic, collision-proof case ID formatted as CASE-YYYYMMDD-XXXX."""
        if not db_manager.is_ready or db_manager.db is None:
            now_str = datetime.now(timezone.utc).strftime("%Y%m%d")
            return f"CASE-{now_str}-0001"

        now = date_obj or datetime.now(timezone.utc)
        date_str = now.strftime("%Y%m%d")

        counters_col = db_manager.db["case_counters"]
        counter_doc = await counters_col.find_one_and_update(
            {"_id": f"case_{date_str}"},
            {"$inc": {"seq": 1}},
            upsert=True,
            return_document=pymongo.ReturnDocument.AFTER,
        )
        seq = counter_doc.get("seq", 1) if counter_doc else 1
        return f"CASE-{date_str}-{seq:04d}"

    async def create_case(self, case_data: Dict[str, Any]) -> Dict[str, Any]:
        """Inserts a new case document."""
        collection = self._get_collection()
        doc = dict(case_data)
        now = datetime.now(timezone.utc).isoformat()
        if "created_at" not in doc or not doc["created_at"]:
            doc["created_at"] = now
        if "updated_at" not in doc or not doc["updated_at"]:
            doc["updated_at"] = now

        await collection.insert_one(doc)
        return self._format_doc(doc) or doc

    async def get_case_by_id(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a case by case_id (or internal ObjectId as fallback)."""
        collection = self._get_collection()
        query: Dict[str, Any] = {"case_id": case_id}
        doc = await collection.find_one(query)
        if not doc and ObjectId.is_valid(case_id):
            doc = await collection.find_one({"_id": ObjectId(case_id)})
        return self._format_doc(doc)

    async def find_case_by_alert_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Finds any existing OPEN or INVESTIGATING case linked to an alert."""
        collection = self._get_collection()
        query = {
            "related_alert_ids": alert_id,
            "status": {"$in": ["OPEN", "INVESTIGATING"]},
        }
        doc = await collection.find_one(query)
        return self._format_doc(doc)

    async def list_cases(
        self,
        status_filter: Optional[str] = None,
        severity: Optional[str] = None,
        priority: Optional[str] = None,
        assigned_user_id: Optional[str] = None,
        affected_user_id: Optional[str] = None,
        source: Optional[str] = None,
        search: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Returns paginated, filterable cases with deterministic sorting."""
        collection = self._get_collection()
        page = max(1, page)
        limit = max(1, min(limit, 100))

        query: Dict[str, Any] = {}
        if status_filter:
            query["status"] = status_filter.upper()
        if severity:
            query["severity"] = severity.upper()
        if priority:
            query["priority"] = priority.upper()
        if assigned_user_id:
            query["assigned_to.user_id"] = assigned_user_id
        if affected_user_id:
            query["affected_user_ids"] = affected_user_id
        and_clauses: List[Dict[str, Any]] = []
        if source:
            norm_source = source.strip().upper()
            if norm_source == "CERT":
                and_clauses.append({"source": "CERT", "related_alert_ids.0": {"$exists": True}})
            elif norm_source == "MANUAL":
                and_clauses.append({
                    "$or": [
                        {"source": "MANUAL"},
                        {"source": "CERT", "related_alert_ids.0": {"$exists": False}},
                    ]
                })
            else:
                and_clauses.append({"source": norm_source})

        if search:
            q = search.strip()
            and_clauses.append({
                "$or": [
                    {"case_id": {"$regex": q, "$options": "i"}},
                    {"title": {"$regex": q, "$options": "i"}},
                    {"affected_user_ids": {"$regex": q, "$options": "i"}},
                ]
            })

        if and_clauses:
            query["$and"] = and_clauses

        total = await collection.count_documents(query)
        skip = (page - 1) * limit
        cursor = collection.find(query).sort([("updated_at", pymongo.DESCENDING), ("case_id", pymongo.DESCENDING)]).skip(skip).limit(limit)

        items = []
        async for doc in cursor:
            formatted = self._format_doc(doc)
            if formatted:
                items.append(formatted)

        pages = (total + limit - 1) // limit if total > 0 else 1
        return {
            "items": items,
            "cases": items,
            "total": total,
            "page": page,
            "limit": limit,
            "pages": pages,
            "total_pages": pages,
        }

    async def update_case(self, case_id: str, update_fields: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Updates top-level fields of an existing case."""
        collection = self._get_collection()
        update_fields["updated_at"] = datetime.now(timezone.utc).isoformat()
        res = await collection.find_one_and_update(
            {"case_id": case_id},
            {"$set": update_fields},
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def update_checklist_item(
        self, case_id: str, step_key: str, item_doc: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Atomically persists a single checklist step completion state against a case document."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc).isoformat()
        res = await collection.find_one_and_update(
            {"case_id": case_id},
            {
                "$set": {
                    f"investigation_checklist.{step_key}": item_doc,
                    "updated_at": now,
                }
            },
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def replace_checklist(
        self, case_id: str, checklist_map: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Atomically replaces the entire persisted investigation checklist map for a case."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc).isoformat()
        res = await collection.find_one_and_update(
            {"case_id": case_id},
            {
                "$set": {
                    "investigation_checklist": checklist_map,
                    "updated_at": now,
                }
            },
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def append_note(
        self, case_id: str, note: Dict[str, Any], timeline_event: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Appends a new note and adds a corresponding timeline audit event."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc).isoformat()
        res = await collection.find_one_and_update(
            {"case_id": case_id},
            {
                "$push": {
                    "notes": note,
                    "timeline": timeline_event,
                },
                "$set": {"updated_at": now},
            },
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def append_timeline_event(
        self, case_id: str, timeline_event: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """Appends a timeline audit event to a case."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc).isoformat()
        res = await collection.find_one_and_update(
            {"case_id": case_id},
            {
                "$push": {"timeline": timeline_event},
                "$set": {"updated_at": now},
            },
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def link_alert(
        self,
        case_id: str,
        alert_id: str,
        affected_user_id: Optional[str],
        new_source: str,
        is_simulated: bool,
        timeline_event: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Links an alert and affected user to a case, updating source metadata and audit timeline."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc).isoformat()

        update_ops: Dict[str, Any] = {
            "$addToSet": {"related_alert_ids": alert_id},
            "$push": {"timeline": timeline_event},
            "$set": {
                "source": new_source,
                "is_simulated": is_simulated,
                "updated_at": now,
            },
        }
        if affected_user_id:
            update_ops["$addToSet"]["affected_user_ids"] = affected_user_id

        res = await collection.find_one_and_update(
            {"case_id": case_id},
            update_ops,
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def unlink_alert(
        self,
        case_id: str,
        alert_id: str,
        new_source: str,
        is_simulated: bool,
        remaining_users: List[str],
        timeline_event: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Unlinks an alert from a case without deleting the underlying alert."""
        collection = self._get_collection()
        now = datetime.now(timezone.utc).isoformat()
        res = await collection.find_one_and_update(
            {"case_id": case_id},
            {
                "$pull": {"related_alert_ids": alert_id},
                "$push": {"timeline": timeline_event},
                "$set": {
                    "source": new_source,
                    "is_simulated": is_simulated,
                    "affected_user_ids": remaining_users,
                    "updated_at": now,
                },
            },
            return_document=pymongo.ReturnDocument.AFTER,
        )
        return self._format_doc(res)

    async def get_case_stats(self) -> Dict[str, Any]:
        """Calculates live case counts across statuses, severities, and data sources."""
        collection = self._get_collection()
        pipeline = [
            {
                "$group": {
                    "_id": None,
                    "total_cases": {"$sum": 1},
                    "open_cases": {"$sum": {"$cond": [{"$eq": ["$status", "OPEN"]}, 1, 0]}},
                    "investigating_cases": {"$sum": {"$cond": [{"$eq": ["$status", "INVESTIGATING"]}, 1, 0]}},
                    "resolved_cases": {"$sum": {"$cond": [{"$eq": ["$status", "RESOLVED"]}, 1, 0]}},
                    "closed_cases": {"$sum": {"$cond": [{"$eq": ["$status", "CLOSED"]}, 1, 0]}},
                    "critical_cases": {"$sum": {"$cond": [{"$eq": ["$severity", "CRITICAL"]}, 1, 0]}},
                    "high_cases": {"$sum": {"$cond": [{"$eq": ["$severity", "HIGH"]}, 1, 0]}},
                    "medium_cases": {"$sum": {"$cond": [{"$eq": ["$severity", "MEDIUM"]}, 1, 0]}},
                    "low_cases": {"$sum": {"$cond": [{"$eq": ["$severity", "LOW"]}, 1, 0]}},
                    "real_cases": {
                        "$sum": {
                            "$cond": [
                                {
                                    "$and": [
                                        {"$eq": ["$source", "CERT"]},
                                        {"$gt": [{"$size": {"$ifNull": ["$related_alert_ids", []]}}, 0]},
                                    ]
                                },
                                1,
                                0,
                            ]
                        }
                    },
                    "simulated_cases": {"$sum": {"$cond": [{"$eq": ["$source", "SIMULATOR"]}, 1, 0]}},
                    "mixed_cases": {"$sum": {"$cond": [{"$eq": ["$source", "MIXED"]}, 1, 0]}},
                    "manual_cases": {
                        "$sum": {
                            "$cond": [
                                {
                                    "$or": [
                                        {"$eq": ["$source", "MANUAL"]},
                                        {
                                            "$and": [
                                                {"$eq": ["$source", "CERT"]},
                                                {"$eq": [{"$size": {"$ifNull": ["$related_alert_ids", []]}}, 0]},
                                            ]
                                        },
                                    ]
                                },
                                1,
                                0,
                            ]
                        }
                    },
                }
            }
        ]
        results = await collection.aggregate(pipeline).to_list(1)
        if results:
            doc = results[0]
            doc.pop("_id", None)
            doc["by_status"] = {
                "OPEN": doc.get("open_cases", 0),
                "INVESTIGATING": doc.get("investigating_cases", 0),
                "RESOLVED": doc.get("resolved_cases", 0),
                "CLOSED": doc.get("closed_cases", 0),
            }
            doc["by_severity"] = {
                "CRITICAL": doc.get("critical_cases", 0),
                "HIGH": doc.get("high_cases", 0),
                "MEDIUM": doc.get("medium_cases", 0),
                "LOW": doc.get("low_cases", 0),
            }
            doc["by_source"] = {
                "CERT": doc.get("real_cases", 0),
                "SIMULATOR": doc.get("simulated_cases", 0),
                "MIXED": doc.get("mixed_cases", 0),
                "MANUAL": doc.get("manual_cases", 0),
            }
            return doc
        return {
            "total_cases": 0,
            "open_cases": 0,
            "investigating_cases": 0,
            "resolved_cases": 0,
            "closed_cases": 0,
            "critical_cases": 0,
            "high_cases": 0,
            "medium_cases": 0,
            "low_cases": 0,
            "real_cases": 0,
            "simulated_cases": 0,
            "mixed_cases": 0,
            "manual_cases": 0,
            "by_status": {"OPEN": 0, "INVESTIGATING": 0, "RESOLVED": 0, "CLOSED": 0},
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "by_source": {"CERT": 0, "SIMULATOR": 0, "MIXED": 0, "MANUAL": 0},
        }

    async def delete_simulated_cases(self) -> int:
        """Deletes only simulated cases marked with is_simulated=True or source='SIMULATOR'.
        
        Guarantees that production CERT records and real cases are never removed.
        """
        collection = self._get_collection()
        res = await collection.delete_many({
            "$or": [
                {"is_simulated": True},
                {"source": "SIMULATOR"},
            ]
        })
        return res.deleted_count

    async def anonymize_operator_identity(
        self,
        user_id: str,
        email: str,
        redacted_name: str = "Deleted User",
        redacted_email: str = "deleted@redacted.invalid",
    ) -> int:
        """Anonymizes personal name/email references to a deleted operator across preserved cases."""
        collection = self._get_collection()
        norm_email = email.strip().lower()

        def _matches_ref(ref: Any) -> bool:
            if not isinstance(ref, dict):
                return False
            ref_uid = str(ref.get("user_id") or "")
            ref_email = str(ref.get("email") or "").strip().lower()
            return (bool(user_id) and ref_uid == user_id) or (bool(norm_email) and ref_email == norm_email)

        def _scrub_ref(ref: Dict[str, Any]) -> Dict[str, Any]:
            cleaned = dict(ref)
            cleaned["name"] = redacted_name
            cleaned["email"] = redacted_email
            return cleaned

        cursor = collection.find({
            "$or": [
                {"created_by.user_id": user_id},
                {"created_by.email": norm_email},
                {"assigned_to.user_id": user_id},
                {"assigned_to.email": norm_email},
                {"notes.author.user_id": user_id},
                {"notes.author.email": norm_email},
                {"timeline.performed_by.user_id": user_id},
                {"timeline.performed_by.email": norm_email},
                {"timeline.metadata.assigned_to.user_id": user_id},
                {"timeline.metadata.assigned_to.email": norm_email},
                {"resolution.resolved_by.user_id": user_id},
                {"resolution.resolved_by.email": norm_email},
                {"investigation_checklist": {"$exists": True, "$ne": {}}},
            ]
        })

        updated_cases = 0
        async for case_doc in cursor:
            updates: Dict[str, Any] = {}

            if _matches_ref(case_doc.get("created_by")):
                updates["created_by"] = _scrub_ref(case_doc["created_by"])

            if _matches_ref(case_doc.get("assigned_to")):
                updates["assigned_to"] = _scrub_ref(case_doc["assigned_to"])

            res = case_doc.get("resolution")
            if isinstance(res, dict) and _matches_ref(res.get("resolved_by")):
                new_res = dict(res)
                new_res["resolved_by"] = _scrub_ref(res["resolved_by"])
                updates["resolution"] = new_res

            notes = case_doc.get("notes")
            if isinstance(notes, list):
                notes_changed = False
                new_notes = []
                for note in notes:
                    if isinstance(note, dict) and _matches_ref(note.get("author")):
                        n_copy = dict(note)
                        n_copy["author"] = _scrub_ref(note["author"])
                        new_notes.append(n_copy)
                        notes_changed = True
                    else:
                        new_notes.append(note)
                if notes_changed:
                    updates["notes"] = new_notes

            timeline = case_doc.get("timeline")
            if isinstance(timeline, list):
                tl_changed = False
                new_tl = []
                for evt in timeline:
                    if not isinstance(evt, dict):
                        new_tl.append(evt)
                        continue
                    e_copy = dict(evt)
                    if _matches_ref(evt.get("performed_by")):
                        e_copy["performed_by"] = _scrub_ref(evt["performed_by"])
                        tl_changed = True
                    meta = evt.get("metadata")
                    if isinstance(meta, dict) and _matches_ref(meta.get("assigned_to")):
                        m_copy = dict(meta)
                        m_copy["assigned_to"] = _scrub_ref(meta["assigned_to"])
                        e_copy["metadata"] = m_copy
                        tl_changed = True
                    new_tl.append(e_copy)
                if tl_changed:
                    updates["timeline"] = new_tl

            checklist = case_doc.get("investigation_checklist")
            if isinstance(checklist, dict) and checklist:
                chk_changed = False
                new_chk = dict(checklist)
                for step_key, item in checklist.items():
                    if isinstance(item, dict) and _matches_ref(item.get("updated_by")):
                        item_copy = dict(item)
                        item_copy["updated_by"] = _scrub_ref(item["updated_by"])
                        new_chk[step_key] = item_copy
                        chk_changed = True
                if chk_changed:
                    updates["investigation_checklist"] = new_chk

            if updates:
                await collection.update_one({"_id": case_doc["_id"]}, {"$set": updates})
                updated_cases += 1

        return updated_cases


case_repository = CaseRepository()


class CaseBriefRepository:
    """Repository handling persistence and retrieval of AI investigation briefs."""

    def __init__(self):
        self.collection_name = "case_investigation_briefs"

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    async def save_brief(self, brief_doc: Dict[str, Any]) -> Dict[str, Any]:
        """Saves or updates an investigation brief for a case."""
        col = self._get_collection()
        case_id = brief_doc["case_id"]
        update_data = {k: v for k, v in brief_doc.items() if k != "_id"}
        await col.update_one(
            {"case_id": case_id},
            {"$set": update_data},
            upsert=True,
        )
        saved = await self.get_brief_by_case_id(case_id)
        return saved if saved is not None else brief_doc

    async def get_brief_by_case_id(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves the investigation brief for a given case_id."""
        col = self._get_collection()
        doc = await col.find_one({"case_id": case_id})
        if doc and "_id" in doc:
            doc["_id"] = str(doc["_id"])
        return doc

    async def delete_brief(self, case_id: str) -> bool:
        """Deletes the investigation brief for a given case_id."""
        col = self._get_collection()
        result = await col.delete_one({"case_id": case_id})
        return result.deleted_count > 0

    async def delete_simulated_case_briefs(self) -> int:
        """Deletes only simulated case investigation briefs marked with is_simulated=True or source='SIMULATOR'.
        
        Guarantees that production CERT investigation briefs are never removed.
        """
        col = self._get_collection()
        res = await col.delete_many({
            "$or": [
                {"is_simulated": True},
                {"source": "SIMULATOR"},
            ]
        })
        return res.deleted_count


case_brief_repository = CaseBriefRepository()


class RAGDocumentRepository:
    """Repository handling persistence of RAG documents, chunks, and metadata."""

    def __init__(self):
        self.doc_collection_name = "rag_documents"
        self.chunk_collection_name = "rag_chunks"

    def _get_doc_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.doc_collection_name]

    def _get_chunk_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.chunk_collection_name]

    async def save_document(self, doc_data: Dict[str, Any]) -> Dict[str, Any]:
        """Upserts a document record by document_id."""
        col = self._get_doc_collection()
        doc_id = doc_data["document_id"]
        update_data = {k: v for k, v in doc_data.items() if k != "_id"}
        await col.update_one({"document_id": doc_id}, {"$set": update_data}, upsert=True)
        saved = await self.get_document_by_id(doc_id)
        return saved if saved is not None else doc_data

    async def get_document_by_id(self, document_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves document metadata by document_id."""
        col = self._get_doc_collection()
        doc = await col.find_one({"document_id": document_id})
        if doc and "_id" in doc:
            doc["_id"] = str(doc["_id"])
        return doc

    async def get_document_by_checksum(self, checksum: str) -> Optional[Dict[str, Any]]:
        """Finds existing document by exact content SHA-256 checksum."""
        col = self._get_doc_collection()
        doc = await col.find_one({"checksum": checksum})
        if doc and "_id" in doc:
            doc["_id"] = str(doc["_id"])
        return doc

    async def list_documents(
        self,
        category: Optional[str] = None,
        skip: int = 0,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        """Lists active documents, optionally filtered by category."""
        col = self._get_doc_collection()
        query: Dict[str, Any] = {"$or": [{"status": "ACTIVE"}, {"status": {"$exists": False}}]}
        if category:
            query["category"] = {"$regex": f"^{re.escape(category)}$", "$options": "i"}
        cursor = col.find(query).sort("created_at", -1).skip(skip).limit(limit)
        results = await cursor.to_list(limit)
        for d in results:
            if "_id" in d:
                d["_id"] = str(d["_id"])
        return results

    async def delete_document(self, document_id: str) -> Dict[str, Any]:
        """Deletes document metadata and associated chunks."""
        col = self._get_doc_collection()
        chunk_col = self._get_chunk_collection()
        res_doc = await col.delete_one({"document_id": document_id})
        res_chunks = await chunk_col.delete_many({"document_id": document_id})
        return {
            "deleted": res_doc.deleted_count > 0,
            "document_id": document_id,
            "chunks_deleted": res_chunks.deleted_count
        }

    async def save_chunks(self, chunks: List[Dict[str, Any]]) -> int:
        """Saves a batch of chunks for a document."""
        if not chunks:
            return 0
        col = self._get_chunk_collection()
        for c in chunks:
            c_id = c["chunk_id"]
            u_data = {k: v for k, v in c.items() if k != "_id"}
            await col.update_one({"chunk_id": c_id}, {"$set": u_data}, upsert=True)
        return len(chunks)

    async def get_chunks(
        self,
        filter_query: Optional[Dict[str, Any]] = None,
        document_id: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 5000,
        skip: int = 0
    ) -> List[Dict[str, Any]]:
        """Retrieves chunks matching optional query filter or parameters."""
        col = self._get_chunk_collection()
        q = dict(filter_query or {})
        if document_id:
            q["document_id"] = document_id
        if category:
            q["category"] = {"$regex": f"^{re.escape(category)}$", "$options": "i"}

        cursor = col.find(q).sort("chunk_index", 1).skip(skip).limit(limit)
        results = await cursor.to_list(limit)
        for r in results:
            if "_id" in r:
                r["_id"] = str(r["_id"])
        return results

    async def count_documents_and_chunks(self) -> Dict[str, int]:
        """Returns counts of active documents and indexed chunks."""
        doc_col = self._get_doc_collection()
        chunk_col = self._get_chunk_collection()
        n_docs = await doc_col.count_documents({"$or": [{"status": "ACTIVE"}, {"status": {"$exists": False}}]})
        n_chunks = await chunk_col.count_documents({})
        return {"documents": n_docs, "chunks": n_chunks}


rag_repository = RAGDocumentRepository()


class RevokedTokenRepository:
    """Repository persisting revoked JWT IDs and account-level session revocations."""

    def __init__(self, collection_name: str = "revoked_tokens"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    async def revoke_user_tokens(
        self,
        user_id: str,
        jti: Optional[str] = None,
        reason: str = "SESSION_REVOKED",
    ) -> None:
        """Records account-level timestamp revocation and optional specific jti revocation."""
        collection = self._get_collection()
        now_ts = datetime.now(timezone.utc).timestamp()
        await collection.update_one(
            {"type": "user_revocation", "user_id": user_id},
            {
                "$set": {
                    "type": "user_revocation",
                    "user_id": user_id,
                    "revoked_before_ts": now_ts,
                    "reason": reason,
                    "updated_at": datetime.now(timezone.utc),
                }
            },
            upsert=True,
        )
        if jti:
            await collection.update_one(
                {"type": "jti_revocation", "jti": jti},
                {
                    "$set": {
                        "type": "jti_revocation",
                        "jti": jti,
                        "user_id": user_id,
                        "reason": reason,
                        "revoked_at": datetime.now(timezone.utc),
                    }
                },
                upsert=True,
            )

    async def revoke_jti(self, jti: str, user_id: Optional[str] = None, reason: str = "LOGOUT") -> None:
        """Revokes an individual JWT token identifier."""
        if not jti:
            return
        collection = self._get_collection()
        await collection.update_one(
            {"type": "jti_revocation", "jti": jti},
            {
                "$set": {
                    "type": "jti_revocation",
                    "jti": jti,
                    "user_id": user_id,
                    "reason": reason,
                    "revoked_at": datetime.now(timezone.utc),
                }
            },
            upsert=True,
        )

    async def is_revoked(
        self,
        user_id: Optional[str] = None,
        jti: Optional[str] = None,
        token_iat: Any = None,
    ) -> bool:
        """Checks whether a specific JWT jti or user session predates revocation."""
        collection = self._get_collection()
        if jti:
            jti_doc = await collection.find_one({"type": "jti_revocation", "jti": jti})
            if jti_doc:
                return True

        if user_id:
            user_rev = await collection.find_one({"type": "user_revocation", "user_id": user_id})
            if user_rev:
                rev_ts = float(user_rev.get("revoked_before_ts") or 0.0)
                if token_iat is None:
                    return True
                try:
                    if isinstance(token_iat, datetime):
                        iat_ts = token_iat.timestamp()
                    else:
                        iat_ts = float(token_iat)
                    if iat_ts <= rev_ts + 0.001:
                        return True
                except (TypeError, ValueError):
                    return True
        return False


class SecurityAuditRepository:
    """Repository persisting non-PII security lifecycle audit log events."""

    def __init__(self, collection_name: str = "security_audit_logs"):
        self.collection_name = collection_name

    def _get_collection(self):
        if not db_manager.is_ready or db_manager.db is None:
            raise DatabaseNotAvailableException("MongoDB connection is not available.")
        return db_manager.db[self.collection_name]

    async def log_event(self, event_type: str, actor_ref: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Appends an immutable security audit event (never stores credentials or PII)."""
        import uuid
        collection = self._get_collection()
        now = datetime.now(timezone.utc)
        doc = {
            "event_id": f"AUD_{uuid.uuid4().hex[:12].upper()}",
            "event_type": event_type,
            "actor_ref": actor_ref,
            "timestamp": now,
            "details": details or {},
        }
        await collection.insert_one(doc)
        doc.pop("_id", None)
        return doc


revoked_token_repository = RevokedTokenRepository()
security_audit_repository = SecurityAuditRepository()