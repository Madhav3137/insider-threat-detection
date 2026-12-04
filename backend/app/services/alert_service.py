"""Alert Service for Managing the Lifecycle of Insider Threat Anomaly Alerts.

Handles alert creation, deduplication, search/filtering, pagination,
status progression, metrics aggregation, and AI incident explanation integration.
"""

import math
import logging
from typing import Dict, Any, List, Optional, Tuple

from app.db.repositories import (
    alert_repository,
    incident_brief_repository,
    DatabaseNotAvailableException,
)
from app.services.gemini_service import gemini_service

logger = logging.getLogger("insider_threat.alert_service")

ALLOWED_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}


class AlertService:
    """Manages business logic and lifecycle for anomaly alerts."""

    def __init__(self, repo: Any = alert_repository, brief_repo: Any = incident_brief_repository):
        self.repo = repo
        self.brief_repo = brief_repo

    async def create_alert(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Creates or upserts an anomaly alert, preventing duplicate records."""
        # Ensure status is valid
        status = alert_data.get("status", "OPEN").upper()
        if status not in ALLOWED_STATUSES:
            status = "OPEN"
        alert_data["status"] = status

        persisted = await self.repo.create_or_update_alert(alert_data)
        upsert_action = (
            persisted.pop("_upsert_action", "inserted")
            if isinstance(persisted, dict)
            else "inserted"
        )

        # Broadcast NEW_ALERT only on genuine insert; emit ALERT_UPDATE on meaningful modification
        try:
            from app.services.realtime_service import realtime_service
            if upsert_action == "inserted":
                await realtime_service.broadcast_new_alert(persisted)
            elif upsert_action == "updated":
                await realtime_service.broadcast_alert_updated(persisted)
        except Exception as exc:
            logger.warning("Failed to broadcast real-time alert: %s", exc)

        return persisted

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
    ) -> Dict[str, Any]:
        """Retrieves paginated and filtered alerts with pagination metadata."""
        limit = max(1, min(limit, 100))
        page = max(1, page)

        repo_kwargs: Dict[str, Any] = {
            "status": status,
            "severity": severity,
            "user_id": user_id,
            "start_date": start_date,
            "end_date": end_date,
            "page": page,
            "limit": limit,
        }
        if is_anomaly is not None:
            repo_kwargs["is_anomaly"] = is_anomaly

        items, total = await self.repo.get_alerts(**repo_kwargs)

        pages = math.ceil(total / limit) if total > 0 else 1
        return {
            "items": items,
            "total": total,
            "page": page,
            "limit": limit,
            "pages": pages,
        }

    async def get_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single alert by ID."""
        return await self.repo.get_alert_by_id(alert_id)

    async def update_alert_status(self, alert_id: str, new_status: str) -> Optional[Dict[str, Any]]:
        """Updates the investigative status of an alert."""
        new_status = new_status.upper().strip()
        if new_status not in ALLOWED_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Allowed statuses: {sorted(ALLOWED_STATUSES)}")

        updated = await self.repo.update_status(alert_id, new_status)
        if updated:
            try:
                from app.services.realtime_service import realtime_service
                await realtime_service.broadcast_alert_status_updated(alert_id, new_status)
            except Exception as exc:
                logger.warning("Failed to broadcast alert status update: %s", exc)

        return updated

    async def get_alert_stats(self) -> Dict[str, Any]:
        """Retrieves aggregate metrics across all alerts."""
        return await self.repo.get_stats()

    async def explain_alert(self, alert_id: str, regenerate: bool = False) -> Dict[str, Any]:
        """Explains an existing alert using Gemini AI (or deterministic fallback) and persists the brief."""
        alert = await self.repo.get_alert_by_id(alert_id)
        if not alert:
            return {
                "success": False,
                "error": f"Alert '{alert_id}' not found.",
            }

        user_id = alert["user_id"]
        date = alert["date"]
        model_version = alert.get("model_version", "v1.0-primary-20feat")

        if not regenerate:
            # 1. Check if alert already has a cached brief
            if alert.get("incident_brief"):
                return {
                    "success": True,
                    "source": "cached",
                    "incident_brief": alert["incident_brief"],
                }

            # 2. Check if brief exists in incident_briefs collection
            cached_doc = await self.brief_repo.get_brief(user_id, date, model_version)
            if cached_doc and "brief" in cached_doc:
                return {
                    "success": True,
                    "source": "cached",
                    "incident_brief": cached_doc["brief"],
                }

        # 3. Call Gemini Threat Explainer (bypassing cache when regenerate=True)
        result = await gemini_service.explain_incident(
            user_id=user_id,
            date=date,
            anomaly_score=float(alert.get("anomaly_score", 0.0)),
            features=alert.get("features", {}),
            deviations=alert.get("behavioral_deviations", []),
            model_version=model_version,
            force_regenerate=regenerate,
        )

        brief_dict = result["incident_brief"]
        source = result.get("source", "gemini")

        # 4. Persist in incident_briefs collection
        await self.brief_repo.save_brief(
            user_id=user_id,
            date=date,
            model_version=model_version,
            brief_data=brief_dict,
            source=source,
        )

        # 5. Attach to the alert document
        alert["incident_brief"] = brief_dict
        await self.repo.create_or_update_alert(alert)

        return {
            "success": True,
            "source": source,
            "incident_brief": brief_dict,
        }


alert_service = AlertService()
