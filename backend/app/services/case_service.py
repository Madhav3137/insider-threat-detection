"""Case & Incident Management Service for SentinelAI SOC Operations.

Orchestrates case lifecycles, structured state transitions, deterministic case ID
generation, alert linkage, timeline audit recording, and real-time WebSocket broadcasting.
"""

import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from app.db.repositories import (
    case_repository,
    alert_repository,
    user_repository,
    case_brief_repository,
    DatabaseNotAvailableException,
)
from app.services.realtime_service import realtime_service
from app.models.schemas import (
    CaseCreateRequest,
    CaseFromAlertRequest,
    CaseStatusUpdateRequest,
    CaseAssignRequest,
    CaseNoteCreateRequest,
    CaseResolveRequest,
    CaseReopenRequest,
)

logger = logging.getLogger("insider_threat.case_service")

# Standard SOC Resolution Classifications
VALID_RESOLUTION_TYPES = [
    "BENIGN",
    "FALSE_POSITIVE",
    "CONFIRMED_INCIDENT",
    "ACCOUNT_COMPROMISE",
    "POLICY_VIOLATION",
    "UNDETERMINED",
]

# Valid Case State Machine Transitions
VALID_TRANSITIONS = {
    "OPEN": ["INVESTIGATING"],
    "INVESTIGATING": ["RESOLVED"],
    "RESOLVED": ["CLOSED", "INVESTIGATING"],
    "CLOSED": ["INVESTIGATING", "OPEN"],
}


class CaseService:
    """Enterprise SOC Case and Incident Management Service."""

    def __init__(self):
        self.repo = case_repository

    @staticmethod
    def _user_to_ref(user: Dict[str, Any]) -> Dict[str, str]:
        """Formats an authenticated user dictionary into a compact CaseUserRef."""
        return {
            "user_id": str(user.get("user_id") or user.get("sub") or "SYSTEM"),
            "email": str(user.get("email") or "system@sentinel.ai"),
            "name": str(user.get("name") or user.get("email") or "SOC Operator"),
            "role": str(user.get("role") or ""),
        }

    @staticmethod
    def _classify_alert_source(alert: Dict[str, Any]) -> str:
        """Determines verified telemetry provenance for a single alert."""
        src = str(alert.get("source") or "").strip().upper()
        user_type = str(alert.get("user_type") or "").strip().upper()
        if bool(alert.get("is_simulated")) or src == "SIMULATOR" or user_type == "SIMULATED":
            return "SIMULATOR"
        if (
            src in {"CERT_INGESTION", "CERT"}
            or user_type == "CERT"
            or bool(alert.get("detection_id"))
            or bool(alert.get("ingestion_id"))
        ):
            return "CERT"
        return "UNVERIFIED"

    @staticmethod
    def _resolve_case_source(alert_sources: List[str]) -> Tuple[str, bool]:
        """Derives case source classification without labeling unlinked/unverified cases as CERT."""
        if not alert_sources:
            return "MANUAL", False
        unique = set(alert_sources)
        if unique == {"SIMULATOR"}:
            return "SIMULATOR", True
        if unique == {"CERT"}:
            return "CERT", False
        if "SIMULATOR" in unique and ("CERT" in unique or "UNVERIFIED" in unique):
            return "MIXED", False
        return "MANUAL", False

    @staticmethod
    def _normalize_legacy_unlinked_source(case: Dict[str, Any]) -> Dict[str, Any]:
        """Prevents legacy unlinked cases with stale source='CERT' from claiming CERT provenance."""
        if str(case.get("source", "")).upper() == "CERT" and not case.get("related_alert_ids"):
            case["source"] = "MANUAL"
            case["is_simulated"] = False
        return case

    async def create_case(
        self,
        request: CaseCreateRequest,
        creator: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Manually creates a new case linked to optional alerts and affected users."""
        creator_ref = self._user_to_ref(creator)
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        # 1. Verify related alerts exist and derive verified sources/provenance
        related_alert_ids = list(dict.fromkeys(request.related_alert_ids))  # deduplicate
        affected_users = set(u.strip() for u in request.affected_user_ids if u and u.strip())
        alert_sources = []
        detection_ids: List[str] = []
        ingestion_ids: List[str] = []

        for aid in related_alert_ids:
            alert = await alert_repository.get_alert_by_id(aid)
            if not alert:
                raise ValueError(f"Referenced alert '{aid}' does not exist in database.")
            if alert.get("user_id"):
                affected_users.add(str(alert["user_id"]))
            if alert.get("detection_id") and alert["detection_id"] not in detection_ids:
                detection_ids.append(str(alert["detection_id"]))
            if alert.get("ingestion_id") and alert["ingestion_id"] not in ingestion_ids:
                ingestion_ids.append(str(alert["ingestion_id"]))
            alert_sources.append(self._classify_alert_source(alert))

        # 2. Determine source classification (never defaults unlinked cases to CERT)
        case_source, case_is_sim = self._resolve_case_source(alert_sources)

        # 3. Generate deterministic atomic case ID
        case_id = await self.repo.generate_next_case_id(now_dt)

        # 4. Initialize creation timeline event
        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "CASE_CREATED",
            "timestamp": now_iso,
            "performed_by": creator_ref,
            "metadata": {
                "title": request.title,
                "severity": request.severity.upper(),
                "priority": request.priority.upper(),
                "initial_alerts_count": len(related_alert_ids),
                "related_alert_ids": related_alert_ids,
                "originating_detection_ids": detection_ids,
                "originating_ingestion_ids": ingestion_ids,
                "source": case_source,
            },
        }

        # 5. Build full case document
        case_doc = {
            "case_id": case_id,
            "title": request.title.strip(),
            "description": request.description.strip(),
            "severity": request.severity.upper(),
            "status": "OPEN",
            "priority": request.priority.upper(),
            "assigned_to": None,
            "created_by": creator_ref,
            "related_alert_ids": related_alert_ids,
            "affected_user_ids": sorted(list(affected_users)),
            "source": case_source,
            "is_simulated": case_is_sim,
            "tags": sorted(list(set(request.tags))),
            "notes": [],
            "timeline": [timeline_event],
            "investigation_checklist": {},
            "resolution": None,
            "created_at": now_iso,
            "updated_at": now_iso,
            "resolved_at": None,
            "closed_at": None,
        }

        created = await self.repo.create_case(case_doc)

        # 6. Broadcast real-time WebSocket event
        await realtime_service.broadcast({
            "type": "CASE_CREATED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "title": created["title"],
                "severity": created["severity"],
                "priority": created["priority"],
                "status": created["status"],
                "source": created["source"],
            },
        })

        return await self._populate_case_alerts(created)

    async def create_case_from_alert(
        self,
        alert_id: str,
        request: CaseFromAlertRequest,
        creator: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Initializes a case directly from an anomaly alert record."""
        # 1. Fetch alert
        alert = await alert_repository.get_alert_by_id(alert_id)
        if not alert:
            raise ValueError(f"Alert '{alert_id}' not found.")

        # 2. Check for duplicate open case linking the same alert
        existing_case = await self.repo.find_case_by_alert_id(alert_id)
        if existing_case:
            raise ValueError(
                f"Alert '{alert_id}' is already linked to active case '{existing_case['case_id']}'."
            )

        # 3. Construct automated case parameters without fabricating user IDs
        raw_user_id = str(alert.get("user_id") or "").strip()
        user_label = raw_user_id if raw_user_id else f"Alert {alert_id}"
        score = float(alert.get("anomaly_score") or 0.0)
        severity = alert.get("severity", "MEDIUM")

        title = (
            request.title.strip()
            if request.title and request.title.strip()
            else f"Insider Threat Investigation — {user_label}"
        )
        description = (
            request.description.strip()
            if request.description and request.description.strip()
            else (
                f"Automated SOC incident case generated from alert {alert_id}. "
                f"Observed entity '{user_label}' on {alert.get('date', 'N/A')} "
                f"with an anomaly score of {score:.1f} ({severity})."
            )
        )

        create_payload = CaseCreateRequest(
            title=title,
            description=description,
            severity=severity,
            priority=request.priority or "MEDIUM",
            related_alert_ids=[alert_id],
            affected_user_ids=[raw_user_id] if raw_user_id else [],
            tags=request.tags or ["alert-escalation"],
        )

        return await self.create_case(create_payload, creator)

    async def _populate_case_alerts(self, case: Dict[str, Any]) -> Dict[str, Any]:
        """Normalizes source classification and populates linked alert summaries in-memory."""
        self._normalize_legacy_unlinked_source(case)

        populated = []
        for aid in case.get("related_alert_ids") or []:
            alert = await alert_repository.get_alert_by_id(aid)
            if alert:
                populated.append({
                    "alert_id": alert.get("alert_id", aid),
                    "date": alert.get("date"),
                    "user_id": alert.get("user_id"),
                    "anomaly_score": alert.get("anomaly_score"),
                    "severity": alert.get("severity"),
                    "status": alert.get("status"),
                    "source": alert.get("source"),
                    "is_simulated": alert.get("is_simulated", False),
                    "detection_id": alert.get("detection_id"),
                    "ingestion_id": alert.get("ingestion_id"),
                })
        case["alerts_detail"] = populated
        case["related_alerts"] = populated
        return case

    async def get_case_detail(
        self, case_id: str, populate_alerts: bool = True
    ) -> Optional[Dict[str, Any]]:
        """Retrieves comprehensive case detail, optionally populating referenced alert records."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            return None

        if populate_alerts:
            return await self._populate_case_alerts(case)

        self._normalize_legacy_unlinked_source(case)
        return case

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
        """Lists cases with multi-attribute filtering and pagination."""
        res = await self.repo.list_cases(
            status_filter=status_filter,
            severity=severity,
            priority=priority,
            assigned_user_id=assigned_user_id,
            affected_user_id=affected_user_id,
            source=source,
            search=search,
            page=page,
            limit=limit,
        )
        for item in res.get("items", []):
            self._normalize_legacy_unlinked_source(item)
        return res

    async def update_status(
        self,
        case_id: str,
        target_status: str,
        operator: Dict[str, Any],
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes a validated state machine status transition."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        current_status = case.get("status", "OPEN").upper()
        target_status = target_status.strip().upper()

        if target_status not in ["OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"]:
            raise ValueError(f"Invalid status '{target_status}'. Must be OPEN, INVESTIGATING, RESOLVED, or CLOSED.")

        if target_status == current_status:
            return await self._populate_case_alerts(case)

        # Validate transition
        allowed = VALID_TRANSITIONS.get(current_status, [])
        if target_status not in allowed:
            raise ValueError(
                f"Invalid status transition from {current_status} to {target_status}. "
                f"Permitted next states: {allowed}."
            )

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "STATUS_CHANGE",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {
                "from_status": current_status,
                "to_status": target_status,
                "reason": reason or "Standard SOC analyst state transition",
            },
        }

        update_dict: Dict[str, Any] = {"status": target_status}
        if target_status == "CLOSED":
            update_dict["closed_at"] = now_iso

        # Append timeline and update status
        await self.repo.append_timeline_event(case_id, timeline_event)
        updated = await self.repo.update_case(case_id, update_dict)

        # Real-time WebSocket broadcast
        await realtime_service.broadcast({
            "type": "CASE_STATUS_CHANGED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "from_status": current_status,
                "to_status": target_status,
                "performed_by": operator_ref["name"],
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def assign_case(
        self,
        case_id: str,
        assigned_user_id: str,
        operator: Dict[str, Any],
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Assigns an analyst to a case and records audit event."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        assignee = await user_repository.get_by_id(assigned_user_id)
        if not assignee:
            # Fallback to email search
            assignee = await user_repository.get_by_email(assigned_user_id)
        if not assignee:
            raise ValueError(f"User '{assigned_user_id}' does not exist or is not a registered operator.")

        if not assignee.get("is_active", True):
            raise ValueError(f"User '{assigned_user_id}' is currently deactivated.")

        operator_ref = self._user_to_ref(operator)
        assignee_ref = self._user_to_ref(assignee)
        now_iso = datetime.now(timezone.utc).isoformat()

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "ASSIGNMENT",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {
                "assigned_to": assignee_ref,
                "notes": notes or "",
            },
        }

        await self.repo.append_timeline_event(case_id, timeline_event)
        updated = await self.repo.update_case(case_id, {"assigned_to": assignee_ref})

        await realtime_service.broadcast({
            "type": "CASE_ASSIGNED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "assigned_to": assignee_ref,
                "performed_by": operator_ref["name"],
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def add_note(
        self,
        case_id: str,
        text: str,
        operator: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Appends an immutable analyst note to the case history."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()
        note_id = str(uuid.uuid4())

        note = {
            "note_id": note_id,
            "text": text.strip(),
            "author": operator_ref,
            "created_at": now_iso,
        }

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "NOTE_ADDED",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {
                "note_id": note_id,
                "snippet": text.strip()[:80] + ("..." if len(text.strip()) > 80 else ""),
            },
        }

        updated = await self.repo.append_note(case_id, note, timeline_event)

        await realtime_service.broadcast({
            "type": "CASE_NOTE_ADDED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "note_id": note_id,
                "author": operator_ref["name"],
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def link_alert(
        self,
        case_id: str,
        alert_id: str,
        operator: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Links an alert to an active case, maintaining source segregation."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        alert = await alert_repository.get_alert_by_id(alert_id)
        if not alert:
            raise ValueError(f"Alert '{alert_id}' not found.")

        if alert_id in case.get("related_alert_ids", []):
            raise ValueError(f"Alert '{alert_id}' is already linked to case '{case_id}'.")

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()

        # Re-evaluate verified sources across linked alerts
        existing_sources = []
        for aid in case.get("related_alert_ids", []):
            ex_alert = await alert_repository.get_alert_by_id(aid)
            if ex_alert:
                existing_sources.append(self._classify_alert_source(ex_alert))

        existing_sources.append(self._classify_alert_source(alert))
        new_source, is_sim_flag = self._resolve_case_source(existing_sources)

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "ALERT_LINKED",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {
                "alert_id": alert_id,
                "user_id": alert.get("user_id"),
                "anomaly_score": alert.get("anomaly_score"),
                "severity": alert.get("severity"),
                "detection_id": alert.get("detection_id"),
                "ingestion_id": alert.get("ingestion_id"),
            },
        }

        updated = await self.repo.link_alert(
            case_id=case_id,
            alert_id=alert_id,
            affected_user_id=alert.get("user_id"),
            new_source=new_source,
            is_simulated=is_sim_flag,
            timeline_event=timeline_event,
        )

        await realtime_service.broadcast({
            "type": "ALERT_LINKED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "alert_id": alert_id,
                "source": new_source,
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def unlink_alert(
        self,
        case_id: str,
        alert_id: str,
        operator: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Unlinks an alert from a case without deleting the underlying alert."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        if alert_id not in case.get("related_alert_ids", []):
            raise ValueError(f"Alert '{alert_id}' is not linked to case '{case_id}'.")

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()

        # Recompute remaining verified sources and affected users
        remaining_alert_ids = [aid for aid in case.get("related_alert_ids", []) if aid != alert_id]
        remaining_sources: List[str] = []
        remaining_users = set()

        for aid in remaining_alert_ids:
            al = await alert_repository.get_alert_by_id(aid)
            if al:
                if al.get("user_id"):
                    remaining_users.add(al["user_id"])
                remaining_sources.append(self._classify_alert_source(al))

        new_source, is_sim_flag = self._resolve_case_source(remaining_sources)

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "ALERT_UNLINKED",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {"unlinked_alert_id": alert_id},
        }

        updated = await self.repo.unlink_alert(
            case_id=case_id,
            alert_id=alert_id,
            new_source=new_source,
            is_simulated=is_sim_flag,
            remaining_users=sorted(list(remaining_users)),
            timeline_event=timeline_event,
        )

        await realtime_service.broadcast({
            "type": "ALERT_UNLINKED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "unlinked_alert_id": alert_id,
                "source": new_source,
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def resolve_case(
        self,
        case_id: str,
        resolution_type: str,
        summary: str,
        operator: Dict[str, Any],
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Resolves a case with an analyst-determined finding classification."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        current_status = case.get("status", "OPEN").upper()
        if current_status not in ["OPEN", "INVESTIGATING"]:
            raise ValueError(f"Cannot resolve case in '{current_status}' status. Must be OPEN or INVESTIGATING.")

        res_type = resolution_type.strip().upper()
        if res_type not in VALID_RESOLUTION_TYPES:
            raise ValueError(
                f"Invalid resolution type '{res_type}'. Allowed types: {VALID_RESOLUTION_TYPES}."
            )

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()

        resolution_obj = {
            "resolution_type": res_type,
            "summary": summary.strip(),
            "resolved_by": operator_ref,
            "resolved_at": now_iso,
            "notes": notes or "",
        }

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "RESOLUTION",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {
                "resolution_type": res_type,
                "summary": summary.strip(),
                "notes": notes or "",
            },
        }

        update_payload: Dict[str, Any] = {
            "status": "RESOLVED",
            "resolution": resolution_obj,
            "resolved_at": now_iso,
        }

        await self.repo.append_timeline_event(case_id, timeline_event)
        updated = await self.repo.update_case(case_id, update_payload)

        await realtime_service.broadcast({
            "type": "CASE_RESOLVED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "resolution_type": res_type,
                "resolved_by": operator_ref["name"],
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def close_case(
        self,
        case_id: str,
        operator: Dict[str, Any],
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Closes a resolved case and records final audit event."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        current_status = case.get("status", "OPEN").upper()
        if current_status != "RESOLVED":
            raise ValueError(f"Case must be in RESOLVED status before it can be closed. Current: '{current_status}'.")

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "CASE_CLOSED",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {"notes": notes or "Final case archiving and closure."},
        }

        await self.repo.append_timeline_event(case_id, timeline_event)
        updated = await self.repo.update_case(case_id, {"status": "CLOSED", "closed_at": now_iso})

        await realtime_service.broadcast({
            "type": "CASE_CLOSED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "closed_by": operator_ref["name"],
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def reopen_case(
        self,
        case_id: str,
        reason: str,
        operator: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Reopens a closed or resolved case for further investigation."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        current_status = case.get("status", "OPEN").upper()
        if current_status not in ["RESOLVED", "CLOSED"]:
            raise ValueError(f"Only RESOLVED or CLOSED cases can be reopened. Current: '{current_status}'.")

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()

        timeline_event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "CASE_REOPENED",
            "timestamp": now_iso,
            "performed_by": operator_ref,
            "metadata": {
                "reopened_from": current_status,
                "reason": reason.strip(),
            },
        }

        await self.repo.append_timeline_event(case_id, timeline_event)
        updated = await self.repo.update_case(case_id, {"status": "INVESTIGATING"})

        await realtime_service.broadcast({
            "type": "CASE_STATUS_CHANGED",
            "timestamp": now_iso,
            "data": {
                "case_id": case_id,
                "from_status": current_status,
                "to_status": "INVESTIGATING",
                "performed_by": operator_ref["name"],
            },
        })

        return await self._populate_case_alerts(updated or case)

    async def get_case_stats(self) -> Dict[str, Any]:
        """Returns aggregated live case metrics from database."""
        return await self.repo.get_case_stats()

    @staticmethod
    def _format_checklist_response(case_id: str, checklist_map: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        items = dict(checklist_map or {})
        completed_count = sum(1 for item in items.values() if isinstance(item, dict) and item.get("completed"))
        return {
            "case_id": case_id,
            "items": items,
            "completed_count": completed_count,
            "total_tracked": len(items),
        }

    async def get_checklist(self, case_id: str) -> Dict[str, Any]:
        """Retrieves persisted investigation checklist state for a specific case."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")
        return self._format_checklist_response(case["case_id"], case.get("investigation_checklist"))

    async def update_checklist_step(
        self,
        case_id: str,
        step_index: int,
        completed: bool,
        operator: Dict[str, Any],
        step_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Persists completion status for an investigation checklist item against its case."""
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        operator_ref = self._user_to_ref(operator)
        now_iso = datetime.now(timezone.utc).isoformat()
        step_key = str(step_index)
        existing_items = case.get("investigation_checklist") or {}
        existing_entry = existing_items.get(step_key) if isinstance(existing_items, dict) else None

        resolved_step_text = step_text
        if resolved_step_text is None and isinstance(existing_entry, dict):
            resolved_step_text = existing_entry.get("step_text")
        if resolved_step_text is None:
            try:
                brief_doc = await case_brief_repository.get_brief_by_case_id(case["case_id"])
                brief_steps = (brief_doc or {}).get("brief", {}).get("recommended_investigation_steps") or []
                if isinstance(brief_steps, list) and 0 <= step_index < len(brief_steps):
                    resolved_step_text = str(brief_steps[step_index])
            except Exception:
                pass

        item_doc: Dict[str, Any] = {
            "step_index": step_index,
            "step_text": resolved_step_text,
            "completed": completed,
            "updated_at": now_iso,
            "updated_by": operator_ref,
        }

        updated = await self.repo.update_checklist_item(case["case_id"], step_key, item_doc)
        target = updated or case
        checklist_payload = target.get("investigation_checklist") or {}
        await realtime_service.broadcast({
            "type": "CASE_CHECKLIST_UPDATED",
            "timestamp": now_iso,
            "case_id": target["case_id"],
            "case": {
                "case_id": target["case_id"],
                "investigation_checklist": checklist_payload,
            },
        })
        return self._format_checklist_response(target["case_id"], checklist_payload)

    async def reconcile_checklist_for_steps(
        self, case_id: str, new_steps: Optional[List[str]]
    ) -> Dict[str, Any]:
        """Reconciles persisted checklist entries against regenerated brief steps.

        Preserves entries whose wording matches at the same index and clears stale
        entries whose step wording changed or no longer exists.
        """
        case = await self.repo.get_case_by_id(case_id)
        if not case:
            raise ValueError(f"Case '{case_id}' not found.")

        existing_items = case.get("investigation_checklist")
        if not isinstance(existing_items, dict) or not existing_items:
            return self._format_checklist_response(case["case_id"], {})

        normalized_steps = [str(step) for step in (new_steps or [])]
        reconciled: Dict[str, Any] = {}
        for idx, step_text in enumerate(normalized_steps):
            step_key = str(idx)
            entry = existing_items.get(step_key)
            if not isinstance(entry, dict):
                continue
            saved_text = entry.get("step_text")
            if isinstance(saved_text, str) and saved_text.strip() == step_text.strip():
                reconciled[step_key] = entry

        if reconciled == existing_items:
            return self._format_checklist_response(case["case_id"], existing_items)

        updated = await self.repo.replace_checklist(case["case_id"], reconciled)
        target = updated or case
        checklist_payload = target.get("investigation_checklist") or {}
        await realtime_service.broadcast({
            "type": "CASE_CHECKLIST_UPDATED",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "case_id": target["case_id"],
            "case": {
                "case_id": target["case_id"],
                "investigation_checklist": checklist_payload,
            },
        })
        return self._format_checklist_response(target["case_id"], checklist_payload)


case_service = CaseService()
