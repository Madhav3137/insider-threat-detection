"""Real-Time Event Manager & WebSocket Connection Service for SOC Dashboard.

Maintains active WebSocket connections, handles client lifecycle, and broadcasts
security alert notifications and status mutations without third-party brokers (Redis/Kafka).
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Set, Optional
from fastapi import WebSocket

logger = logging.getLogger("insider_threat.realtime")


class RealtimeService:
    """Manages active WebSocket client connections and event broadcasting."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()
        self._connection_metadata: Dict[WebSocket, Dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    @property
    def connection_count(self) -> int:
        """Returns the number of active connected clients."""
        return len(self.active_connections)

    async def connect(self, websocket: WebSocket, user: Optional[Dict[str, Any]] = None) -> None:
        """Registers and accepts an authenticated WebSocket connection."""
        await websocket.accept()
        async with self._lock:
            self.active_connections.add(websocket)
            if user:
                self._connection_metadata[websocket] = {
                    "user_id": user.get("user_id"),
                    "email": user.get("email"),
                    "role": user.get("role"),
                    "connected_at": datetime.now(timezone.utc).isoformat(),
                }
        logger.info(
            "WebSocket client connected. User: %s (%s). Total active: %d",
            user.get("email") if user else "anonymous",
            user.get("role") if user else "unknown",
            len(self.active_connections),
        )

    async def disconnect(self, websocket: WebSocket) -> None:
        """Unregisters a disconnected WebSocket safely without raising errors."""
        async with self._lock:
            self.active_connections.discard(websocket)
            self._connection_metadata.pop(websocket, None)
        logger.info("WebSocket client disconnected. Total active: %d", len(self.active_connections))

    async def _safe_send(self, websocket: WebSocket, payload: Dict[str, Any]) -> Optional[WebSocket]:
        """Sends a JSON payload to a single WebSocket. Returns websocket if failed."""
        try:
            await websocket.send_json(payload)
            return None
        except Exception as exc:
            logger.debug("Failed sending to client: %s. Marking for eviction.", exc)
            return websocket

    async def broadcast(self, payload: Dict[str, Any]) -> int:
        """Broadcasts a payload to all connected clients.
        
        Removes disconnected or failed sockets automatically to avoid blocking
        or crashing remaining clients. Returns count of successfully messaged clients.
        """
        if not self.active_connections:
            return 0

        async with self._lock:
            sockets = list(self.active_connections)

        if not sockets:
            return 0

        # Concurrently dispatch to all active sockets
        results = await asyncio.gather(
            *[self._safe_send(ws, payload) for ws in sockets],
            return_exceptions=True,
        )

        dead_sockets = [sockets[i] for i, res in enumerate(results) if res is not None]
        if dead_sockets:
            async with self._lock:
                for dead_ws in dead_sockets:
                    self.active_connections.discard(dead_ws)
                    self._connection_metadata.pop(dead_ws, None)
            logger.info("Cleaned up %d disconnected WebSocket clients.", len(dead_sockets))

        successful = len(sockets) - len(dead_sockets)
        return successful

    def _build_alert_event_payload(self, event_type: str, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Formats an alert WebSocket event payload with non-sensitive telemetry summaries."""
        is_anomaly = bool(alert_data.get("is_anomaly", False))
        alert_type = alert_data.get("alert_type") or (
            "ANOMALY_ALERT" if is_anomaly else "INFORMATIONAL_OBSERVATION"
        )
        default_reason = (
            "Anomalous behavioral activity detected by Isolation Forest"
            if is_anomaly
            else "Elevated behavioral score observation (below model anomaly threshold)"
        )
        return {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert": {
                "alert_id": alert_data.get("alert_id"),
                "user_id": alert_data.get("user_id"),
                "date": alert_data.get("date"),
                "source": alert_data.get("source", "SIMULATOR"),
                "severity": alert_data.get("severity", "LOW"),
                "anomaly_score": round(float(alert_data.get("anomaly_score", 0.0)), 2),
                "is_anomaly": is_anomaly,
                "alert_type": alert_type,
                "is_simulated": bool(alert_data.get("is_simulated", False)),
                "user_type": alert_data.get("user_type", "SIMULATED"),
                "status": alert_data.get("status", "OPEN"),
                "summary_reason": (
                    alert_data.get("summary_reason")
                    or alert_data.get("scenario_name")
                    or default_reason
                ),
                "behavioral_deviations": (alert_data.get("behavioral_deviations") or [])[:5],
            },
        }

    async def broadcast_new_alert(self, alert_data: Dict[str, Any]) -> int:
        """Broadcasts a NEW_ALERT event for genuinely inserted alerts."""
        payload = self._build_alert_event_payload("NEW_ALERT", alert_data)
        logger.info(
            "Broadcasting NEW_ALERT [type=%s, is_anomaly=%s, alert_id=%s, user=%s, severity=%s, source=%s] to %d clients",
            payload["alert"]["alert_type"],
            payload["alert"]["is_anomaly"],
            payload["alert"]["alert_id"],
            payload["alert"]["user_id"],
            payload["alert"]["severity"],
            payload["alert"]["source"],
            len(self.active_connections),
        )
        return await self.broadcast(payload)

    async def broadcast_alert_updated(self, alert_data: Dict[str, Any]) -> int:
        """Broadcasts an ALERT_UPDATE event when an existing alert is meaningfully updated."""
        payload = self._build_alert_event_payload("ALERT_UPDATE", alert_data)
        logger.info(
            "Broadcasting ALERT_UPDATE [type=%s, is_anomaly=%s, alert_id=%s, user=%s, severity=%s, source=%s] to %d clients",
            payload["alert"]["alert_type"],
            payload["alert"]["is_anomaly"],
            payload["alert"]["alert_id"],
            payload["alert"]["user_id"],
            payload["alert"]["severity"],
            payload["alert"]["source"],
            len(self.active_connections),
        )
        return await self.broadcast(payload)

    async def broadcast_alert_status_updated(self, alert_id: str, new_status: str) -> int:
        """Broadcasts an ALERT_STATUS_UPDATED event."""
        payload = {
            "type": "ALERT_STATUS_UPDATED",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert_id": alert_id,
            "new_status": new_status,
        }
        logger.info(
            "Broadcasting ALERT_STATUS_UPDATED [alert_id=%s, new_status=%s] to %d clients",
            alert_id,
            new_status,
            len(self.active_connections),
        )
        return await self.broadcast(payload)

    async def broadcast_event(self, event_type: str, data: Dict[str, Any]) -> int:
        """Generic event broadcast utility."""
        payload = {
            "type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **data,
        }
        return await self.broadcast(payload)


realtime_service = RealtimeService()
