"""Real-Time SOC WebSocket Endpoint for Live Threat Alerts.

Provides authenticated streaming of new detection events and alert status updates
to connected SOC dashboards. Enforces JWT authentication and RBAC.
"""

import logging
from typing import Optional, Dict, Any
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query, status
import jwt

from app.core.security import decode_access_token
from app.db.repositories import user_repository, revoked_token_repository
from app.services.realtime_service import realtime_service

logger = logging.getLogger("insider_threat.websocket")

router = APIRouter(tags=["WebSocket"])


async def authenticate_websocket(websocket: WebSocket, token: Optional[str]) -> Optional[Dict[str, Any]]:
    """Validates the JWT token from query parameter or authorization header.
    
    Returns user document if valid and active; None otherwise.
    """
    # 1. Check query parameter or Authorization header
    if not token:
        auth_header = websocket.headers.get("authorization")
        if auth_header:
            parts = auth_header.strip().split()
            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1]

    if not token:
        logger.warning("WebSocket rejected: Missing authentication token.")
        return None

    # 2. Decode and validate JWT
    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        email = payload.get("email")
        jti = payload.get("jti")
        token_iat = payload.get("iat")
        if not user_id and not email:
            logger.warning("WebSocket rejected: Token missing sub/email.")
            return None
    except (jwt.ExpiredSignatureError, jwt.PyJWTError) as err:
        logger.warning("WebSocket rejected: Token validation error (%s).", err)
        return None

    # 3. Verify token is not revoked & user exists in database
    try:
        if await revoked_token_repository.is_revoked(user_id=user_id, jti=jti, token_iat=token_iat):
            logger.warning("WebSocket rejected: Token session has been revoked.")
            return None

        user = None
        if user_id:
            user = await user_repository.get_by_id(user_id)
            if not user and "@" in str(user_id):
                user = await user_repository.get_by_email(email or str(user_id))
        elif email:
            user = await user_repository.get_by_email(email)

        if not user or not user.get("is_active", True):
            logger.warning("WebSocket rejected: User inactive or not found.")
            return None

        return user
    except Exception as exc:
        logger.error("WebSocket auth error checking user repository: %s", exc)
        return None


@router.websocket("/ws/alerts")
async def websocket_alerts_endpoint(
    websocket: WebSocket,
    token: Optional[str] = Query(None, description="JWT Bearer token for authentication"),
):
    """Protected WebSocket endpoint delivering live alert events to SOC operators.
    
    Authentication is required via query param `?token=<jwt>` or Authorization header.
    Unauthenticated or unauthorized connections are rejected with code 1008 (Policy Violation).
    """
    user = await authenticate_websocket(websocket, token)
    if not user:
        # Close connection immediately with 1008 Policy Violation
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Unauthorized")
        return

    # Accept and register client in the in-process ConnectionManager
    await realtime_service.connect(websocket, user)

    try:
        # Send initial connected greeting
        await websocket.send_json({
            "type": "CONNECTION_ESTABLISHED",
            "message": "Connected to SentinelAI Real-Time Threat Stream",
            "user": {
                "user_id": user.get("user_id"),
                "email": user.get("email"),
                "role": user.get("role"),
            },
        })

        # Keep connection open and listen for any incoming client messages (e.g. heartbeat ping)
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        logger.debug("WebSocket client disconnected normally.")
    except Exception as exc:
        logger.debug("WebSocket exception encountered: %s", exc)
    finally:
        await realtime_service.disconnect(websocket)
