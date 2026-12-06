"""Authentication and Authorization Dependencies for FastAPI.

Validates JWT bearer tokens, enforces account active status,
and provides role-based access control (RBAC) gates for routes.
"""

import logging
from typing import List, Dict, Any, Optional
from fastapi import Depends, HTTPException, status, Header
from fastapi.security import OAuth2PasswordBearer
import jwt

from app.core.security import decode_access_token
from app.db.repositories import (
    user_repository,
    revoked_token_repository,
    DatabaseNotAvailableException,
)

logger = logging.getLogger("insider_threat.deps")

# OAuth2 scheme with optional auto_error for flexible header extraction
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


async def get_current_user(
    token_from_scheme: Optional[str] = Depends(oauth2_scheme),
    authorization: Optional[str] = Header(None),
) -> Dict[str, Any]:
    """Validates the incoming JWT access token and returns the authenticated user record."""
    token = token_from_scheme
    if not token and authorization:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1]

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required. Please log in.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        email = payload.get("email")
        jti = payload.get("jti")
        token_iat = payload.get("iat")

        if not user_id and not email:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or corrupted authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        if await revoked_token_repository.is_revoked(user_id=user_id, jti=jti, token_iat=token_iat):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication session has been revoked. Please log in again.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        user = None
        if user_id:
            user = await user_repository.get_by_id(user_id)
            if not user and "@" in str(user_id):
                # Support legacy/test tokens whose sub claim is an email address;
                # never fall back for USR_* subject IDs so deleted tokens cannot match re-registered accounts.
                user = await user_repository.get_by_email(email or str(user_id))
        elif email:
            user = await user_repository.get_by_email(email)

        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account associated with this token not found.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not user.get("is_active", True):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account is deactivated. Contact an administrator.",
            )

        if user.get("email_verified", True) is False:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Email address is not verified. Please verify your account.",
            )

        return user
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot verify authentication.",
        )


def require_roles(allowed_roles: List[str]):
    """Returns a dependency verifying that the authenticated user possesses one of the allowed roles."""
    norm_allowed = [r.upper() for r in allowed_roles]

    async def role_checker(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        user_role = current_user.get("role", "").upper()
        if user_role not in norm_allowed:
            logger.warning(
                "Access denied for user %s (role: %s). Required roles: %s",
                current_user.get("user_id"),
                user_role,
                norm_allowed,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role: {', '.join(norm_allowed)}.",
            )
        return current_user

    return role_checker
