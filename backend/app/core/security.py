"""Security and Cryptographic Utilities for Authentication and RBAC.

Implements bcrypt password hashing, timing-safe verification,
and PyJWT JSON Web Token encoding/decoding.
"""

import hashlib
import hmac
import logging
import secrets
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, Optional
import bcrypt
import jwt

from app.core.config import settings

logger = logging.getLogger("insider_threat.security")


def hash_password(plain_password: str) -> str:
    """Hashes a plaintext password using bcrypt with random salt."""
    if not plain_password:
        raise ValueError("Password cannot be empty.")
    password_bytes = plain_password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plaintext password against a stored bcrypt hash."""
    if not plain_password or not hashed_password:
        return False
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except Exception as e:
        logger.warning("Error verifying password hash: %s", str(e))
        return False


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Generates a signed JWT access token with expiration."""
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({
        "exp": expire,
        "iat": now,
        "jti": str(uuid.uuid4()),
    })
    encoded_jwt = jwt.encode(
        to_encode,
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded_jwt


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decodes and validates a signed JWT token.
    
    Raises jwt.PyJWTError if token is invalid, expired, or corrupted.
    """
    return jwt.decode(
        token,
        settings.JWT_SECRET,
        algorithms=[settings.JWT_ALGORITHM],
    )


def generate_numeric_otp(length: int = 6) -> str:
    """Generates a cryptographically secure zero-padded numeric OTP."""
    if length < 4 or length > 10:
        raise ValueError("OTP length must be between 4 and 10 digits.")
    return f"{secrets.randbelow(10 ** length):0{length}d}"


def generate_otp_salt() -> str:
    """Generates a random per-OTP 128-bit salt."""
    return secrets.token_hex(16)


def hash_otp(email: str, otp: str, salt: str) -> str:
    """Computes a keyed HMAC-SHA256 digest using dedicated OTP_HASH_SECRET."""
    norm_email = email.strip().lower()
    clean_otp = otp.strip()
    message = f"{norm_email}:{salt}:{clean_otp}".encode("utf-8")
    secret_bytes = settings.OTP_HASH_SECRET.encode("utf-8")
    return hmac.new(secret_bytes, message, hashlib.sha256).hexdigest()


def verify_otp_hash(email: str, otp: str, salt: str, expected_hash: str) -> bool:
    """Performs constant-time comparison of an OTP candidate against stored HMAC-SHA256 hash."""
    if not email or not otp or not salt or not expected_hash:
        return False
    candidate = hash_otp(email, otp, salt)
    return hmac.compare_digest(candidate, expected_hash)
