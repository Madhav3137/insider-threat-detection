"""Authentication & Email OTP Verification API Routes."""

import math
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, HTTPException, Header, status, Depends
from typing import Optional
import jwt
from app.core.config import settings
from app.models.schemas import (
    UserRegisterRequest,
    UserLoginRequest,
    UserResponse,
    TokenResponse,
    VerifyEmailRequest,
    ResendOtpRequest,
    ResendOtpResponse,
    DeleteAccountRequest,
    DeleteAccountResponse,
)
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    generate_numeric_otp,
    generate_otp_salt,
    hash_otp,
    verify_otp_hash,
)
from app.db.repositories import (
    user_repository,
    email_verification_repository,
    case_repository,
    revoked_token_repository,
    security_audit_repository,
    DatabaseNotAvailableException,
)
from app.services.email_service import email_service, EmailDeliveryError
from app.api.deps import get_current_user, oauth2_scheme

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _ensure_utc(dt: datetime) -> datetime:
    """Normalizes naive MongoDB datetimes to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register_user(payload: UserRegisterRequest):
    """Registers a new user account.

    Public registration strictly defaults the role to ANALYST.
    When EMAIL_VERIFICATION_ENABLED is true, sends a 6-digit OTP via Resend
    and requires email verification before issuing a session token.
    """
    norm_email = payload.email.strip().lower()
    try:
        # Check if email is taken
        existing = await user_repository.get_by_email(norm_email)
        if existing:
            if existing.get("email_verified", True) is False:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"An account with email '{norm_email}' is already registered and awaiting email verification.",
                )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"An account with email '{norm_email}' already exists.",
            )

        verification_enabled = bool(settings.EMAIL_VERIFICATION_ENABLED)
        if verification_enabled and not email_service.is_configured():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Email verification service is currently unavailable. Please try again later.",
            )

        # Hash password securely
        pw_hash = hash_password(payload.password)

        # Create user with default role ANALYST
        user = await user_repository.create_user(
            name=payload.name,
            email=norm_email,
            password_hash=pw_hash,
            role="ANALYST",
            email_verified=not verification_enabled,
        )

        if not verification_enabled:
            access_token = create_access_token({
                "sub": user["user_id"],
                "email": user["email"],
                "role": user["role"],
            })
            return TokenResponse(
                access_token=access_token,
                token_type="bearer",
                user=UserResponse(**user),
                verification_required=False,
            )

        # Generate and persist hashed 6-digit OTP, then deliver via Resend (roll back on delivery error)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)
        otp_code = generate_numeric_otp(6)
        otp_salt = generate_otp_salt()
        otp_digest = hash_otp(norm_email, otp_code, otp_salt)

        try:
            await email_verification_repository.upsert_otp(
                email=norm_email,
                otp_hash=otp_digest,
                otp_salt=otp_salt,
                expires_at=expires_at,
                sent_at=now,
            )
            await email_service.send_otp_email(
                to_email=norm_email,
                recipient_name=user["name"],
                otp_code=otp_code,
                expires_minutes=settings.OTP_EXPIRE_MINUTES,
            )
        except Exception as exc:
            await email_verification_repository.delete_by_email(norm_email)
            await user_repository.delete_user_by_id(user["user_id"])
            if isinstance(exc, EmailDeliveryError):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Failed to send verification email. Registration was rolled back; please try again.",
                ) from exc
            raise

        return TokenResponse(
            access_token=None,
            token_type="bearer",
            user=UserResponse(**user),
            verification_required=True,
            message=f"Verification code sent to {norm_email}. Code expires in {settings.OTP_EXPIRE_MINUTES} minutes.",
            expires_in_seconds=settings.OTP_EXPIRE_MINUTES * 60,
            resend_cooldown_seconds=settings.OTP_RESEND_COOLDOWN_SECONDS,
        )
    except ValueError as e:
        if "already exists" in str(e).lower():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(e))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot register user.",
        )


@router.post("/verify-email", response_model=TokenResponse)
async def verify_email_otp(payload: VerifyEmailRequest):
    """Verifies a 6-digit OTP and issues a signed JWT access token upon success."""
    norm_email = payload.email.strip().lower()
    try:
        user = await user_repository.get_by_email(norm_email)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid email or verification code.",
            )

        if user.get("email_verified", True) is True:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email address is already verified. Please sign in.",
            )

        if not user.get("is_active", True):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Your account has been deactivated. Please contact an administrator.",
            )

        ver = await email_verification_repository.get_by_email(norm_email)
        if not ver:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active verification code found. Please request a new verification code.",
            )

        if ver.get("locked") or int(ver.get("attempts", 0)) >= settings.OTP_MAX_ATTEMPTS or not ver.get("otp_hash"):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed verification attempts. Please request a new verification code.",
            )

        now = datetime.now(timezone.utc)
        expires_at = ver.get("expires_at")
        if not expires_at or _ensure_utc(expires_at) <= now:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Verification code has expired. Please request a new verification code.",
            )

        is_valid = verify_otp_hash(
            email=norm_email,
            otp=payload.otp,
            salt=ver.get("otp_salt", ""),
            expected_hash=ver.get("otp_hash", ""),
        )
        if not is_valid:
            updated_ver = await email_verification_repository.increment_attempts(
                norm_email,
                settings.OTP_MAX_ATTEMPTS,
            )
            attempts_used = int((updated_ver or {}).get("attempts", settings.OTP_MAX_ATTEMPTS))
            if (updated_ver or {}).get("locked") or attempts_used >= settings.OTP_MAX_ATTEMPTS:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed verification attempts. Please request a new verification code.",
                )
            remaining = max(0, settings.OTP_MAX_ATTEMPTS - attempts_used)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid verification code. {remaining} attempt(s) remaining.",
            )

        verified_user = await user_repository.mark_email_verified(norm_email)
        await email_verification_repository.delete_by_email(norm_email)

        if not verified_user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User account not found.",
            )

        access_token = create_access_token({
            "sub": verified_user["user_id"],
            "email": verified_user["email"],
            "role": verified_user["role"],
        })

        return TokenResponse(
            access_token=access_token,
            token_type="bearer",
            user=UserResponse(**verified_user),
            verification_required=False,
            message="Email verified successfully.",
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot verify email.",
        )


@router.post("/resend-otp", response_model=ResendOtpResponse)
async def resend_verification_otp(payload: ResendOtpRequest):
    """Re-issues and emails a fresh 6-digit OTP subject to resend cooldown."""
    norm_email = payload.email.strip().lower()
    cooldown = settings.OTP_RESEND_COOLDOWN_SECONDS
    expires_seconds = settings.OTP_EXPIRE_MINUTES * 60

    try:
        user = await user_repository.get_by_email(norm_email)
        if not user:
            return ResendOtpResponse(
                success=True,
                message="If an unverified account exists for this email, a new verification code has been sent.",
                expires_in_seconds=expires_seconds,
                resend_cooldown_seconds=cooldown,
            )

        if user.get("email_verified", True) is True:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email address is already verified. Please sign in.",
            )

        now = datetime.now(timezone.utc)
        existing_ver = await email_verification_repository.get_by_email(norm_email)
        if existing_ver and existing_ver.get("last_sent_at"):
            elapsed = (now - _ensure_utc(existing_ver["last_sent_at"])).total_seconds()
            if elapsed < cooldown:
                retry_after = max(1, math.ceil(cooldown - elapsed))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Please wait {retry_after} seconds before requesting another verification code.",
                    headers={"Retry-After": str(retry_after)},
                )

        otp_code = generate_numeric_otp(6)
        otp_salt = generate_otp_salt()
        otp_digest = hash_otp(norm_email, otp_code, otp_salt)
        expires_at = now + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)

        try:
            await email_service.send_otp_email(
                to_email=norm_email,
                recipient_name=user["name"],
                otp_code=otp_code,
                expires_minutes=settings.OTP_EXPIRE_MINUTES,
            )
        except EmailDeliveryError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc

        await email_verification_repository.upsert_otp(
            email=norm_email,
            otp_hash=otp_digest,
            otp_salt=otp_salt,
            expires_at=expires_at,
            sent_at=now,
        )

        return ResendOtpResponse(
            success=True,
            message=f"A new verification code has been sent to {norm_email}.",
            expires_in_seconds=expires_seconds,
            resend_cooldown_seconds=cooldown,
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot resend verification code.",
        )


@router.post("/login", response_model=TokenResponse)
async def login_user(payload: UserLoginRequest):
    """Authenticates user credentials and issues a signed JWT access token."""
    try:
        user_with_hash = await user_repository.get_by_email(payload.email, include_password_hash=True)
        if not user_with_hash:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect email or password.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not verify_password(payload.password, user_with_hash.get("password_hash", "")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect email or password.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not user_with_hash.get("is_active", True):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Your account has been deactivated. Please contact an administrator.",
            )

        if user_with_hash.get("email_verified", True) is False:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Email address is not verified. Please complete verification before signing in.",
            )

        # Strip password_hash for response
        user_clean = dict(user_with_hash)
        user_clean.pop("password_hash", None)

        access_token = create_access_token({
            "sub": user_clean["user_id"],
            "email": user_clean["email"],
            "role": user_clean["role"],
        })

        return TokenResponse(
            access_token=access_token,
            token_type="bearer",
            user=UserResponse(**user_clean),
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot authenticate.",
        )


@router.get("/me", response_model=UserResponse)
async def get_current_user_profile(current_user: dict = Depends(get_current_user)):
    """Returns the authenticated user's profile and active role."""
    return UserResponse(**current_user)


@router.post("/logout")
async def logout_user(authorization: Optional[str] = Header(None)):
    """Client session logout. Revokes current JWT jti when provided."""
    if authorization:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            try:
                payload = decode_access_token(parts[1])
                jti = payload.get("jti")
                uid = payload.get("sub")
                if jti:
                    await revoked_token_repository.revoke_jti(jti, user_id=uid, reason="USER_LOGOUT")
            except (jwt.PyJWTError, DatabaseNotAvailableException):
                pass

    return {
        "success": True,
        "message": "Logged out successfully. Please clear local authentication token.",
    }


@router.post("/account/delete", response_model=DeleteAccountResponse)
async def delete_my_account(
    payload: DeleteAccountRequest,
    current_user: dict = Depends(get_current_user),
    token_from_scheme: Optional[str] = Depends(oauth2_scheme),
    authorization: Optional[str] = Header(None),
):
    """Permanently deletes the authenticated user's own account while preserving and
    anonymizing historical security records.
    """
    auth_user_id = str(current_user["user_id"])
    auth_email = str(current_user["email"]).strip().lower()

    # Reject any attempt to specify a different target user ID
    requested_target = payload.target_user_id or payload.user_id
    if requested_target and str(requested_target).strip() != auth_user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You are not authorized to delete another user's account.",
        )

    if payload.confirmation.strip().upper() != "DELETE":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please type DELETE to confirm permanent account deletion.",
        )

    try:
        user_with_hash = await user_repository.get_by_id(auth_user_id, include_password_hash=True)
        if not user_with_hash:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Authenticated account record not found.",
            )

        if not verify_password(payload.password, user_with_hash.get("password_hash", "")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Incorrect password. Account deletion cancelled.",
            )

        # Extract current JWT jti for explicit token revocation alongside user-level revocation
        raw_token = token_from_scheme
        if not raw_token and authorization:
            parts = authorization.strip().split()
            if len(parts) == 2 and parts[0].lower() == "bearer":
                raw_token = parts[1]

        jti = None
        if raw_token:
            try:
                jti = decode_access_token(raw_token).get("jti")
            except jwt.PyJWTError:
                jti = None

        await revoked_token_repository.revoke_user_tokens(
            user_id=auth_user_id,
            jti=jti,
            reason="SELF_SERVICE_ACCOUNT_DELETED",
        )

        # Preserve all cases, notes, checklists, timelines, and alerts; anonymize operator PII
        cases_anonymized = await case_repository.anonymize_operator_identity(
            user_id=auth_user_id,
            email=auth_email,
            redacted_name="Deleted User",
            redacted_email="deleted@redacted.invalid",
        )

        await email_verification_repository.delete_by_email(auth_email)
        await user_repository.delete_user_by_id(auth_user_id)

        await security_audit_repository.log_event(
            event_type="SELF_SERVICE_ACCOUNT_DELETED",
            actor_ref=auth_user_id,
            details={
                "cases_anonymized": cases_anonymized,
                "alerts_preserved": True,
                "anonymized_label": "Deleted User",
            },
        )

        return DeleteAccountResponse(
            success=True,
            message="Your account has been permanently deleted. Historical investigation records have been preserved and anonymized.",
            preserved_records={
                "cases_anonymized": cases_anonymized,
                "alerts_preserved": True,
            },
        )
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot delete account right now.",
        )
