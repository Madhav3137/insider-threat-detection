"""Authentication API Routes."""

from fastapi import APIRouter, HTTPException, status, Depends
from app.models.schemas import (
    UserRegisterRequest,
    UserLoginRequest,
    UserResponse,
    TokenResponse,
)
from app.core.security import hash_password, verify_password, create_access_token
from app.db.repositories import user_repository, DatabaseNotAvailableException
from app.api.deps import get_current_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register_user(payload: UserRegisterRequest):
    """Registers a new user account.
    
    Public registration strictly defaults the role to ANALYST.
    Returns signed JWT access token and user profile.
    """
    try:
        # Check if email is taken
        existing = await user_repository.get_by_email(payload.email)
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"An account with email '{payload.email}' already exists.",
            )

        # Hash password securely
        pw_hash = hash_password(payload.password)

        # Create user with default role ANALYST
        user = await user_repository.create_user(
            name=payload.name,
            email=payload.email,
            password_hash=pw_hash,
            role="ANALYST",
        )

        # Issue access token
        access_token = create_access_token({
            "sub": user["user_id"],
            "email": user["email"],
            "role": user["role"],
        })

        return TokenResponse(
            access_token=access_token,
            token_type="bearer",
            user=UserResponse(**user),
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except DatabaseNotAvailableException:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database service unavailable. Cannot register user.",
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
async def logout_user():
    """Client session logout. Clients should discard the stored JWT token."""
    return {
        "success": True,
        "message": "Logged out successfully. Please clear local authentication token.",
    }
