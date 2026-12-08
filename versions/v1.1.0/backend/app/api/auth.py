"""Authentication and user management endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    record_audit_log,
    require_roles,
    verify_password,
)
from backend.app.database.database import get_db
from backend.app.database.models import Role, User

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=80)
    password: str = Field(..., min_length=1, max_length=256)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=80)
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=8, max_length=256)
    role: str = Field(default="viewer")


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool
    created_at: datetime
    last_login: datetime | None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


def _serialize_user(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role.name if user.role else "viewer",
        is_active=user.is_active,
        created_at=user.created_at,
        last_login=user.last_login,
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate user credentials and issue a JWT bearer token."""
    user = db.query(User).filter(User.username == payload.username.strip()).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=payload.username,
            details={"reason": "invalid_credentials"},
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    token = create_access_token({"sub": user.username, "role": user.role.name if user.role else "viewer"})
    record_audit_log(
        db,
        action="auth.login_success",
        resource_type="user",
        resource_id=user.id,
        user=user,
        request=request,
    )
    return TokenResponse(access_token=token, user=_serialize_user(user))


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the currently authenticated user profile."""
    return _serialize_user(current_user)


@router.get("/users", response_model=list[UserResponse])
def list_users(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    """List all users (admin only)."""
    users = db.query(User).order_by(User.id.asc()).all()
    return [_serialize_user(u) for u in users]


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    admin_user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Create a new user account (admin only)."""
    if db.query(User).filter(User.username == payload.username.strip()).first():
        raise HTTPException(status_code=400, detail="Username already exists.")
    if db.query(User).filter(User.email == payload.email.strip()).first():
        raise HTTPException(status_code=400, detail="Email already exists.")

    role = db.query(Role).filter(Role.name == payload.role.strip().lower()).first()
    if role is None:
        raise HTTPException(status_code=400, detail=f"Unknown role '{payload.role}'.")

    new_user = User(
        username=payload.username.strip(),
        email=payload.email.strip(),
        password_hash=hash_password(payload.password),
        role_id=role.id,
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    record_audit_log(
        db,
        action="auth.user_created",
        resource_type="user",
        resource_id=new_user.id,
        details={"username": new_user.username, "role": role.name},
        user=admin_user,
        request=request,
    )
    return _serialize_user(new_user)
