from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    verify_password,
)
from app.db.models import RefreshToken, User, UserRole
from app.schemas.auth import TokenResponse, UserResponse
from app.services.audit_log import record_audit_event


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for uniqueness and lookups."""
    return email.strip().lower()


def _issue_token_pair(db: Session, user: User) -> TokenResponse:
    settings = get_settings()
    access_token, expires_in = create_access_token(str(user.id), user.role.value)
    raw_refresh = generate_refresh_token()
    refresh_record = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(raw_refresh),
        expires_at=datetime.now(UTC) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(refresh_record)
    db.commit()
    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


def register_user(
    db: Session,
    *,
    name: str,
    email: str,
    password: str,
    ip_address: str | None = None,
) -> TokenResponse:
    """Register a new developer account and issue initial tokens."""
    normalized = normalize_email(email)
    existing = db.scalar(select(User).where(User.email == normalized))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        name=name.strip(),
        email=normalized,
        password_hash=hash_password(password),
        role=UserRole.DEVELOPER,
    )
    db.add(user)
    db.flush()

    record_audit_event(
        db,
        user_id=user.id,
        action="auth.register",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip_address,
    )
    return _issue_token_pair(db, user)


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip_address: str | None = None,
) -> TokenResponse:
    """Authenticate user credentials and issue a new access/refresh token pair."""
    normalized = normalize_email(email)
    user = db.scalar(select(User).where(User.email == normalized))
    if user is None or not verify_password(password, user.password_hash):
        record_audit_event(
            db,
            action="auth.login_failed",
            resource_type="user",
            ip_address=ip_address,
            metadata={"email": normalized},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    record_audit_event(
        db,
        user_id=user.id,
        action="auth.login",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip_address,
    )
    return _issue_token_pair(db, user)


def rotate_refresh_token(
    db: Session,
    *,
    raw_refresh_token: str,
    ip_address: str | None = None,
) -> TokenResponse:
    """Rotate a valid refresh token. Reuse of a revoked token revokes all user sessions."""
    token_hash = hash_refresh_token(raw_refresh_token)
    record = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    now = datetime.now(UTC)

    if record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token.",
        )

    if record.revoked_at is not None:
        # Refresh token reuse detected: revoke all active sessions for this user.
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == record.user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        record_audit_event(
            db,
            user_id=record.user_id,
            action="auth.refresh_reuse_detected",
            resource_type="refresh_token",
            resource_id=str(record.id),
            ip_address=ip_address,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked.",
        )

    expires_at = (
        record.expires_at.replace(tzinfo=UTC)
        if record.expires_at.tzinfo is None
        else record.expires_at
    )
    if expires_at <= now:
        record.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired.",
        )

    user = db.get(User, record.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is unavailable.",
        )

    record.revoked_at = now
    record_audit_event(
        db,
        user_id=user.id,
        action="auth.refresh",
        resource_type="refresh_token",
        resource_id=str(record.id),
        ip_address=ip_address,
    )
    return _issue_token_pair(db, user)


def revoke_refresh_token(
    db: Session,
    *,
    raw_refresh_token: str,
    user: User,
    ip_address: str | None = None,
) -> None:
    """Revoke a refresh token on logout."""
    token_hash = hash_refresh_token(raw_refresh_token)
    record = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == token_hash,
            RefreshToken.user_id == user.id,
        )
    )
    if record is not None and record.revoked_at is None:
        record.revoked_at = datetime.now(UTC)

    record_audit_event(
        db,
        user_id=user.id,
        action="auth.logout",
        resource_type="user",
        resource_id=str(user.id),
        ip_address=ip_address,
    )
    db.commit()
