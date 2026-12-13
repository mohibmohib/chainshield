import uuid
from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.ai.provider import AIProvider, get_ai_provider
from app.blockchain.registry import AuditRegistryClient, get_registry_client
from app.core.security import decode_access_token
from app.db.models import User, UserRole
from app.db.session import get_db
from app.services.storage_service import StorageService

bearer_scheme = HTTPBearer(auto_error=False)


def get_storage_service() -> StorageService:
    """Return private file storage service instance."""
    return StorageService()


def get_ai_provider_dep() -> AIProvider:
    """Return configured AI provider adapter."""
    return get_ai_provider()


def get_registry_client_dep() -> AuditRegistryClient:
    """Return configured AuditRegistry blockchain client."""
    return get_registry_client()


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate Bearer JWT and return the active User."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(payload["sub"]))
    except (jwt.PyJWTError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
        ) from None

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive.",
        )
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[[User], User]:
    """Dependency factory enforcing role-based access control."""

    def _role_guard(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this resource.",
            )
        return current_user

    return _role_guard


require_admin = require_roles(UserRole.ADMIN)
