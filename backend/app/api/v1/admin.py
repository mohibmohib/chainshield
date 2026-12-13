import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.db.models import User
from app.db.session import get_db
from app.schemas.auth import RoleUpdateRequest, UserResponse
from app.services.audit_log import record_audit_event

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("/users", response_model=list[UserResponse])
def list_users(
    _: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    """List all registered users (administrator only)."""
    users = db.scalars(select(User).order_by(User.created_at.desc())).all()
    return [UserResponse.model_validate(user) for user in users]


@router.patch("/users/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: uuid.UUID,
    payload: RoleUpdateRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserResponse:
    """Update a user's role and record an audit log entry."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    previous_role = target.role.value
    target.role = payload.role
    record_audit_event(
        db,
        user_id=admin_user.id,
        action="admin.role_updated",
        resource_type="user",
        resource_id=str(target.id),
        ip_address=request.client.host if request.client else None,
        metadata={"previous_role": previous_role, "new_role": payload.role.value},
    )
    db.commit()
    db.refresh(target)
    return UserResponse.model_validate(target)
