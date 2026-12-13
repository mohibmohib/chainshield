import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.ai.provider import AIProvider
from app.ai.schemas import AIExplanationResponse
from app.api.deps import get_ai_provider_dep, get_current_user
from app.db.models import User
from app.db.session import get_db
from app.schemas.scan import FindingResponse
from app.services.ai_service import generate_finding_explanation, list_finding_explanations
from app.services.scan_service import get_owned_finding

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingResponse:
    """Get details for a single finding owned by the authenticated user."""
    finding = get_owned_finding(db, finding_id=finding_id, owner=current_user)
    return FindingResponse.model_validate(finding)


@router.post(
    "/{finding_id}/explain",
    response_model=AIExplanationResponse,
    status_code=status.HTTP_201_CREATED,
)
def explain_finding(
    finding_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    ai_provider: AIProvider = Depends(get_ai_provider_dep),
) -> AIExplanationResponse:
    """Generate and store an advisory AI explanation for an owned finding."""
    explanation = generate_finding_explanation(
        db,
        finding_id=finding_id,
        owner=current_user,
        provider=ai_provider,
        ip_address=request.client.host if request.client else None,
    )
    return AIExplanationResponse.model_validate(explanation)


@router.get("/{finding_id}/explanations", response_model=list[AIExplanationResponse])
def get_finding_explanations(
    finding_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AIExplanationResponse]:
    """List advisory AI explanations generated for an owned finding."""
    items = list_finding_explanations(db, finding_id=finding_id, owner=current_user)
    return [AIExplanationResponse.model_validate(item) for item in items]
