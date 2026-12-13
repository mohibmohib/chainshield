import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.prompt_builder import build_finding_context
from app.ai.provider import AIProvider, AIProviderError
from app.db.models import AIExplanation, User
from app.services.audit_log import record_audit_event
from app.services.scan_service import get_owned_finding


def generate_finding_explanation(
    db: Session,
    *,
    finding_id: uuid.UUID,
    owner: User,
    provider: AIProvider,
    ip_address: str | None = None,
) -> AIExplanation:
    """Generate and persist an advisory AI explanation without altering the scanner finding."""
    finding = get_owned_finding(db, finding_id=finding_id, owner=owner)
    context = build_finding_context(finding)

    try:
        output = provider.explain(context)
    except AIProviderError as exc:
        record_audit_event(
            db,
            user_id=owner.id,
            action="ai.explanation_failed",
            resource_type="finding",
            resource_id=str(finding.id),
            ip_address=ip_address,
            metadata={"provider": provider.provider_name, "error": str(exc)[:300]},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI explanation service is temporarily unavailable or returned invalid output.",
        ) from exc

    record = AIExplanation(
        finding_id=finding.id,
        provider=provider.provider_name,
        model=provider.model_name,
        explanation=output.explanation,
        potential_impact=output.potential_impact,
        preconditions=output.preconditions,
        suggested_fix=output.suggested_remediation,
        illustrative_fix=output.illustrative_fix,
        validation_steps=output.validation_steps,
        limitations=output.limitations,
    )
    db.add(record)
    db.flush()

    record_audit_event(
        db,
        user_id=owner.id,
        action="ai.explanation_generated",
        resource_type="finding",
        resource_id=str(finding.id),
        ip_address=ip_address,
        metadata={"provider": provider.provider_name, "model": provider.model_name},
    )
    db.commit()
    db.refresh(record)
    return record


def list_finding_explanations(
    db: Session,
    *,
    finding_id: uuid.UUID,
    owner: User,
) -> list[AIExplanation]:
    """List stored AI explanations for an owned finding."""
    get_owned_finding(db, finding_id=finding_id, owner=owner)
    return list(
        db.scalars(
            select(AIExplanation)
            .where(AIExplanation.finding_id == finding_id)
            .order_by(AIExplanation.created_at.desc())
        ).all()
    )
