from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_registry_client_dep
from app.blockchain.registry import AuditRegistryClient
from app.db.session import get_db
from app.schemas.report import PublicVerificationResponse, VerifyRequest
from app.services.report_service import get_public_certificate, verify_report_public

router = APIRouter(prefix="/verify", tags=["verification"])


@router.post("", response_model=PublicVerificationResponse)
def verify_audit_report(
    payload: VerifyRequest,
    db: Session = Depends(get_db),
    registry: AuditRegistryClient = Depends(get_registry_client_dep),
) -> PublicVerificationResponse:
    """Verify a supplied report SHA-256 hash against the on-chain AuditRegistry."""
    return verify_report_public(
        db,
        audit_id=payload.audit_id,
        supplied_report_hash=payload.report_hash,
        registry=registry,
    )


@router.get("/{audit_id}", response_model=PublicVerificationResponse)
def get_public_audit(
    audit_id: str,
    db: Session = Depends(get_db),
    registry: AuditRegistryClient = Depends(get_registry_client_dep),
) -> PublicVerificationResponse:
    """Retrieve public certificate metadata for an audit ID."""
    return get_public_certificate(db, audit_id=audit_id, registry=registry)
