import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_registry_client_dep, get_storage_service
from app.blockchain.registry import AuditRegistryClient
from app.db.models import User
from app.db.session import get_db
from app.schemas.report import AuditCertificateResponse, ReportResponse
from app.services.report_service import (
    download_report_bytes,
    get_owned_report,
    register_report_onchain,
    revoke_report_onchain,
)
from app.services.storage_service import StorageService

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/{report_id}", response_model=ReportResponse)
def get_report(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReportResponse:
    """Get metadata and registration status for an owned report."""
    report, cert = get_owned_report(db, report_id=report_id, owner=current_user)
    return ReportResponse(
        id=report.id,
        scan_id=report.scan_id,
        report_hash=report.report_hash,
        status=report.status,
        created_at=report.created_at,
        certificate=AuditCertificateResponse.model_validate(cert) if cert else None,
    )


@router.get("/{report_id}/download")
def download_report(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> Response:
    """Download the generated PDF report for an owned scan."""
    report, pdf_bytes = download_report_bytes(
        db, report_id=report_id, owner=current_user, storage=storage
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="chainshield-report-{report.id}.pdf"'
        },
    )


@router.post(
    "/{report_id}/register",
    response_model=AuditCertificateResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_report(
    report_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    registry: AuditRegistryClient = Depends(get_registry_client_dep),
) -> AuditCertificateResponse:
    """Register a report's SHA-256 fingerprint on Ethereum Sepolia."""
    cert = register_report_onchain(
        db,
        report_id=report_id,
        owner=current_user,
        registry=registry,
        ip_address=request.client.host if request.client else None,
    )
    return AuditCertificateResponse.model_validate(cert)


@router.post("/{report_id}/revoke", response_model=AuditCertificateResponse)
def revoke_report(
    report_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    registry: AuditRegistryClient = Depends(get_registry_client_dep),
) -> AuditCertificateResponse:
    """Revoke a registered audit certificate while preserving historical records."""
    cert = revoke_report_onchain(
        db,
        report_id=report_id,
        actor=current_user,
        registry=registry,
        ip_address=request.client.host if request.client else None,
    )
    return AuditCertificateResponse.model_validate(cert)
