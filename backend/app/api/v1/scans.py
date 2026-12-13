import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_storage_service
from app.db.models import FindingSeverity, User
from app.db.session import get_db
from app.schemas.report import AuditCertificateResponse, ReportResponse
from app.schemas.scan import (
    FindingResponse,
    ScanCreateRequest,
    ScanListResponse,
    ScanResponse,
    ScanStatusResponse,
)
from app.services.report_service import generate_report_for_scan, list_scan_reports
from app.services.scan_service import (
    create_and_queue_scan,
    get_owned_scan,
    list_owned_scans,
    list_scan_findings,
)
from app.services.storage_service import StorageService

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Create and queue an asynchronous security scan for an owned contract."""
    scan = create_and_queue_scan(
        db,
        owner=current_user,
        contract_id=payload.contract_id,
        analyzers=list(payload.analyzers),
        ip_address=request.client.host if request.client else None,
    )
    return ScanResponse.model_validate(scan)


@router.get("", response_model=ScanListResponse)
def list_scans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    """List scans belonging to the authenticated user."""
    items, total = list_owned_scans(db, owner=current_user, limit=limit, offset=offset)
    return ScanListResponse(
        items=[ScanResponse.model_validate(item) for item in items],
        total=total,
    )


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Get scan details and tool execution summaries."""
    scan = get_owned_scan(db, scan_id=scan_id, owner=current_user)
    return ScanResponse.model_validate(scan)


@router.get("/{scan_id}/status", response_model=ScanStatusResponse)
def get_scan_status(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanStatusResponse:
    """Get lightweight scan status for polling."""
    scan = get_owned_scan(db, scan_id=scan_id, owner=current_user)
    return ScanStatusResponse(
        id=scan.id,
        status=scan.status,
        risk_score=scan.risk_score,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
    )


@router.get("/{scan_id}/findings", response_model=list[FindingResponse])
def get_scan_findings(
    scan_id: uuid.UUID,
    severity: FindingSeverity | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[FindingResponse]:
    """List normalized findings for an owned scan."""
    findings = list_scan_findings(db, scan_id=scan_id, owner=current_user, severity=severity)
    return [FindingResponse.model_validate(f) for f in findings]


@router.post("/{scan_id}/report", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def create_scan_report(
    scan_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> ReportResponse:
    """Generate a PDF security report for a completed owned scan."""
    report = generate_report_for_scan(
        db,
        scan_id=scan_id,
        owner=current_user,
        storage=storage,
        ip_address=request.client.host if request.client else None,
    )
    return ReportResponse.model_validate(report)


@router.get("/{scan_id}/reports", response_model=list[ReportResponse])
def get_scan_reports(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ReportResponse]:
    """List generated PDF reports and certificates for an owned scan."""
    items = list_scan_reports(db, scan_id=scan_id, owner=current_user)
    return [
        ReportResponse(
            id=report.id,
            scan_id=report.scan_id,
            report_hash=report.report_hash,
            status=report.status,
            created_at=report.created_at,
            certificate=AuditCertificateResponse.model_validate(cert) if cert else None,
        )
        for report, cert in items
    ]
