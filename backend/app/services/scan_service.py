import threading
import uuid
from collections.abc import Callable

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.analysis.orchestrator import execute_scan
from app.core.config import get_settings
from app.db.models import Contract, Finding, FindingSeverity, Scan, ScanStatus, User
from app.db.session import SessionLocal
from app.services.audit_log import record_audit_event
from app.services.contract_service import get_owned_contract
from app.services.storage_service import StorageService
from app.workers.scan_tasks import run_scan_task


def _run_scan_in_thread(scan_id: uuid.UUID) -> None:
    db = SessionLocal()
    try:
        execute_scan(db, scan_id, StorageService())
    finally:
        db.close()


def create_and_queue_scan(
    db: Session,
    *,
    owner: User,
    contract_id: uuid.UUID,
    analyzers: list[str],
    enqueue_fn: Callable[[str], object] | None = None,
    ip_address: str | None = None,
) -> Scan:
    """Create a pending scan record for an owned contract and queue the background job."""
    contract = get_owned_contract(db, contract_id=contract_id, owner=owner)
    unique_analyzers = list(dict.fromkeys(analyzers))

    scan = Scan(
        contract_id=contract.id,
        status=ScanStatus.PENDING,
        configuration={"analyzers": unique_analyzers},
    )
    db.add(scan)
    db.flush()

    record_audit_event(
        db,
        user_id=owner.id,
        action="scan.created",
        resource_type="scan",
        resource_id=str(scan.id),
        ip_address=ip_address,
        metadata={"contract_id": str(contract.id), "analyzers": unique_analyzers},
    )
    db.commit()
    db.refresh(scan)

    if enqueue_fn is not None:
        enqueue_fn(str(scan.id))
    elif get_settings().LOCAL_BACKGROUND_FALLBACK:
        thread = threading.Thread(target=_run_scan_in_thread, args=(scan.id,), daemon=True)
        thread.start()
    else:
        run_scan_task.delay(str(scan.id))
    return scan


def list_owned_scans(
    db: Session,
    *,
    owner: User,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Scan], int]:
    """List scans belonging to contracts owned by the authenticated user."""
    total = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .join(Contract, Scan.contract_id == Contract.id)
            .where(Contract.user_id == owner.id)
        )
        or 0
    )
    items = list(
        db.scalars(
            select(Scan)
            .join(Contract, Scan.contract_id == Contract.id)
            .options(selectinload(Scan.tool_runs))
            .where(Contract.user_id == owner.id)
            .order_by(Scan.created_at.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return items, total


def get_owned_scan(db: Session, *, scan_id: uuid.UUID, owner: User) -> Scan:
    """Return a scan if its parent contract is owned by the user."""
    scan = db.scalar(
        select(Scan)
        .join(Contract, Scan.contract_id == Contract.id)
        .options(selectinload(Scan.tool_runs))
        .where(Scan.id == scan_id, Contract.user_id == owner.id)
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found.",
        )
    return scan


def list_scan_findings(
    db: Session,
    *,
    scan_id: uuid.UUID,
    owner: User,
    severity: FindingSeverity | None = None,
) -> list[Finding]:
    """List findings for an owned scan, optionally filtered by severity."""
    get_owned_scan(db, scan_id=scan_id, owner=owner)
    stmt = select(Finding).where(Finding.scan_id == scan_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    stmt = stmt.order_by(Finding.start_line.asc().nulls_last(), Finding.created_at.asc())
    return list(db.scalars(stmt).all())


def get_owned_finding(db: Session, *, finding_id: uuid.UUID, owner: User) -> Finding:
    """Return a finding if its parent scan's contract is owned by the user."""
    finding = db.scalar(
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .join(Contract, Scan.contract_id == Contract.id)
        .where(Finding.id == finding_id, Contract.user_id == owner.id)
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )
    return finding
