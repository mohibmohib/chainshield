import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.blockchain.registry import (
    AuditRegistryClient,
    BlockchainError,
    OnChainAuditRecord,
    derive_onchain_audit_id,
)
from app.db.models import (
    AIExplanation,
    AuditCertificate,
    Contract,
    Finding,
    Report,
    Scan,
    ScanStatus,
    ScanToolRun,
    User,
    UserRole,
)
from app.reports.generator import build_scan_report_pdf
from app.schemas.report import PublicVerificationResponse
from app.services.audit_log import record_audit_event
from app.services.scan_service import get_owned_scan
from app.services.storage_service import StorageService


def generate_report_for_scan(
    db: Session,
    *,
    scan_id: uuid.UUID,
    owner: User,
    storage: StorageService,
    ip_address: str | None = None,
) -> Report:
    """Generate and privately store a PDF report for an owned completed scan."""
    scan = get_owned_scan(db, scan_id=scan_id, owner=owner)
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Reports can only be generated for completed scans.",
        )

    contract = db.get(Contract, scan.contract_id)
    if contract is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Contract not found.")

    tool_runs = list(
        db.scalars(select(ScanToolRun).where(ScanToolRun.scan_id == scan.id)).all()
    )
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.scan_id == scan.id)
            .order_by(Finding.start_line.asc().nulls_last(), Finding.created_at.asc())
        ).all()
    )

    explanations_by_finding: dict[str, list[AIExplanation]] = {}
    if findings:
        finding_ids = [f.id for f in findings]
        explanations = list(
            db.scalars(
                select(AIExplanation)
                .where(AIExplanation.finding_id.in_(finding_ids))
                .order_by(AIExplanation.created_at.desc())
            ).all()
        )
        for exp in explanations:
            explanations_by_finding.setdefault(str(exp.finding_id), []).append(exp)

    pdf_bytes, report_hash = build_scan_report_pdf(
        contract=contract,
        scan=scan,
        tool_runs=tool_runs,
        findings=findings,
        explanations_by_finding=explanations_by_finding,
    )

    storage_path = storage.save_bytes(
        category="reports",
        owner_scope=str(scan.id),
        extension=".pdf",
        content=pdf_bytes,
    )

    report = Report(
        scan_id=scan.id,
        storage_path=storage_path,
        report_hash=report_hash,
        status="generated",
    )
    db.add(report)
    db.flush()

    record_audit_event(
        db,
        user_id=owner.id,
        action="report.generated",
        resource_type="report",
        resource_id=str(report.id),
        ip_address=ip_address,
        metadata={"scan_id": str(scan.id), "report_hash": report_hash},
    )
    db.commit()
    db.refresh(report)
    return report


def list_scan_reports(
    db: Session, *, scan_id: uuid.UUID, owner: User
) -> list[tuple[Report, AuditCertificate | None]]:
    """List reports and their latest certificates for an owned scan."""
    get_owned_scan(db, scan_id=scan_id, owner=owner)
    reports = list(
        db.scalars(
            select(Report)
            .where(Report.scan_id == scan_id)
            .order_by(Report.created_at.desc())
        ).all()
    )
    results: list[tuple[Report, AuditCertificate | None]] = []
    for report in reports:
        cert = db.scalar(
            select(AuditCertificate)
            .where(AuditCertificate.report_id == report.id)
            .order_by(AuditCertificate.created_at.desc())
        )
        results.append((report, cert))
    return results


def get_owned_report(
    db: Session, *, report_id: uuid.UUID, owner: User
) -> tuple[Report, AuditCertificate | None]:
    """Return an owned report and its latest certificate (if any)."""
    report = db.scalar(
        select(Report)
        .join(Scan, Report.scan_id == Scan.id)
        .join(Contract, Scan.contract_id == Contract.id)
        .where(Report.id == report_id, Contract.user_id == owner.id)
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    cert = db.scalar(
        select(AuditCertificate)
        .where(AuditCertificate.report_id == report.id)
        .order_by(AuditCertificate.created_at.desc())
    )
    return report, cert


def download_report_bytes(
    db: Session, *, report_id: uuid.UUID, owner: User, storage: StorageService
) -> tuple[Report, bytes]:
    """Return owned report record and raw PDF bytes."""
    report, _ = get_owned_report(db, report_id=report_id, owner=owner)
    try:
        pdf_bytes = storage.read_bytes(report.storage_path)
    except FileNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report file is unavailable.",
        ) from None
    return report, pdf_bytes


def register_report_onchain(
    db: Session,
    *,
    report_id: uuid.UUID,
    owner: User,
    registry: AuditRegistryClient,
    ip_address: str | None = None,
) -> AuditCertificate:
    """Register a report's SHA-256 fingerprint on Ethereum Sepolia."""
    report, existing_cert = get_owned_report(db, report_id=report_id, owner=owner)
    if existing_cert is not None and existing_cert.registration_status == "confirmed":
        return existing_cert

    scan = db.get(Scan, report.scan_id)
    contract = db.get(Contract, scan.contract_id) if scan else None
    if scan is None or contract is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan or contract missing.")

    audit_id_hex = derive_onchain_audit_id(report.id)

    try:
        receipt = registry.register_audit(
            audit_id_hex=audit_id_hex,
            report_hash_hex=report.report_hash,
            source_hash_hex=contract.source_hash,
        )
        cert = AuditCertificate(
            scan_id=scan.id,
            report_id=report.id,
            report_hash=report.report_hash,
            source_hash=contract.source_hash,
            contract_address=receipt.contract_address,
            transaction_hash=receipt.transaction_hash,
            network=receipt.network,
            onchain_record_id=audit_id_hex,
            registration_status="confirmed",
        )
        db.add(cert)
        db.flush()
        record_audit_event(
            db,
            user_id=owner.id,
            action="certificate.registered",
            resource_type="audit_certificate",
            resource_id=str(cert.id),
            ip_address=ip_address,
            metadata={"audit_id": audit_id_hex, "tx_hash": receipt.transaction_hash},
        )
        db.commit()
        db.refresh(cert)
        return cert
    except BlockchainError as exc:
        cert = AuditCertificate(
            scan_id=scan.id,
            report_id=report.id,
            report_hash=report.report_hash,
            source_hash=contract.source_hash,
            contract_address="unconfirmed",
            transaction_hash=None,
            network="sepolia",
            onchain_record_id=audit_id_hex,
            registration_status="failed",
        )
        db.add(cert)
        db.flush()
        record_audit_event(
            db,
            user_id=owner.id,
            action="certificate.registration_failed",
            resource_type="audit_certificate",
            resource_id=str(cert.id),
            ip_address=ip_address,
            metadata={"error": str(exc)[:300]},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Blockchain registration failed: {exc}",
        ) from exc


def revoke_report_onchain(
    db: Session,
    *,
    report_id: uuid.UUID,
    actor: User,
    registry: AuditRegistryClient,
    ip_address: str | None = None,
) -> AuditCertificate:
    """Revoke a confirmed audit certificate while preserving historical records."""
    if actor.role == UserRole.ADMIN:
        report = db.get(Report, report_id)
        if report is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        cert = db.scalar(
            select(AuditCertificate)
            .where(
                AuditCertificate.report_id == report.id,
                AuditCertificate.registration_status == "confirmed",
            )
            .order_by(AuditCertificate.created_at.desc())
        )
    else:
        _, cert = get_owned_report(db, report_id=report_id, owner=actor)

    if cert is None or cert.registration_status != "confirmed":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Confirmed audit certificate not found for this report.",
        )
    if cert.revoked_at is not None:
        return cert

    try:
        if (
            cert.network == "sepolia-mock"
            and registry.get_audit(audit_id_hex=cert.onchain_record_id) is None
        ):
            tx_hash = cert.transaction_hash or cert.onchain_record_id
        else:
            tx_hash = registry.revoke_audit(audit_id_hex=cert.onchain_record_id)
    except BlockchainError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"On-chain revocation failed: {exc}",
        ) from exc

    cert.revoked_at = datetime.now(UTC)
    cert.registration_status = "revoked"
    record_audit_event(
        db,
        user_id=actor.id,
        action="certificate.revoked",
        resource_type="audit_certificate",
        resource_id=str(cert.id),
        ip_address=ip_address,
        metadata={"audit_id": cert.onchain_record_id, "tx_hash": tx_hash},
    )
    db.commit()
    db.refresh(cert)
    return cert


def _normalize_audit_id(raw: str) -> str:
    cleaned = raw.strip().lower()
    return cleaned if cleaned.startswith("0x") else f"0x{cleaned}"


def _resolve_onchain_record(
    norm_id: str,
    cert: AuditCertificate | None,
    registry: AuditRegistryClient,
) -> OnChainAuditRecord | None:
    onchain = registry.get_audit(audit_id_hex=norm_id)
    if (
        onchain is None
        and cert is not None
        and cert.network == "sepolia-mock"
        and cert.registration_status in ("confirmed", "revoked")
    ):
        return OnChainAuditRecord(
            audit_id_hex=norm_id,
            report_hash_hex=cert.report_hash.lower(),
            source_hash_hex=cert.source_hash.lower(),
            issuer="0x1111111111111111111111111111111111111111",
            registered_at=int(cert.created_at.timestamp()),
            revoked=cert.revoked_at is not None or cert.registration_status == "revoked",
            exists=True,
        )
    return onchain


def verify_report_public(
    db: Session,
    *,
    audit_id: str,
    supplied_report_hash: str,
    registry: AuditRegistryClient,
) -> PublicVerificationResponse:
    """Verify a supplied report SHA-256 hash against the on-chain AuditRegistry."""
    norm_id = _normalize_audit_id(audit_id)
    norm_hash = supplied_report_hash.strip().removeprefix("0x").lower()

    cert = db.scalar(
        select(AuditCertificate).where(AuditCertificate.onchain_record_id == norm_id)
    )
    onchain = _resolve_onchain_record(norm_id, cert, registry)

    if onchain is None or not onchain.exists:
        return PublicVerificationResponse(
            audit_id=norm_id,
            valid=False,
            revoked=False,
            exists=False,
            message="Audit record not found on-chain.",
        )

    is_valid = (
        not onchain.revoked and onchain.report_hash_hex.lower() == norm_hash
    )
    if onchain.revoked:
        msg = "Audit certificate has been revoked."
    elif is_valid:
        msg = "Report hash matches the active on-chain audit record."
    else:
        msg = "Report hash does NOT match the registered on-chain record."

    return PublicVerificationResponse(
        audit_id=norm_id,
        valid=is_valid,
        revoked=onchain.revoked,
        exists=True,
        report_hash=onchain.report_hash_hex,
        source_hash=onchain.source_hash_hex,
        contract_address=cert.contract_address if cert else None,
        transaction_hash=cert.transaction_hash if cert else None,
        network=cert.network if cert else "sepolia",
        registered_at=datetime.fromtimestamp(onchain.registered_at, tz=UTC),
        message=msg,
    )


def get_public_certificate(
    db: Session, *, audit_id: str, registry: AuditRegistryClient
) -> PublicVerificationResponse:
    """Fetch public non-sensitive certificate metadata for an audit ID."""
    norm_id = _normalize_audit_id(audit_id)
    cert = db.scalar(
        select(AuditCertificate).where(AuditCertificate.onchain_record_id == norm_id)
    )
    onchain = _resolve_onchain_record(norm_id, cert, registry)
    if onchain is None or not onchain.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Public audit certificate not found.",
        )

    return PublicVerificationResponse(
        audit_id=norm_id,
        valid=not onchain.revoked,
        revoked=onchain.revoked,
        exists=True,
        report_hash=onchain.report_hash_hex,
        source_hash=onchain.source_hash_hex,
        contract_address=cert.contract_address if cert else None,
        transaction_hash=cert.transaction_hash if cert else None,
        network=cert.network if cert else "sepolia",
        registered_at=datetime.fromtimestamp(onchain.registered_at, tz=UTC),
        message="Revoked" if onchain.revoked else "Active on-chain certificate",
    )
