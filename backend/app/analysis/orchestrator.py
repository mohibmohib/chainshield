import uuid
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.analysis.custom_rules import run_custom_rules
from app.analysis.slither_runner import run_slither
from app.analysis.types import ToolRunResult
from app.db.models import Contract, Finding, Scan, ScanStatus, ScanToolRun
from app.risk.scoring import RISK_SCORE_VERSION, calculate_risk_score
from app.services.audit_log import record_audit_event
from app.services.storage_service import StorageService

SUPPORTED_ANALYZERS = ("slither", "custom")


def _run_tool(tool_name: str, *, filename: str, source_bytes: bytes) -> ToolRunResult:
    if tool_name == "slither":
        return run_slither(filename=filename, source_bytes=source_bytes)
    if tool_name == "custom":
        return run_custom_rules(filename=filename, source_bytes=source_bytes)
    return ToolRunResult(
        tool_name=tool_name,
        tool_version=None,
        status="failed",
        duration_ms=0,
        error_summary=f"Unsupported analyzer: {tool_name}",
    )


def execute_scan(db: Session, scan_id: uuid.UUID, storage: StorageService) -> Scan:
    """Run configured analyzers for a scan and persist normalized findings and tool runs."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} not found")

    contract = db.get(Contract, scan.contract_id)
    if contract is None:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.now(UTC)
        db.commit()
        return scan

    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(UTC)
    db.commit()

    try:
        source_bytes = storage.read_bytes(contract.storage_path)
    except FileNotFoundError as exc:
        scan.status = ScanStatus.FAILED
        scan.completed_at = datetime.now(UTC)
        db.add(
            ScanToolRun(
                scan_id=scan.id,
                tool_name="storage",
                status="failed",
                duration_ms=0,
                error_summary=str(exc),
            )
        )
        record_audit_event(
            db,
            user_id=contract.user_id,
            action="scan.failed",
            resource_type="scan",
            resource_id=str(scan.id),
            metadata={"reason": "source_file_missing"},
        )
        db.commit()
        return scan

    analyzers = scan.configuration.get("analyzers") or ["slither", "custom"]
    completed_tools = 0
    versions: list[str] = []
    collected_for_score: list[tuple[str, str, object, str | None, int | None]] = []

    for tool_name in analyzers:
        result = _run_tool(tool_name, filename=contract.filename, source_bytes=source_bytes)
        db.add(
            ScanToolRun(
                scan_id=scan.id,
                tool_name=result.tool_name,
                tool_version=result.tool_version,
                status=result.status,
                duration_ms=result.duration_ms,
                error_summary=result.error_summary,
            )
        )
        if result.status == "completed":
            completed_tools += 1
            if result.tool_version:
                versions.append(f"{result.tool_name}:{result.tool_version}")
            for nf in result.findings:
                collected_for_score.append(
                    (nf.tool_name, nf.detector_id, nf.severity, nf.file_path, nf.start_line)
                )
                db.add(
                    Finding(
                        scan_id=scan.id,
                        detector_id=nf.detector_id,
                        tool_name=nf.tool_name,
                        title=nf.title,
                        severity=nf.severity,
                        confidence=nf.confidence,
                        description=nf.description,
                        file_path=nf.file_path,
                        start_line=nf.start_line,
                        end_line=nf.end_line,
                        code_snippet=nf.code_snippet,
                        remediation=nf.remediation,
                    )
                )

    scan.scanner_version = ", ".join(versions) if versions else None
    scan.completed_at = datetime.now(UTC)
    if completed_tools > 0:
        scan.status = ScanStatus.COMPLETED
        scan.risk_score = calculate_risk_score(collected_for_score)  # type: ignore[arg-type]
    else:
        scan.status = ScanStatus.FAILED

    record_audit_event(
        db,
        user_id=contract.user_id,
        action=f"scan.{scan.status.value}",
        resource_type="scan",
        resource_id=str(scan.id),
        metadata={
            "completed_tools": completed_tools,
            "total_tools": len(analyzers),
            "risk_score": scan.risk_score,
            "risk_score_version": RISK_SCORE_VERSION,
        },
    )
    db.commit()
    db.refresh(scan)
    return scan
