import json
import subprocess
import time

from app.analysis.sandbox import run_sandboxed_command
from app.analysis.types import NormalizedFinding, ToolRunResult, extract_code_snippet
from app.core.config import get_settings
from app.db.models import FindingSeverity

_SLITHER_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "high": FindingSeverity.HIGH,
    "medium": FindingSeverity.MEDIUM,
    "low": FindingSeverity.LOW,
    "informational": FindingSeverity.INFORMATIONAL,
    "optimization": FindingSeverity.INFORMATIONAL,
}


def parse_slither_json(
    raw_json: str, *, filename: str, source_text: str
) -> list[NormalizedFinding]:
    """Parse Slither JSON output into normalized findings."""
    payload = json.loads(raw_json)
    detectors = payload.get("results", {}).get("detectors", [])
    findings: list[NormalizedFinding] = []

    for det in detectors:
        check_id = str(det.get("check", "slither-unknown"))
        impact = str(det.get("impact", "Informational")).lower()
        severity = _SLITHER_SEVERITY_MAP.get(impact, FindingSeverity.INFORMATIONAL)
        confidence = str(det.get("confidence", "")).strip() or None
        description = str(det.get("description", "")).strip() or check_id

        start_line: int | None = None
        end_line: int | None = None
        elements = det.get("elements") or []
        if elements and isinstance(elements, list):
            source_mapping = elements[0].get("source_mapping") or {}
            lines = source_mapping.get("lines") or []
            if lines and isinstance(lines, list):
                start_line = int(lines[0])
                end_line = int(lines[-1])

        findings.append(
            NormalizedFinding(
                detector_id=check_id,
                tool_name="slither",
                title=check_id.replace("-", " ").title(),
                severity=severity,
                confidence=confidence,
                description=description,
                file_path=filename,
                start_line=start_line,
                end_line=end_line,
                code_snippet=extract_code_snippet(source_text, start_line, end_line),
            )
        )
    return findings


def run_slither(
    *,
    filename: str,
    source_bytes: bytes,
    timeout_seconds: int | None = None,
) -> ToolRunResult:
    """Execute Slither in an isolated directory and return normalized results."""
    settings = get_settings()
    timeout = timeout_seconds or settings.SLITHER_TIMEOUT_SECONDS
    source_text = source_bytes.decode("utf-8", errors="replace")
    start = time.monotonic()

    try:
        proc = run_sandboxed_command(
            ["slither", "{CONTRACT_PATH}", "--json", "-"],
            source_filename=filename,
            source_bytes=source_bytes,
            timeout_seconds=timeout,
        )
        duration_ms = int((time.monotonic() - start) * 1000)
    except FileNotFoundError:
        return ToolRunResult(
            tool_name="slither",
            tool_version=None,
            status="unavailable",
            duration_ms=int((time.monotonic() - start) * 1000),
            error_summary="Slither binary is not installed in this worker environment.",
        )
    except subprocess.TimeoutExpired:
        return ToolRunResult(
            tool_name="slither",
            tool_version=None,
            status="timeout",
            duration_ms=int((time.monotonic() - start) * 1000),
            error_summary=f"Slither exceeded timeout of {timeout}s.",
        )

    stdout = (proc.stdout or "").strip()
    if not stdout:
        err = (proc.stderr or "").strip()[:500] or f"Slither exited with code {proc.returncode}"
        return ToolRunResult(
            tool_name="slither",
            tool_version=None,
            status="failed",
            duration_ms=duration_ms,
            error_summary=err,
        )

    try:
        findings = parse_slither_json(stdout, filename=filename, source_text=source_text)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        return ToolRunResult(
            tool_name="slither",
            tool_version=None,
            status="failed",
            duration_ms=duration_ms,
            error_summary=f"Failed to parse Slither JSON output: {exc}",
        )

    return ToolRunResult(
        tool_name="slither",
        tool_version="pinned",
        status="completed",
        duration_ms=duration_ms,
        findings=findings,
    )
