from dataclasses import dataclass, field

from app.db.models import FindingSeverity


@dataclass(slots=True)
class NormalizedFinding:
    """Common normalized finding schema across all analyzers."""

    detector_id: str
    tool_name: str
    title: str
    severity: FindingSeverity
    confidence: str | None
    description: str
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    code_snippet: str | None = None
    remediation: str | None = None


@dataclass(slots=True)
class ToolRunResult:
    """Execution outcome for a single analyzer run."""

    tool_name: str
    tool_version: str | None
    status: str  # completed | failed | timeout | unavailable
    duration_ms: int
    error_summary: str | None = None
    findings: list[NormalizedFinding] = field(default_factory=list)


def extract_code_snippet(
    source_text: str, start_line: int | None, end_line: int | None = None, context: int = 2
) -> str | None:
    """Extract a bounded line-numbered snippet around a finding location."""
    if start_line is None or start_line < 1:
        return None
    lines = source_text.splitlines()
    if not lines:
        return None
    first = max(1, start_line - context)
    last = min(len(lines), (end_line or start_line) + context)
    snippet_lines = [f"{idx}: {lines[idx - 1]}" for idx in range(first, last + 1)]
    return "\n".join(snippet_lines)
