from collections.abc import Sequence

from app.db.models import FindingSeverity

RISK_SCORE_VERSION = "v1"

SEVERITY_WEIGHTS: dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 25,
    FindingSeverity.HIGH: 15,
    FindingSeverity.MEDIUM: 7,
    FindingSeverity.LOW: 2,
    FindingSeverity.INFORMATIONAL: 0,
}

_SEVERITY_RANK: dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 5,
    FindingSeverity.HIGH: 4,
    FindingSeverity.MEDIUM: 3,
    FindingSeverity.LOW: 2,
    FindingSeverity.INFORMATIONAL: 1,
}

_DETECTOR_CATEGORY_MAP: dict[str, str] = {
    # tx.origin
    "cs-001": "tx-origin",
    "tx-origin": "tx-origin",
    "swc-115": "tx-origin",
    # selfdestruct
    "cs-002": "selfdestruct",
    "suicidal": "selfdestruct",
    "swc-106": "selfdestruct",
    # low-level call / unchecked call
    "cs-003": "low-level-call",
    "unchecked-lowlevel": "low-level-call",
    "low-level-calls": "low-level-call",
    "swc-104": "low-level-call",
    # reentrancy
    "reentrancy-eth": "reentrancy",
    "reentrancy-no-eth": "reentrancy",
    "reentrancy-benign": "reentrancy",
    "swc-107": "reentrancy",
    # block.timestamp
    "cs-004": "timestamp",
    "timestamp": "timestamp",
    "swc-116": "timestamp",
    # floating pragma
    "cs-005": "floating-pragma",
    "solc-version": "floating-pragma",
}


def normalize_detector_category(tool_name: str, detector_id: str) -> str:
    """Map equivalent detector IDs across tools to a canonical category."""
    key = detector_id.strip().lower()
    return _DETECTOR_CATEGORY_MAP.get(key, f"{tool_name.lower()}:{key}")


def deduplicate_findings(
    findings: Sequence[tuple[str, str, FindingSeverity, str | None, int | None]],
) -> list[tuple[str, FindingSeverity]]:
    """Deduplicate findings by (normalized_category, file_path, start_line), keeping max severity."""
    deduped: dict[tuple[str, str, int], FindingSeverity] = {}
    for tool_name, detector_id, severity, file_path, start_line in findings:
        category = normalize_detector_category(tool_name, detector_id)
        key = (category, (file_path or "").strip(), start_line or 0)
        existing = deduped.get(key)
        if existing is None or _SEVERITY_RANK[severity] > _SEVERITY_RANK[existing]:
            deduped[key] = severity
    return [(key[0], sev) for key, sev in deduped.items()]


def calculate_risk_score(
    findings: Sequence[tuple[str, str, FindingSeverity, str | None, int | None]],
) -> int:
    """Calculate documented v1 0-100 risk score from deduplicated findings."""
    unique = deduplicate_findings(findings)
    total = sum(SEVERITY_WEIGHTS[sev] for _, sev in unique)
    return min(100, total)
