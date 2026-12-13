import re
import time
from dataclasses import dataclass

from app.analysis.types import NormalizedFinding, ToolRunResult, extract_code_snippet
from app.db.models import FindingSeverity


@dataclass(frozen=True, slots=True)
class CustomRule:
    detector_id: str
    title: str
    severity: FindingSeverity
    confidence: str
    pattern: re.Pattern[str]
    description: str
    remediation: str


CUSTOM_RULES: tuple[CustomRule, ...] = (
    CustomRule(
        detector_id="CS-001",
        title="Authorization via tx.origin",
        severity=FindingSeverity.HIGH,
        confidence="High",
        pattern=re.compile(r"\btx\.origin\b"),
        description=(
            "Using tx.origin for authentication is vulnerable to phishing-style relay "
            "attacks where a malicious contract tricks an authorized user into calling it."
        ),
        remediation="Replace tx.origin checks with msg.sender or OpenZeppelin AccessControl.",
    ),
    CustomRule(
        detector_id="CS-002",
        title="Use of selfdestruct",
        severity=FindingSeverity.HIGH,
        confidence="High",
        pattern=re.compile(r"\b(selfdestruct|suicide)\s*\("),
        description=(
            "selfdestruct is deprecated in modern EVM versions (EIP-6049/EIP-6780) and "
            "can permanently destroy contract funds or break protocol invariants."
        ),
        remediation="Remove selfdestruct and use pausable or controlled withdrawal patterns.",
    ),
    CustomRule(
        detector_id="CS-003",
        title="Low-level call or delegatecall",
        severity=FindingSeverity.MEDIUM,
        confidence="Medium",
        pattern=re.compile(r"\.(call|delegatecall)\s*(\(|\{)"),
        description=(
            "Low-level .call or .delegatecall forwards execution to an external target "
            "and may introduce reentrancy or storage-layout corruption if unchecked."
        ),
        remediation=(
            "Check the boolean return value, follow Checks-Effects-Interactions, "
            "and use ReentrancyGuard where state changes occur."
        ),
    ),
    CustomRule(
        detector_id="CS-004",
        title="Block timestamp dependence",
        severity=FindingSeverity.LOW,
        confidence="Medium",
        pattern=re.compile(r"\bblock\.timestamp\b"),
        description=(
            "block.timestamp can be slightly influenced by block proposers and should not "
            "be used for randomness or tight sub-minute time windows."
        ),
        remediation="Avoid using block.timestamp for randomness or critical precision checks.",
    ),
    CustomRule(
        detector_id="CS-005",
        title="Floating Solidity pragma",
        severity=FindingSeverity.INFORMATIONAL,
        confidence="High",
        pattern=re.compile(r"pragma\s+solidity\s+\^"),
        description=(
            "Floating pragma (^0.8.x) allows compilation with different compiler versions, "
            "which may introduce inconsistent bytecode behavior across environments."
        ),
        remediation="Pin the Solidity compiler version (e.g., pragma solidity 0.8.24;).",
    ),
)


def run_custom_rules(*, filename: str, source_bytes: bytes) -> ToolRunResult:
    """Run deterministic ChainShield static pattern rules on Solidity source."""
    start = time.monotonic()
    source_text = source_bytes.decode("utf-8", errors="replace")
    findings: list[NormalizedFinding] = []

    for lineno, line in enumerate(source_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        for rule in CUSTOM_RULES:
            if rule.pattern.search(line):
                findings.append(
                    NormalizedFinding(
                        detector_id=rule.detector_id,
                        tool_name="custom",
                        title=rule.title,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        description=rule.description,
                        file_path=filename,
                        start_line=lineno,
                        end_line=lineno,
                        code_snippet=extract_code_snippet(source_text, lineno, lineno),
                        remediation=rule.remediation,
                    )
                )

    return ToolRunResult(
        tool_name="custom",
        tool_version="1.0.0",
        status="completed",
        duration_ms=int((time.monotonic() - start) * 1000),
        findings=findings,
    )
