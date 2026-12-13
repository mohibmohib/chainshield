import json
import subprocess
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.analysis.custom_rules import run_custom_rules
from app.analysis.orchestrator import execute_scan
from app.analysis.slither_runner import parse_slither_json, run_slither
from app.db.models import Scan, ScanStatus
from app.services.storage_service import StorageService

VULNERABLE_SOL = b"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableBank {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function withdraw(address payable to, uint256 amount) external {
        require(tx.origin == owner, "Not owner");
        require(block.timestamp > 0, "Invalid time");
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "Transfer failed");
    }

    function destroy() external {
        selfdestruct(payable(owner));
    }
}
"""

SAFE_SOL = b"""// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract SafeCounter {
    uint256 public count;

    function increment() external {
        count += 1;
    }
}
"""


def _register_and_get_headers(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"name": "Analyst", "email": email, "password": "StrongPassword123"},
    )
    assert resp.status_code == 201
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_custom_rules_detect_known_patterns_and_ignore_safe_contract() -> None:
    vuln_result = run_custom_rules(filename="VulnerableBank.sol", source_bytes=VULNERABLE_SOL)
    assert vuln_result.status == "completed"
    detector_ids = {f.detector_id for f in vuln_result.findings}
    assert {"CS-001", "CS-002", "CS-003", "CS-004", "CS-005"} <= detector_ids

    safe_result = run_custom_rules(filename="SafeCounter.sol", source_bytes=SAFE_SOL)
    assert safe_result.status == "completed"
    assert safe_result.findings == []


def test_slither_json_parser() -> None:
    slither_payload = {
        "results": {
            "detectors": [
                {
                    "check": "reentrancy-eth",
                    "impact": "High",
                    "confidence": "Medium",
                    "description": "Reentrancy in VulnerableBank.withdraw",
                    "elements": [{"source_mapping": {"lines": [11, 12, 13, 14]}}],
                }
            ]
        }
    }
    slither_findings = parse_slither_json(
        json.dumps(slither_payload),
        filename="VulnerableBank.sol",
        source_text=VULNERABLE_SOL.decode("utf-8"),
    )
    assert len(slither_findings) == 1
    assert slither_findings[0].detector_id == "reentrancy-eth"
    assert slither_findings[0].severity.value == "High"
    assert slither_findings[0].start_line == 11
    assert slither_findings[0].end_line == 14


def test_runner_handles_missing_binary_and_timeout() -> None:
    with patch("app.analysis.slither_runner.run_sandboxed_command", side_effect=FileNotFoundError):
        res = run_slither(filename="SafeCounter.sol", source_bytes=SAFE_SOL)
        assert res.status == "unavailable"

    with patch(
        "app.analysis.slither_runner.run_sandboxed_command",
        side_effect=subprocess.TimeoutExpired(cmd="slither", timeout=10),
    ):
        res = run_slither(filename="SafeCounter.sol", source_bytes=SAFE_SOL, timeout_seconds=10)
        assert res.status == "timeout"


def test_scan_api_orchestrator_and_ownership(
    client: TestClient, db_session: Session, storage_service: StorageService
) -> None:
    headers_a = _register_and_get_headers(client, "scana@example.com")
    headers_b = _register_and_get_headers(client, "scanb@example.com")

    upload = client.post(
        "/api/v1/contracts/upload",
        headers=headers_a,
        files={"file": ("VulnerableBank.sol", VULNERABLE_SOL, "text/plain")},
    )
    contract_id = upload.json()["id"]

    with patch("app.services.scan_service.run_scan_task.delay") as mock_delay:
        create_resp = client.post(
            "/api/v1/scans",
            headers=headers_a,
            json={"contract_id": contract_id, "analyzers": ["slither", "custom"]},
        )
        assert create_resp.status_code == 201
        scan_id = create_resp.json()["id"]
        assert create_resp.json()["status"] == "pending"
        mock_delay.assert_called_once_with(scan_id)

    # Execute scan directly with slither unavailable -> partial failure still completes via custom
    with patch("app.analysis.slither_runner.run_sandboxed_command", side_effect=FileNotFoundError):
        scan = execute_scan(db_session, uuid.UUID(scan_id), storage_service)
        assert scan.status == ScanStatus.COMPLETED

    # Verify status, details, findings, and severity filtering
    status_resp = client.get(f"/api/v1/scans/{scan_id}/status", headers=headers_a)
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "completed"

    detail_resp = client.get(f"/api/v1/scans/{scan_id}", headers=headers_a)
    assert detail_resp.status_code == 200
    assert len(detail_resp.json()["tool_runs"]) == 2

    findings_resp = client.get(f"/api/v1/scans/{scan_id}/findings", headers=headers_a)
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    assert len(findings) >= 5

    high_only = client.get(
        f"/api/v1/scans/{scan_id}/findings?severity=High", headers=headers_a
    )
    assert high_only.status_code == 200
    assert all(f["severity"] == "High" for f in high_only.json())

    finding_id = findings[0]["id"]
    single_finding = client.get(f"/api/v1/findings/{finding_id}", headers=headers_a)
    assert single_finding.status_code == 200

    # Ownership isolation for User B
    assert client.get(f"/api/v1/scans/{scan_id}", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/scans/{scan_id}/findings", headers=headers_b).status_code == 404
    assert client.get(f"/api/v1/findings/{finding_id}", headers=headers_b).status_code == 404
    assert db_session.get(Scan, uuid.UUID(scan_id)) is not None
