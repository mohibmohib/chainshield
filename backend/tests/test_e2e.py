import hashlib
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.analysis.orchestrator import execute_scan
from app.services.storage_service import StorageService

E2E_CONTRACT = b"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract E2EVault {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function sweep(address payable target, uint256 amount) external {
        require(tx.origin == owner, "Only owner");
        (bool sent, ) = target.call{value: amount}("");
        require(sent, "Failed");
    }
}
"""


def test_full_end_to_end_vertical_workflow(
    client: TestClient, db_session: Session, storage_service: StorageService
) -> None:
    # 0. Readiness check
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"

    # 1. Register user
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": "E2E Auditor",
            "email": "e2e@example.com",
            "password": "StrongPassword123",
        },
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # 2. Upload Solidity contract
    upload = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("E2EVault.sol", E2E_CONTRACT, "text/plain")},
        data={"name": "E2E Vault"},
    )
    assert upload.status_code == 201
    contract_id = upload.json()["id"]

    # 3. Queue scan
    with patch("app.services.scan_service.run_scan_task.delay") as mock_delay:
        scan_create = client.post(
            "/api/v1/scans",
            headers=headers,
            json={"contract_id": contract_id, "analyzers": ["custom"]},
        )
    assert scan_create.status_code == 201
    scan_id = scan_create.json()["id"]
    mock_delay.assert_called_once_with(scan_id)

    # 4. Execute worker orchestration
    scan = execute_scan(db_session, uuid.UUID(scan_id), storage_service)
    assert scan.status.value == "completed"
    assert scan.risk_score is not None and scan.risk_score > 0

    # 5. Fetch findings & request AI explanation
    findings = client.get(f"/api/v1/scans/{scan_id}/findings", headers=headers).json()
    assert len(findings) >= 3  # CS-001, CS-003, CS-005
    finding_id = findings[0]["id"]

    explain = client.post(f"/api/v1/findings/{finding_id}/explain", headers=headers)
    assert explain.status_code == 201
    assert explain.json()["provider"] == "mock"

    # 6. Generate & download PDF report
    report_resp = client.post(f"/api/v1/scans/{scan_id}/report", headers=headers)
    assert report_resp.status_code == 201
    report_id = report_resp.json()["id"]
    report_hash = report_resp.json()["report_hash"]

    pdf_dl = client.get(f"/api/v1/reports/{report_id}/download", headers=headers)
    assert pdf_dl.status_code == 200
    assert hashlib.sha256(pdf_dl.content).hexdigest() == report_hash

    # 7. Register on-chain & verify publicly
    cert_resp = client.post(f"/api/v1/reports/{report_id}/register", headers=headers)
    assert cert_resp.status_code == 201
    audit_id = cert_resp.json()["onchain_record_id"]

    verify_ok = client.post(
        "/api/v1/verify",
        json={"audit_id": audit_id, "report_hash": report_hash},
    )
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True

    # 8. Tampered hash fails
    verify_bad = client.post(
        "/api/v1/verify",
        json={"audit_id": audit_id, "report_hash": "f" * 64},
    )
    assert verify_bad.status_code == 200
    assert verify_bad.json()["valid"] is False

    # 9. Revocation invalidates verification
    revoke = client.post(f"/api/v1/reports/{report_id}/revoke", headers=headers)
    assert revoke.status_code == 200

    verify_revoked = client.post(
        "/api/v1/verify",
        json={"audit_id": audit_id, "report_hash": report_hash},
    )
    assert verify_revoked.status_code == 200
    assert verify_revoked.json()["valid"] is False
    assert verify_revoked.json()["revoked"] is True
