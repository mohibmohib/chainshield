import hashlib
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.analysis.orchestrator import execute_scan
from app.api.deps import get_registry_client_dep
from app.blockchain.registry import AuditRegistryClient, BlockchainError
from app.main import app
from app.services.storage_service import StorageService

SAMPLE_CONTRACT = b"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ReportFixture {
    function check() external view returns (bool) {
        return tx.origin == msg.sender;
    }
}
"""


def _register_and_get_headers(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"name": "Auditor", "email": email, "password": "StrongPassword123"},
    )
    assert resp.status_code == 201
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_pdf_report_registration_verification_and_revocation(
    client: TestClient, db_session: Session, storage_service: StorageService
) -> None:
    headers_a = _register_and_get_headers(client, "repa@example.com")
    headers_b = _register_and_get_headers(client, "repb@example.com")

    upload = client.post(
        "/api/v1/contracts/upload",
        headers=headers_a,
        files={"file": ("ReportFixture.sol", SAMPLE_CONTRACT, "text/plain")},
    )
    contract_id = upload.json()["id"]

    with patch("app.services.scan_service.run_scan_task.delay"):
        scan_id = client.post(
            "/api/v1/scans",
            headers=headers_a,
            json={"contract_id": contract_id, "analyzers": ["custom"]},
        ).json()["id"]

    # Cannot generate report before scan completes
    early_report = client.post(f"/api/v1/scans/{scan_id}/report", headers=headers_a)
    assert early_report.status_code == 409

    execute_scan(db_session, uuid.UUID(scan_id), storage_service)

    # Generate PDF report
    rep_resp = client.post(f"/api/v1/scans/{scan_id}/report", headers=headers_a)
    assert rep_resp.status_code == 201
    report_data = rep_resp.json()
    report_id = report_data["id"]
    report_hash = report_data["report_hash"]
    assert len(report_hash) == 64

    # List scan reports
    list_rep = client.get(f"/api/v1/scans/{scan_id}/reports", headers=headers_a)
    assert list_rep.status_code == 200
    assert len(list_rep.json()) == 1
    assert list_rep.json()[0]["id"] == report_id

    # Download PDF and verify SHA-256 matches
    dl = client.get(f"/api/v1/reports/{report_id}/download", headers=headers_a)
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert dl.content.startswith(b"%PDF")
    assert hashlib.sha256(dl.content).hexdigest() == report_hash

    # Ownership check on report download
    assert client.get(f"/api/v1/reports/{report_id}/download", headers=headers_b).status_code == 404

    # Register on-chain (mock Sepolia)
    reg_resp = client.post(f"/api/v1/reports/{report_id}/register", headers=headers_a)
    assert reg_resp.status_code == 201
    cert = reg_resp.json()
    assert cert["registration_status"] == "confirmed"
    audit_id = cert["onchain_record_id"]

    # Public verification: matching hash passes
    ok_verify = client.post(
        "/api/v1/verify",
        json={"audit_id": audit_id, "report_hash": report_hash},
    )
    assert ok_verify.status_code == 200
    assert ok_verify.json()["valid"] is True
    assert ok_verify.json()["revoked"] is False

    # Public verification: tampered hash fails
    bad_verify = client.post(
        "/api/v1/verify",
        json={"audit_id": audit_id, "report_hash": "0" * 64},
    )
    assert bad_verify.status_code == 200
    assert bad_verify.json()["valid"] is False

    # Public GET certificate metadata
    pub_get = client.get(f"/api/v1/verify/{audit_id}")
    assert pub_get.status_code == 200
    assert pub_get.json()["report_hash"] == report_hash

    # Revoke certificate -> verification now returns valid=False, revoked=True
    revoke_resp = client.post(f"/api/v1/reports/{report_id}/revoke", headers=headers_a)
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["registration_status"] == "revoked"

    after_revoke = client.post(
        "/api/v1/verify",
        json={"audit_id": audit_id, "report_hash": report_hash},
    )
    assert after_revoke.status_code == 200
    assert after_revoke.json()["valid"] is False
    assert after_revoke.json()["revoked"] is True


class _FailingRegistry(AuditRegistryClient):
    def register_audit(self, **kwargs: str):  # type: ignore[override]
        raise BlockchainError("Sepolia RPC timeout")

    def revoke_audit(self, **kwargs: str) -> str:
        raise BlockchainError("Sepolia RPC timeout")

    def verify_audit(self, **kwargs: str) -> bool:
        return False

    def get_audit(self, **kwargs: str):  # type: ignore[override]
        return None


def test_blockchain_failure_preserves_report(
    client: TestClient, db_session: Session, storage_service: StorageService
) -> None:
    headers = _register_and_get_headers(client, "repfail@example.com")
    upload = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("ReportFixture.sol", SAMPLE_CONTRACT, "text/plain")},
    )
    with patch("app.services.scan_service.run_scan_task.delay"):
        scan_id = client.post(
            "/api/v1/scans",
            headers=headers,
            json={"contract_id": upload.json()["id"], "analyzers": ["custom"]},
        ).json()["id"]
    execute_scan(db_session, uuid.UUID(scan_id), storage_service)
    report_id = client.post(f"/api/v1/scans/{scan_id}/report", headers=headers).json()["id"]

    app.dependency_overrides[get_registry_client_dep] = lambda: _FailingRegistry()
    try:
        fail_reg = client.post(f"/api/v1/reports/{report_id}/register", headers=headers)
        assert fail_reg.status_code == 502
    finally:
        app.dependency_overrides.pop(get_registry_client_dep, None)

    # Report is still downloadable even though blockchain registration failed
    dl = client.get(f"/api/v1/reports/{report_id}/download", headers=headers)
    assert dl.status_code == 200
