import hashlib
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AuditCertificate, AuditLog, Contract, Scan, ScanStatus
from app.services.storage_service import StorageService

SAMPLE_SOL = b"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SimpleVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
"""


def _register_and_get_headers(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"name": "Tester", "email": email, "password": "StrongPassword123"},
    )
    assert resp.status_code == 201
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_upload_list_get_and_delete_contract(
    client: TestClient, db_session: Session, storage_service: StorageService
) -> None:
    headers = _register_and_get_headers(client, "owner@example.com")

    upload = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("../../SimpleVault.sol", SAMPLE_SOL, "text/plain")},
        data={"name": "Simple Vault"},
    )
    assert upload.status_code == 201
    data = upload.json()
    assert data["name"] == "Simple Vault"
    assert data["filename"] == "SimpleVault.sol"
    assert data["compiler_version"] == "^0.8.24"
    assert data["source_hash"] == hashlib.sha256(SAMPLE_SOL).hexdigest()

    # Verify stored in private UUID path, not user-supplied path
    contract_row = db_session.get(Contract, uuid.UUID(data["id"]))
    assert contract_row is not None
    assert ".." not in contract_row.storage_path
    assert "SimpleVault" not in contract_row.storage_path
    assert storage_service.read_bytes(contract_row.storage_path) == SAMPLE_SOL

    # List & get
    listing = client.get("/api/v1/contracts", headers=headers)
    assert listing.status_code == 200
    assert listing.json()["total"] == 1

    fetched = client.get(f"/api/v1/contracts/{data['id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["id"] == data["id"]

    # Delete
    deleted = client.delete(f"/api/v1/contracts/{data['id']}", headers=headers)
    assert deleted.status_code == 204
    assert db_session.get(Contract, uuid.UUID(data["id"])) is None

    # Audit logs recorded
    actions = list(db_session.scalars(select(AuditLog.action)).all())
    assert "contract.uploaded" in actions
    assert "contract.deleted" in actions


def test_upload_validation_rejects_bad_inputs(client: TestClient) -> None:
    headers = _register_and_get_headers(client, "val@example.com")

    # Wrong extension
    bad_ext = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("evil.txt", SAMPLE_SOL, "text/plain")},
    )
    assert bad_ext.status_code == 400

    # Empty file
    empty = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("empty.sol", b"", "text/plain")},
    )
    assert empty.status_code == 400

    # Null bytes
    null_bytes = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("bin.sol", b"pragma solidity ^0.8.0;\x00", "text/plain")},
    )
    assert null_bytes.status_code == 400

    # Non-Solidity text
    non_sol = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("notes.sol", b"hello world nothing here", "text/plain")},
    )
    assert non_sol.status_code == 400

    # Oversized file
    limit = get_settings().MAX_UPLOAD_SIZE_BYTES
    oversized = client.post(
        "/api/v1/contracts/upload",
        headers=headers,
        files={"file": ("big.sol", b"pragma solidity ^0.8.0;\n" + b"a" * limit, "text/plain")},
    )
    assert oversized.status_code == 413


def test_contract_ownership_isolation_and_retention_lock(
    client: TestClient, db_session: Session
) -> None:
    headers_a = _register_and_get_headers(client, "usera@example.com")
    headers_b = _register_and_get_headers(client, "userb@example.com")

    upload = client.post(
        "/api/v1/contracts/upload",
        headers=headers_a,
        files={"file": ("Vault.sol", SAMPLE_SOL, "text/plain")},
    )
    contract_id = upload.json()["id"]

    # User B cannot see or delete User A's contract
    assert client.get("/api/v1/contracts", headers=headers_b).json()["total"] == 0
    assert client.get(f"/api/v1/contracts/{contract_id}", headers=headers_b).status_code == 404
    assert client.delete(f"/api/v1/contracts/{contract_id}", headers=headers_b).status_code == 404

    # Retention rule: confirmed on-chain certificate blocks deletion
    scan = Scan(contract_id=uuid.UUID(contract_id), status=ScanStatus.COMPLETED)
    db_session.add(scan)
    db_session.flush()
    cert = AuditCertificate(
        scan_id=scan.id,
        report_hash="a" * 64,
        source_hash="b" * 64,
        contract_address="0x" + "1" * 40,
        network="sepolia",
        onchain_record_id="0x" + "2" * 64,
        registration_status="confirmed",
    )
    db_session.add(cert)
    db_session.commit()

    locked = client.delete(f"/api/v1/contracts/{contract_id}", headers=headers_a)
    assert locked.status_code == 409
