import hashlib
import re
import uuid
from pathlib import Path

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AuditCertificate, Contract, Scan, User
from app.services.audit_log import record_audit_event
from app.services.storage_service import StorageService

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);", re.IGNORECASE)
_SOLIDITY_TOKEN_RE = re.compile(
    r"\b(pragma\s+solidity|contract\s+\w+|library\s+\w+|interface\s+\w+|abstract\s+contract\s+\w+)\b"
)
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def sanitize_filename(raw_filename: str | None) -> str:
    """Extract and sanitize the base filename without trusting directory components."""
    if not raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A Solidity filename is required.",
        )
    base_name = Path(raw_filename.replace("\\", "/")).name.strip()
    if not base_name or not base_name.lower().endswith(".sol"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .sol Solidity source files are supported.",
        )
    sanitized = _SAFE_FILENAME_RE.sub("_", base_name)
    if len(sanitized) > 255:
        sanitized = f"{sanitized[:250]}.sol"
    return sanitized


def validate_solidity_content(raw_bytes: bytes) -> tuple[str, str | None]:
    """Validate uploaded Solidity bytes and return (source_text, extracted_compiler_version)."""
    settings = get_settings()
    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded Solidity file is empty.",
        )
    if len(raw_bytes) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_BYTES} bytes.",
        )
    if b"\x00" in raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Binary or null-byte content is not allowed in Solidity source files.",
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Solidity source file must be valid UTF-8 text.",
        ) from None

    if not _SOLIDITY_TOKEN_RE.search(text):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File does not appear to contain valid Solidity declarations.",
        )

    pragma_match = _PRAGMA_RE.search(text)
    compiler_version = pragma_match.group(1).strip()[:64] if pragma_match else None
    return text, compiler_version


def create_contract_from_upload(
    db: Session,
    *,
    owner: User,
    raw_filename: str | None,
    raw_bytes: bytes,
    contract_name: str | None,
    storage: StorageService,
    ip_address: str | None = None,
) -> Contract:
    """Validate, hash, store privately, and persist a Solidity contract upload."""
    safe_filename = sanitize_filename(raw_filename)
    _, compiler_version = validate_solidity_content(raw_bytes)
    source_hash = hashlib.sha256(raw_bytes).hexdigest()

    display_name = (contract_name or Path(safe_filename).stem).strip()
    if not display_name:
        display_name = Path(safe_filename).stem
    display_name = display_name[:255]

    storage_path = storage.save_bytes(
        category="contracts",
        owner_scope=str(owner.id),
        extension=".sol",
        content=raw_bytes,
    )

    contract = Contract(
        user_id=owner.id,
        name=display_name,
        filename=safe_filename,
        source_hash=source_hash,
        compiler_version=compiler_version,
        storage_path=storage_path,
    )
    db.add(contract)
    db.flush()

    record_audit_event(
        db,
        user_id=owner.id,
        action="contract.uploaded",
        resource_type="contract",
        resource_id=str(contract.id),
        ip_address=ip_address,
        metadata={"filename": safe_filename, "source_hash": source_hash},
    )
    db.commit()
    db.refresh(contract)
    return contract


def list_owned_contracts(
    db: Session,
    *,
    owner: User,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Contract], int]:
    """Return paginated contracts owned by the authenticated user."""
    total = db.scalar(
        select(func.count()).select_from(Contract).where(Contract.user_id == owner.id)
    ) or 0
    items = list(
        db.scalars(
            select(Contract)
            .where(Contract.user_id == owner.id)
            .order_by(Contract.created_at.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return items, total


def get_owned_contract(db: Session, *, contract_id: uuid.UUID, owner: User) -> Contract:
    """Return a contract if owned by the user, otherwise raise 404 (avoiding IDOR leaks)."""
    contract = db.scalar(
        select(Contract).where(Contract.id == contract_id, Contract.user_id == owner.id)
    )
    if contract is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Contract not found.",
        )
    return contract


def delete_owned_contract(
    db: Session,
    *,
    contract_id: uuid.UUID,
    owner: User,
    storage: StorageService,
    ip_address: str | None = None,
) -> None:
    """Delete an owned contract unless it has a confirmed on-chain audit certificate."""
    contract = get_owned_contract(db, contract_id=contract_id, owner=owner)

    confirmed_cert = db.scalar(
        select(AuditCertificate)
        .join(Scan, AuditCertificate.scan_id == Scan.id)
        .where(
            Scan.contract_id == contract.id,
            AuditCertificate.registration_status == "confirmed",
        )
    )
    if confirmed_cert is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Contract cannot be deleted because it has a confirmed on-chain audit certificate.",
        )

    storage_path = contract.storage_path
    db.delete(contract)
    record_audit_event(
        db,
        user_id=owner.id,
        action="contract.deleted",
        resource_type="contract",
        resource_id=str(contract_id),
        ip_address=ip_address,
    )
    db.commit()
    storage.delete_file(storage_path)
