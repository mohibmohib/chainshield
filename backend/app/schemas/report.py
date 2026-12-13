import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AuditCertificateResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    report_id: uuid.UUID | None
    report_hash: str
    source_hash: str
    contract_address: str
    transaction_hash: str | None
    network: str
    onchain_record_id: str
    registration_status: str
    revoked_at: datetime | None
    created_at: datetime


class ReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    report_hash: str
    status: str
    created_at: datetime
    certificate: AuditCertificateResponse | None = None


class VerifyRequest(BaseModel):
    audit_id: str = Field(min_length=64, max_length=66)
    report_hash: str = Field(min_length=64, max_length=66)


class PublicVerificationResponse(BaseModel):
    audit_id: str
    valid: bool
    revoked: bool
    exists: bool
    report_hash: str | None = None
    source_hash: str | None = None
    contract_address: str | None = None
    transaction_hash: str | None = None
    network: str | None = None
    registered_at: datetime | None = None
    message: str
