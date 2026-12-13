import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.db.models import FindingSeverity, ScanStatus

AnalyzerName = Literal["slither", "custom"]


class ScanCreateRequest(BaseModel):
    contract_id: uuid.UUID
    analyzers: list[AnalyzerName] = Field(
        default_factory=lambda: ["slither", "custom"],
        min_length=1,
    )


class ScanToolRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tool_name: str
    tool_version: str | None
    status: str
    duration_ms: int | None
    error_summary: str | None
    created_at: datetime


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    contract_id: uuid.UUID
    status: ScanStatus
    risk_score: int | None
    scanner_version: str | None
    configuration: dict[str, Any]
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    tool_runs: list[ScanToolRunResponse] = []


class ScanStatusResponse(BaseModel):
    id: uuid.UUID
    status: ScanStatus
    risk_score: int | None
    started_at: datetime | None
    completed_at: datetime | None


class ScanListResponse(BaseModel):
    items: list[ScanResponse]
    total: int


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    detector_id: str
    tool_name: str
    title: str
    severity: FindingSeverity
    confidence: str | None
    description: str
    file_path: str | None
    start_line: int | None
    end_line: int | None
    code_snippet: str | None
    remediation: str | None
    created_at: datetime
