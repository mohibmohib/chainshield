import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ContractResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    name: str
    filename: str
    source_hash: str
    compiler_version: str | None
    created_at: datetime


class ContractListResponse(BaseModel):
    items: list[ContractResponse]
    total: int
