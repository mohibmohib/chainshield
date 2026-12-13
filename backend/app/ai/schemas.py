import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AIExplanationOutput(BaseModel):
    """Strict schema for structured AI advisory responses (Section 8.5)."""

    explanation: str = Field(min_length=10, max_length=4000)
    potential_impact: str = Field(min_length=5, max_length=2000)
    preconditions: str = Field(min_length=5, max_length=2000)
    suggested_remediation: str = Field(min_length=10, max_length=3000)
    illustrative_fix: str | None = Field(default=None, max_length=4000)
    validation_steps: str = Field(min_length=5, max_length=2000)
    limitations: str = Field(min_length=10, max_length=2000)


class AIExplanationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_id: uuid.UUID
    provider: str
    model: str
    explanation: str
    potential_impact: str
    preconditions: str
    suggested_fix: str
    illustrative_fix: str | None
    validation_steps: str
    limitations: str
    created_at: datetime
