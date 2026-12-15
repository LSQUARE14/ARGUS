"""Finding ingestion, persistence, filtering, and pagination contracts."""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import FindingType, Severity, ToolName


class FindingCreate(BaseModel):
    """One normalized observation emitted by a scanner."""

    model_config = ConfigDict(from_attributes=True)

    step_id: UUID
    tool_name: ToolName
    finding_type: FindingType
    target: str = Field(min_length=1, max_length=512)
    title: str = Field(min_length=1, max_length=512)
    severity: Severity = Severity.INFO
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = Field(default=None, max_length=16)
    url: str | None = None
    status_code: int | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    raw_line: str
    dedup_key: str = Field(pattern=r"^[0-9a-f]{64}$")
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class FindingRead(FindingCreate):
    """A persisted finding with its database identity and aggregate links."""

    id: UUID
    task_id: UUID
    project_id: UUID


class PaginatedFindings(BaseModel):
    """One deterministic findings page and its pagination metadata."""

    items: list[FindingRead]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=200)
    pages: int = Field(ge=0)


class FindingFilterParams(BaseModel):
    """Supported finding filters and bounded page parameters."""

    tool: ToolName | None = None
    severity: Severity | None = None
    q: str | None = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=50, ge=1, le=200)
