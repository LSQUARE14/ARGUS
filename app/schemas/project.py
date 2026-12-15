"""Project REST and aggregate-summary contracts."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ProjectCreate(BaseModel):
    """Input required to create an authorized reconnaissance scope."""

    name: str = Field(min_length=1, max_length=200)
    description: str | None = None
    targets: list[str]
    authorized_confirmed: bool = False


class ProjectUpdate(BaseModel):
    """Optional project fields for partial updates."""

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None
    targets: list[str] | None = None
    authorized_confirmed: bool | None = None


class ProjectRead(BaseModel):
    """A persisted project."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None
    targets: list[str]
    authorized_confirmed: bool
    created_at: datetime
    updated_at: datetime


class ProjectSummary(ProjectRead):
    """A project plus aggregate counts used by list and dashboard views."""

    task_count: int = Field(ge=0)
    findings_count: int = Field(ge=0)
