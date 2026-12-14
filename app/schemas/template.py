"""Custom template input and persisted template output contracts."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.scanner import ToolExecutionConfig


class TemplateCreate(BaseModel):
    """Input for a user-saved custom scan template."""

    name: str = Field(min_length=1, max_length=120)
    tool_configs: ToolExecutionConfig


class TemplateUpdate(BaseModel):
    """Optional custom-template fields for partial updates."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    tool_configs: ToolExecutionConfig | None = None


class TemplateRead(BaseModel):
    """A preset or custom scan template."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    is_preset: bool
    tool_configs: ToolExecutionConfig
    created_at: datetime
    updated_at: datetime
