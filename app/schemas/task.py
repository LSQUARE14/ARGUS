"""Task creation, persisted task/step output, and UI summary contracts."""

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ExecutionMode, TaskStatus, ToolName
from app.schemas.scanner import ToolConfigItem, ToolExecutionConfig


class TaskCreate(BaseModel):
    """Input for freezing and launching a task within a project."""

    name: str = Field(min_length=1, max_length=200)
    template_id: UUID | None = None
    targets: list[str]
    execution_mode: ExecutionMode = ExecutionMode.SEQUENTIAL
    chain_discovered_assets: bool = True
    tool_overrides: dict[ToolName, ToolConfigItem] | None = None


class TaskSummary(BaseModel):
    """A persisted task with its frozen configuration and finding count."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    template_id: UUID | None
    name: str
    targets: list[str]
    execution_mode: ExecutionMode
    chain_discovered_assets: bool
    resolved_config: ToolExecutionConfig
    status: TaskStatus
    started_at: datetime | None
    paused_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    created_at: datetime
    updated_at: datetime
    findings_count: int = Field(ge=0)


class TaskRead(TaskSummary):
    """Detailed task response; retains the complete summary contract."""


class StepRead(BaseModel):
    """A persisted scanner step and its currently allowed operator actions."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    task_id: UUID
    tool_name: ToolName
    step_order: int
    input_targets: list[str]
    status: TaskStatus
    pid: int | None
    pgid: int | None
    checkpoint_data: dict[str, Any]
    started_at: datetime | None
    finished_at: datetime | None
    exit_code: int | None
    error_message: str | None
    allowed_actions: list[str] = Field(default_factory=list)
