"""Analytics summaries and typed server-sent event payloads."""

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ChartName, FindingType, Severity, TaskStatus, ToolName
from app.schemas.finding import FindingRead

__all__ = [
    "AnalyticsSummary",
    "ChartName",
    "ChartsUpdatedEvent",
    "DashboardAnalyticsSummary",
    "NewFindingEvent",
    "StepStatusEvent",
    "TaskStatusEvent",
]


class AnalyticsSummary(BaseModel):
    """Aggregated finding counts and chart-ready series for one scope."""

    scope_type: Literal["task", "project"]
    scope_id: UUID
    total_findings: int = Field(ge=0)
    unique_findings: int = Field(ge=0)
    counts_by_severity: dict[Severity, int]
    counts_by_tool: dict[ToolName, int]
    counts_by_type: dict[FindingType, int]
    port_distribution: list[dict[str, Any]]
    timeline_buckets: list[dict[str, Any]]


class DashboardAnalyticsSummary(BaseModel):
    """All-project analytics, counting unique findings within each project."""

    model_config = ConfigDict(extra="forbid")

    scope_type: Literal["global"] = "global"
    total_findings: int = Field(ge=0)
    unique_findings: int = Field(ge=0)
    counts_by_severity: dict[Severity, int]
    counts_by_tool: dict[ToolName, int]
    counts_by_type: dict[FindingType, int]
    port_distribution: list[dict[str, Any]]
    timeline_buckets: list[dict[str, Any]]


class TaskStatusEvent(BaseModel):
    """Committed task state published to live task subscribers."""

    event: Literal["task-status"] = "task-status"
    task_id: UUID
    status: TaskStatus
    allowed_actions: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class StepStatusEvent(BaseModel):
    """Committed step state published to live task subscribers."""

    event: Literal["step-status"] = "step-status"
    task_id: UUID
    step_id: UUID
    tool_name: ToolName
    status: TaskStatus
    allowed_actions: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NewFindingEvent(BaseModel):
    """A newly committed finding published to live task subscribers."""

    event: Literal["new-finding"] = "new-finding"
    task_id: UUID
    finding: FindingRead
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ChartsUpdatedEvent(BaseModel):
    """Finalized chart files and their cache version for one scope."""

    event: Literal["charts-updated"] = "charts-updated"
    scope_type: Literal["task", "project"]
    scope_id: UUID
    cache_version: int = Field(ge=0)
    chart_urls: dict[ChartName, str]
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
