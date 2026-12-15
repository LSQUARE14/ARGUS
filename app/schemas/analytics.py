"""Analytics summaries and strict typed live reporting event payloads.

The live reporting DTOs mirror the coordinated ``snapshot`` and task-scoped
delta payloads. The SSE event name is carried in ``event`` and JSON data is
the typed payload directly, without a ``data``/``payload`` wrapper.

These DTOs describe passive reporting data only. Defining or validating them
does not establish stream commit ordering, snapshot read boundaries,
backpressure behavior, cache freshness, or backend readiness.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Self
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import ChartName, FindingType, Severity, TaskStatus, ToolName
from app.schemas.finding import FindingRead
from app.schemas.task import StepRead, TaskRead

__all__ = [
    "AnalyticsSummary",
    "ChartArtifactMetadata",
    "ChartName",
    "ChartsUpdatedEvent",
    "DashboardAnalyticsSummary",
    "NewFindingEvent",
    "StepStatusEvent",
    "TaskSnapshotEvent",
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


def _parse_chart_url(
    url: str,
) -> tuple[str, UUID | None, ChartName, dict[str, list[str]]]:
    """Parse one same-origin API chart URL and its canonical identity."""
    if (
        not url.startswith("/api/")
        or url != url.strip()
        or "\\" in url
        or any(character.isspace() or ord(character) < 32 for character in url)
    ):
        raise ValueError("url must be a same-origin API chart URL")
    parts = urlsplit(url)
    if parts.scheme or parts.netloc or parts.fragment:
        raise ValueError("url must be a same-origin API chart URL")
    segments = parts.path.split("/")
    if (
        len(segments) == 5
        and segments[1] == "api"
        and segments[2] == "dashboard"
        and segments[3] == "charts"
    ):
        scope_type: str = "dashboard"
        scope_id: UUID | None = None
        raw_chart = segments[4]
    elif (
        len(segments) == 6
        and segments[1] == "api"
        and segments[2] in {"tasks", "projects"}
        and segments[4] == "charts"
    ):
        scope_type = "task" if segments[2] == "tasks" else "project"
        try:
            scope_id = UUID(segments[3])
        except ValueError as exc:
            raise ValueError("url must be a same-origin API chart URL") from exc
        if str(scope_id) != segments[3]:
            raise ValueError("url must use the canonical scope UUID")
        raw_chart = segments[5]
    else:
        raise ValueError("url must be a same-origin API chart URL")
    chart_name = raw_chart[:-4] if raw_chart.endswith(".png") else raw_chart
    try:
        chart = ChartName(chart_name)
    except ValueError as exc:
        raise ValueError("url must reference a canonical chart name") from exc
    return scope_type, scope_id, chart, parse_qs(parts.query, keep_blank_values=True)


def _validate_task_scoped_chart_urls(
    chart_urls: dict[ChartName, str],
    task_id: UUID,
) -> None:
    """Require every chart URL to target its key within one task scope."""
    for chart, url in chart_urls.items():
        scope_type, scope_id, parsed_chart, _query = _parse_chart_url(url)
        if scope_type != "task" or scope_id != task_id:
            raise ValueError("chart_urls must use the task scope for this task")
        if parsed_chart != chart:
            raise ValueError("chart_urls values must reference their chart key")


def _validate_task_scoped_artifacts(
    artifacts: list[ChartArtifactMetadata],
    task_id: UUID,
) -> None:
    """Require every artifact URL to target the current task scope."""
    for artifact in artifacts:
        scope_type, scope_id, parsed_chart, _query = _parse_chart_url(artifact.url)
        if scope_type != "task" or scope_id != task_id:
            raise ValueError("chart_artifacts must use the task scope for this task")
        if parsed_chart != artifact.chart:
            raise ValueError("chart_artifacts urls must reference their chart")


class ChartArtifactMetadata(BaseModel):
    """Public chart artifact identity without filesystem paths.

    ``input_revision``, ``publication_cursor`` and ``file_version`` are
    independent numeric axes. None of them substitutes for another or for the
    snapshot's aggregate ``artifact_input_revision``.
    """

    model_config = ConfigDict(extra="forbid")

    chart: ChartName
    theme: Literal["dark", "light"]
    input_revision: int = Field(ge=0, strict=True)
    publication_cursor: int = Field(ge=0, strict=True)
    file_version: int = Field(ge=0, strict=True)
    url: str = Field(min_length=1)

    @model_validator(mode="after")
    def _verify_public_chart_url(self) -> Self:
        _scope_type, _scope_id, parsed_chart, query = _parse_chart_url(self.url)
        if parsed_chart != self.chart:
            raise ValueError("url must reference this artifact's chart")
        if query.get("theme") != [self.theme]:
            raise ValueError("url theme query must match this artifact's theme")
        if query.get("v") != [str(self.file_version)]:
            raise ValueError("url version query must match this artifact's file version")
        return self


class TaskSnapshotEvent(BaseModel):
    """Complete committed task projection emitted on each new connection.

    ``snapshot_cursor``, ``current_data_revision``, ``artifact_input_revision``,
    ``cache_version`` and each artifact's numeric fields are independent axes.
    ``artifact_input_revision`` is explicitly nullable and required, remaining
    ``null`` until the relevant chart set's freshness is established.
    """

    model_config = ConfigDict(extra="forbid")

    event: Literal["snapshot"]
    task_id: UUID
    snapshot_cursor: int = Field(ge=0, strict=True)
    timestamp: datetime
    task: TaskRead
    steps: list[StepRead]
    findings: list[FindingRead]
    analytics: AnalyticsSummary
    allowed_actions: list[str]
    can_export: bool = Field(strict=True)
    chart_urls: dict[ChartName, str]
    cache_version: int = Field(ge=0, strict=True)
    current_data_revision: int = Field(ge=0, strict=True)
    artifact_input_revision: int | None = Field(ge=0, strict=True)
    chart_artifacts: list[ChartArtifactMetadata]

    @model_validator(mode="after")
    def _verify_task_scope(self) -> Self:
        if self.task.id != self.task_id:
            raise ValueError("task.id must equal task_id")
        for step in self.steps:
            if step.task_id != self.task_id:
                raise ValueError("every step.task_id must equal task_id")
        for finding in self.findings:
            if finding.task_id != self.task_id:
                raise ValueError("every finding.task_id must equal task_id")
            if finding.project_id != self.task.project_id:
                raise ValueError("every finding.project_id must equal task.project_id")
        if self.analytics.scope_type != "task" or self.analytics.scope_id != self.task_id:
            raise ValueError("analytics must use the task scope for this task")
        if (
            self.analytics.total_findings != len(self.findings)
            or self.analytics.unique_findings > self.analytics.total_findings
        ):
            raise ValueError("analytics counts must match the snapshot findings")
        if len({finding.id for finding in self.findings}) != len(self.findings):
            raise ValueError("snapshot findings must have unique IDs")
        if len({step.id for step in self.steps}) != len(self.steps):
            raise ValueError("snapshot steps must have unique IDs")
        _validate_task_scoped_chart_urls(self.chart_urls, self.task_id)
        _validate_task_scoped_artifacts(self.chart_artifacts, self.task_id)
        return self


class TaskStatusEvent(BaseModel):
    """Cursor-bearing task status delta with authoritative export eligibility."""

    model_config = ConfigDict(extra="forbid")

    event: Literal["task-status"]
    task_id: UUID
    cursor: int = Field(ge=0, strict=True)
    timestamp: datetime
    current_data_revision: int = Field(ge=0, strict=True)
    status: TaskStatus
    allowed_actions: list[str]
    can_export: bool = Field(strict=True)


class StepStatusEvent(BaseModel):
    """Cursor-bearing step status delta for one task."""

    model_config = ConfigDict(extra="forbid")

    event: Literal["step-status"]
    task_id: UUID
    cursor: int = Field(ge=0, strict=True)
    timestamp: datetime
    current_data_revision: int = Field(ge=0, strict=True)
    step_id: UUID
    tool_name: ToolName
    status: TaskStatus
    allowed_actions: list[str]


class NewFindingEvent(BaseModel):
    """Cursor-bearing delta carrying one committed task finding."""

    model_config = ConfigDict(extra="forbid")

    event: Literal["new-finding"]
    task_id: UUID
    cursor: int = Field(ge=0, strict=True)
    timestamp: datetime
    current_data_revision: int = Field(ge=0, strict=True)
    finding: FindingRead

    @model_validator(mode="after")
    def _verify_task_scope(self) -> Self:
        if self.finding.task_id != self.task_id:
            raise ValueError("finding.task_id must equal task_id")
        return self


class ChartsUpdatedEvent(BaseModel):
    """Cursor-bearing task-scoped chart delta with independent revisions."""

    model_config = ConfigDict(extra="forbid")

    event: Literal["charts-updated"]
    task_id: UUID
    cursor: int = Field(ge=0, strict=True)
    timestamp: datetime
    current_data_revision: int = Field(ge=0, strict=True)
    scope_type: Literal["task"]
    scope_id: UUID
    chart_urls: dict[ChartName, str]
    cache_version: int = Field(ge=0, strict=True)
    artifact_input_revision: int | None = Field(ge=0, strict=True)
    chart_artifacts: list[ChartArtifactMetadata]

    @model_validator(mode="after")
    def _verify_task_scope(self) -> Self:
        if self.scope_id != self.task_id:
            raise ValueError("charts-updated must use the task scope for this task")
        _validate_task_scoped_chart_urls(self.chart_urls, self.task_id)
        _validate_task_scoped_artifacts(self.chart_artifacts, self.task_id)
        return self
