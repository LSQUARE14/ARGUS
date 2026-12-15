"""Strictly typed Jinja2 page and HTMX partial context ViewModels."""

from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import ChartName, ToolName
from app.schemas.analytics import AnalyticsSummary, DashboardAnalyticsSummary
from app.schemas.finding import FindingFilterParams, PaginatedFindings
from app.schemas.project import ProjectRead, ProjectSummary
from app.schemas.task import StepRead, TaskRead, TaskSummary
from app.schemas.template import TemplateRead


class ChartObservationViewModel(BaseModel):
    """Chart context shared by page and partial chart contexts.

    Chart URLs and revisions describe the separate chart observation read that
    accompanies each page or partial. ``current_data_revision`` and
    ``artifact_input_revision`` belong to that observation; they are not the
    report snapshot boundary, an SSE cursor, or the chart cache file version.
    """

    model_config = ConfigDict(from_attributes=True)

    chart_urls: dict[ChartName, str]
    current_data_revision: int = Field(ge=0)
    artifact_input_revision: int | None = Field(ge=0)


class DashboardViewModel(ChartObservationViewModel):
    """Context for the global dashboard page."""

    project_count: int = Field(ge=0)
    active_task_count: int = Field(ge=0)
    total_findings_count: int = Field(ge=0)
    active_tasks: list[TaskSummary]
    analytics: DashboardAnalyticsSummary
    findings_page: PaginatedFindings


class ProjectListViewModel(BaseModel):
    """Context for the project list page."""

    projects: list[ProjectSummary]


class ProjectDetailViewModel(ChartObservationViewModel):
    """Context for one project's detail page."""

    project: ProjectRead
    tasks: list[TaskSummary]
    templates: list[TemplateRead]
    analytics: AnalyticsSummary
    can_export: bool

    @model_validator(mode="after")
    def _verify_project_analytics_scope(self) -> Self:
        if self.analytics.scope_type != "project" or self.analytics.scope_id != self.project.id:
            raise ValueError("analytics must use the project scope for this project")
        return self


class TaskDetailViewModel(ChartObservationViewModel):
    """Context for one task's detail page.

    The report fields come from the task snapshot, while the inherited chart
    observation fields keep their separate revisions. ``can_export`` is the
    authoritative stored-status eligibility flag; templates never infer it.
    """

    task: TaskRead
    steps: list[StepRead]
    findings_page: PaginatedFindings
    analytics: AnalyticsSummary
    allowed_actions: list[str]
    can_export: bool

    @model_validator(mode="after")
    def _verify_task_analytics_scope(self) -> Self:
        if self.analytics.scope_type != "task" or self.analytics.scope_id != self.task.id:
            raise ValueError("analytics must use the task scope for this task")
        return self


class TemplateListViewModel(BaseModel):
    """Context for preset and custom template management."""

    presets: list[TemplateRead]
    custom_templates: list[TemplateRead]
    available_tools: list[ToolName]


class TaskControlsViewModel(BaseModel):
    """Context for task and per-step status/action controls.

    ``can_export`` is the authoritative stored-status eligibility flag; templates
    never infer it.
    """

    task: TaskRead
    steps: list[StepRead]
    allowed_actions: list[str]
    can_export: bool


class FindingsTableViewModel(BaseModel):
    """Context for a filtered, paginated live findings table."""

    task_id: UUID
    findings_page: PaginatedFindings
    filters: FindingFilterParams


class ChartsPanelViewModel(ChartObservationViewModel):
    """Context for theme-aware chart cards and cache-busted image URLs.

    The inherited chart observation fields keep their separate revisions and
    remain distinct from ``cache_version``, the newest per-theme PNG file version.
    """

    scope_type: Literal["task", "project"]
    scope_id: UUID
    theme: Literal["dark", "light"]
    cache_version: int = Field(ge=0)
