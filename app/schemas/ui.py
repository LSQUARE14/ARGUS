"""Strictly typed Jinja2 page and HTMX partial context ViewModels."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.enums import ChartName, ToolName
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingFilterParams, FindingRead, PaginatedFindings
from app.schemas.project import ProjectRead, ProjectSummary
from app.schemas.task import StepRead, TaskRead, TaskSummary
from app.schemas.template import TemplateRead


class DashboardViewModel(BaseModel):
    """Context for the global dashboard page."""

    project_count: int = Field(ge=0)
    active_task_count: int = Field(ge=0)
    total_findings_count: int = Field(ge=0)
    active_tasks: list[TaskSummary]
    recent_findings: list[FindingRead]
    analytics: AnalyticsSummary
    chart_urls: dict[ChartName, str]


class ProjectListViewModel(BaseModel):
    """Context for the project list page."""

    projects: list[ProjectSummary]


class ProjectDetailViewModel(BaseModel):
    """Context for one project's detail page."""

    project: ProjectRead
    tasks: list[TaskSummary]
    templates: list[TemplateRead]
    analytics: AnalyticsSummary
    chart_urls: dict[ChartName, str]


class TaskDetailViewModel(BaseModel):
    """Context for one task's live detail page."""

    task: TaskRead
    steps: list[StepRead]
    findings_page: PaginatedFindings
    analytics: AnalyticsSummary
    chart_urls: dict[ChartName, str]
    allowed_actions: list[str]


class TemplateListViewModel(BaseModel):
    """Context for preset and custom template management."""

    presets: list[TemplateRead]
    custom_templates: list[TemplateRead]
    available_tools: list[ToolName]


class TaskControlsViewModel(BaseModel):
    """Context for task and per-step status/action controls."""

    task: TaskRead
    steps: list[StepRead]
    allowed_actions: list[str]


class FindingsTableViewModel(BaseModel):
    """Context for a filtered, paginated live findings table."""

    task_id: UUID
    findings_page: PaginatedFindings
    filters: FindingFilterParams


class ChartsPanelViewModel(BaseModel):
    """Context for theme-aware chart cards and cache-busted image URLs."""

    scope_type: Literal["task", "project"]
    scope_id: UUID
    theme: Literal["dark", "light"]
    chart_urls: dict[ChartName, str]
    cache_version: int = Field(ge=0)
