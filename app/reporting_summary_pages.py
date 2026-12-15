"""Standalone HTML reports over stored dashboard and project data.

Each route validates its report context and separate chart observation through
the public page ViewModels in ``app.schemas.ui``. Context fields are flattened
with ``getattr`` so nested models, enums, and datetimes stay typed for Jinja2.
Chart URLs and revisions describe the separate chart observation read; they
are not the report snapshot boundary or the chart cache file version.
"""

from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.charts import Theme
from app.db import session as db_session
from app.reporting_charts import StoredChartService, get_stored_chart_service
from app.reporting_dashboard import read_dashboard
from app.reporting_project_detail import read_project_detail
from app.schemas.ui import (
    ChartObservationViewModel,
    DashboardViewModel,
    ProjectDetailViewModel,
)

router = APIRouter(tags=["pages"])
_templates = Jinja2Templates(directory=Path(__file__).resolve().parent / "templates")
_MAX_PAGE = 2**63 - 1


def get_templates() -> Jinja2Templates:
    return _templates


async def get_session_factory() -> async_sessionmaker[AsyncSession]:
    return db_session.async_session_maker


_Templates = Annotated[Jinja2Templates, Depends(get_templates)]
_Sessions = Annotated[async_sessionmaker[AsyncSession], Depends(get_session_factory)]
_Charts = Annotated[StoredChartService, Depends(get_stored_chart_service)]


def _flatten_context(
    view_model: DashboardViewModel | ProjectDetailViewModel,
    *,
    request: Request,
    theme: Theme,
) -> dict[str, Any]:
    """Flatten the public page ViewModel while retaining typed field values."""
    return {
        "request": request,
        "theme": theme,
        **{field: getattr(view_model, field) for field in type(view_model).model_fields},
    }


@router.get("/", response_class=HTMLResponse)
async def dashboard_page(
    request: Request,
    sessions: _Sessions,
    charts: _Charts,
    templates: _Templates,
    page: Annotated[int, Query(ge=1, le=_MAX_PAGE)] = 1,
    theme: Theme = "dark",
) -> HTMLResponse:
    """Render the global report and independently materialized global charts."""
    report = await read_dashboard(sessions, page=page)
    observation = ChartObservationViewModel.model_validate(
        await charts.presentation("global", None, theme)
    )
    view_model = DashboardViewModel(
        project_count=report.project_count,
        active_task_count=report.active_task_count,
        total_findings_count=report.total_findings_count,
        active_tasks=report.active_tasks,
        analytics=report.analytics,
        findings_page=report.findings_page,
        chart_urls=observation.chart_urls,
        current_data_revision=observation.current_data_revision,
        artifact_input_revision=observation.artifact_input_revision,
    )
    return templates.TemplateResponse(
        request=request,
        name="pages/dashboard.html",
        context=_flatten_context(view_model, request=request, theme=theme),
    )


@router.get("/projects/{project_id}", response_class=HTMLResponse)
async def project_detail_page(
    request: Request,
    project_id: UUID,
    sessions: _Sessions,
    charts: _Charts,
    templates: _Templates,
    theme: Theme = "dark",
) -> HTMLResponse:
    """Render one stored project and independently materialized project charts."""
    report = await read_project_detail(sessions, project_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")

    observation = ChartObservationViewModel.model_validate(
        await charts.presentation("project", project_id, theme)
    )
    view_model = ProjectDetailViewModel(
        project=report.project,
        tasks=report.tasks,
        templates=report.templates,
        analytics=report.analytics,
        can_export=report.can_export,
        chart_urls=observation.chart_urls,
        current_data_revision=observation.current_data_revision,
        artifact_input_revision=observation.artifact_input_revision,
    )
    return templates.TemplateResponse(
        request=request,
        name="pages/project_detail.html",
        context=_flatten_context(view_model, request=request, theme=theme),
    )
