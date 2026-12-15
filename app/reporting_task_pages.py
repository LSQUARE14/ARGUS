"""Standalone read-only task detail report page.

The route owns ``GET /tasks/{task_id}`` and renders ``pages/task_detail.html``
through the injected template provider. Report fields come from the stored
task-detail reader snapshot: analytics and the task finding count cover all
eligible findings, while ``tool``/``severity``/``q``/``page``/``page_size``
filters apply only to the findings page. Chart URLs and revisions come from the
separate stored-chart observation read.

The typed context is the public ``TaskDetailViewModel`` flattened together with
``request`` and ``theme``. Missing tasks raise ``404`` before any chart or
template work; path, filter, and theme validation raise ``422``. Rendering
reports the authoritative task and per-step ``allowed_actions`` derived from
``TaskStateMachine.allowed_actions`` for the stored statuses.
"""

from __future__ import annotations

from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.charts import Theme
from app.reporting_charts import StoredChartService, get_stored_chart_service
from app.reporting_partials import get_findings_filters
from app.reporting_summary_pages import get_session_factory, get_templates
from app.reporting_task_detail import read_task_detail
from app.schemas.finding import FindingFilterParams
from app.schemas.ui import ChartObservationViewModel, TaskDetailViewModel

__all__ = [
    "get_session_factory",
    "get_templates",
    "router",
    "task_detail_page",
]

_TASK_DETAIL_TEMPLATE: Final[str] = "pages/task_detail.html"

router = APIRouter(tags=["pages"])

_Sessions = Annotated[async_sessionmaker[AsyncSession], Depends(get_session_factory)]
_Templates = Annotated[Jinja2Templates, Depends(get_templates)]
_Charts = Annotated[StoredChartService, Depends(get_stored_chart_service)]
_Filters = Annotated[FindingFilterParams, Depends(get_findings_filters)]


def _flatten_context(
    view_model: TaskDetailViewModel,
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


@router.get("/tasks/{task_id}", response_class=HTMLResponse)
async def task_detail_page(
    request: Request,
    task_id: UUID,
    sessions: _Sessions,
    charts: _Charts,
    templates: _Templates,
    filters: _Filters,
    theme: Theme = "dark",
) -> HTMLResponse:
    """Render one stored task's report, filtered findings, and chart URLs."""
    report = await read_task_detail(sessions, task_id, filters)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )

    observation = ChartObservationViewModel.model_validate(
        await charts.presentation("task", task_id, theme)
    )
    view_model = TaskDetailViewModel(
        task=report.task,
        steps=report.steps,
        findings_page=report.findings_page,
        analytics=report.analytics,
        allowed_actions=report.allowed_actions,
        can_export=report.can_export,
        chart_urls=observation.chart_urls,
        current_data_revision=observation.current_data_revision,
        artifact_input_revision=observation.artifact_input_revision,
    )
    return templates.TemplateResponse(
        request=request,
        name=_TASK_DETAIL_TEMPLATE,
        context=_flatten_context(view_model, request=request, theme=theme),
    )
