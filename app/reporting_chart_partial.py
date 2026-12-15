"""Read-only task charts HTML partial over stored findings.

The route is standalone until production template registration. It renders
``partials/charts_panel.html`` from an injected ``Jinja2Templates`` dependency.
Chart URLs, file versions, and observation revisions come from
``StoredChartService.presentation``, whose read-only repeatable-read snapshot
closes before chart and template rendering start.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.requests import Request
from starlette.templating import Jinja2Templates

from app.analytics.charts import Theme
from app.reporting_charts import StoredChartService, get_stored_chart_service
from app.schemas.ui import ChartsPanelViewModel

__all__ = [
    "TEMPLATES_DIR",
    "TEMPLATE_NAME",
    "get_templates",
    "router",
    "task_charts_partial",
]

TEMPLATES_DIR: Final[Path] = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME: Final[str] = "partials/charts_panel.html"

router = APIRouter(tags=["partials"])


def get_templates() -> Jinja2Templates:
    """Return templates rooted at ``app/templates`` with HTML autoescaping."""
    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    return Jinja2Templates(env=environment)


@router.get("/partials/tasks/{task_id}/charts", response_class=HTMLResponse)
async def task_charts_partial(
    request: Request,
    task_id: UUID,
    charts: Annotated[StoredChartService, Depends(get_stored_chart_service)],
    templates: Annotated[Jinja2Templates, Depends(get_templates)],
    theme: Theme = "dark",
) -> HTMLResponse:
    """Render one task's themed chart panel from its stored findings."""
    presentation = await charts.presentation("task", task_id, theme)
    if isinstance(presentation, Mapping):
        fields: dict[str, Any] = dict(presentation)
    else:
        fields = {
            "chart_urls": presentation.chart_urls,
            "cache_version": presentation.cache_version,
            "current_data_revision": presentation.current_data_revision,
            "artifact_input_revision": presentation.artifact_input_revision,
        }
    view_model = ChartsPanelViewModel.model_validate(
        {
            **fields,
            "scope_type": "task",
            "scope_id": task_id,
            "theme": theme,
        }
    )
    context: dict[str, Any] = {
        **{field: getattr(view_model, field) for field in type(view_model).model_fields},
        "request": request,
    }
    return templates.TemplateResponse(
        request=request,
        name=TEMPLATE_NAME,
        context=context,
    )
