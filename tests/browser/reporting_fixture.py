"""Isolated tests-only real-template previews; not shipped reporting routes."""

import csv
import json
from functools import lru_cache
from io import BytesIO, StringIO
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from pydantic import BaseModel, ValidationError

from app.models.enums import ChartName, TaskStatus
from app.schemas.finding import FindingFilterParams, FindingRead, PaginatedFindings
from app.schemas.ui import FindingsTableViewModel
from tests.browser import live_fixtures as live
from tests.browser import reporting_fixtures as fixtures

ROOT = Path(__file__).resolve().parents[2]
app = FastAPI()
app.include_router(live.router)
app.mount("/static", StaticFiles(directory=ROOT / "app/static"), name="static")
environment = Environment(
    loader=FileSystemLoader(ROOT / "app/templates"),
    autoescape=select_autoescape(),
    undefined=StrictUndefined,
)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


def render(template: str, request: Request, model: BaseModel) -> HTMLResponse:
    theme = request.query_params.get("theme", "dark")
    if theme not in {"dark", "light"}:
        raise HTTPException(status_code=422)
    if hasattr(model, "chart_urls") and request.query_params.get("charts_ready") == "true":
        scope = model.analytics.scope_type if hasattr(model, "analytics") else model.scope_type
        identity = (
            model.analytics.scope_id
            if scope != "global" and hasattr(model, "analytics")
            else (model.scope_id if hasattr(model, "scope_id") else None)
        )
        prefix = "/api/dashboard" if scope == "global" else f"/api/{scope}s/{identity}"
        model.chart_urls = {
            name: f"{prefix}/charts/{name}?theme={theme}&v=707" for name in ChartName
        }
        model.artifact_input_revision = model.current_data_revision
        if request.query_params.get("charts_stale") == "true":
            model.artifact_input_revision = max(0, model.current_data_revision - 1)
    context = {field: getattr(model, field) for field in type(model).model_fields}
    return HTMLResponse(
        environment.get_template(template).render(
            request=request,
            theme=theme,
            **{key: value for key, value in context.items() if key != "theme"},
        )
    )


@app.get("/")
def dashboard(request: Request, empty: bool = False, page: int = 1) -> HTMLResponse:
    if page < 1 or page > 3:
        raise HTTPException(status_code=422)
    return render("pages/dashboard.html", request, fixtures.dashboard(empty=empty, page=page))


@app.get("/projects")
def projects(request: Request, empty: bool = False) -> HTMLResponse:
    return render("pages/projects.html", request, fixtures.projects(empty=empty))


@app.get("/projects/{project_id}")
def project_detail(
    request: Request, project_id: UUID, empty: bool = False, ineligible: bool = False
) -> HTMLResponse:
    if project_id not in {fixtures.PROJECT_A, fixtures.PROJECT_B, fixtures.PROJECT_EMPTY}:
        raise HTTPException(status_code=404)
    model = fixtures.project_detail(project_id, empty=empty or project_id == fixtures.PROJECT_EMPTY)
    if ineligible:
        model.can_export = False
    return render("pages/project_detail.html", request, model)


@app.get("/tasks/{task_id}")
def task_detail(
    request: Request,
    task_id: UUID,
    empty: bool = False,
    status: TaskStatus | None = None,
    unsafe: bool = False,
    long_step_error: bool = False,
    tool: str | None = None,
    severity: str | None = None,
    q: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> HTMLResponse:
    if task_id not in {fixtures.TASK_A, fixtures.TASK_SIBLING, fixtures.TASK_B}:
        raise HTTPException(status_code=404)
    model = fixtures.task_detail(
        task_id, empty=empty, status=status, long_step_error=long_step_error
    )
    if unsafe and model.findings_page.items:
        model.findings_page.items[0].title = '<img src=x onerror="window.fixtureAttack=true">'
        model.task.error_message = "<script>window.fixtureAttack=true</script>"
    if task_id in live.OVERRIDES:
        model = live.view(request, task_id)
    model.findings_page = filtered_page(
        model.findings_page.items, tool, severity, q, page, page_size
    )
    response = render("pages/task_detail.html", request, model)
    key, cookie = live.scene_cookie(
        task_id,
        {"empty": empty, "status": status, "unsafe": unsafe, "long_step_error": long_step_error},
    )
    response.set_cookie(key, cookie)
    return response


@app.get("/templates")
def templates(request: Request, empty: bool = False, long_ports: bool = False) -> HTMLResponse:
    return render(
        "pages/templates.html", request, fixtures.templates(empty=empty, long_ports=long_ports)
    )


def filtered_page(
    rows: list[FindingRead],
    tool: str | None,
    severity: str | None,
    q: str | None,
    page: int,
    page_size: int,
) -> PaginatedFindings:
    try:
        filters = FindingFilterParams(
            tool=tool or None,
            severity=severity or None,
            q=q or None,
            page=page,
            page_size=page_size,
        )
    except ValidationError as error:
        raise HTTPException(status_code=422, detail="Invalid finding filters") from error
    rows = [
        row
        for row in rows
        if (not filters.tool or row.tool_name == filters.tool)
        and (not filters.severity or row.severity == filters.severity)
        and (not filters.q or filters.q.casefold() in (row.title + " " + row.target).casefold())
    ]
    rows.sort(key=lambda row: (row.discovered_at, row.id), reverse=True)
    pages = (len(rows) + page_size - 1) // page_size
    actual_page = min(page, max(1, pages))
    return PaginatedFindings(
        items=rows[(actual_page - 1) * page_size : actual_page * page_size],
        total=len(rows),
        page=actual_page,
        page_size=page_size,
        pages=pages,
    )


@app.get("/partials/tasks/{task_id}/findings")
def findings_partial(
    request: Request,
    task_id: UUID,
    tool: str | None = None,
    severity: str | None = None,
    q: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> HTMLResponse:
    model = live.view(request, task_id)
    return render(
        "partials/findings_table.html",
        request,
        FindingsTableViewModel(
            task_id=task_id,
            findings_page=filtered_page(
                model.findings_page.items, tool, severity, q, page, page_size
            ),
            filters=FindingFilterParams(
                tool=tool or None,
                severity=severity or None,
                q=q or None,
                page=page,
                page_size=page_size,
            ),
        ),
    )


@app.get("/partials/tasks/{task_id}/charts")
def charts_partial(request: Request, task_id: UUID) -> HTMLResponse:
    task = live.view(request, task_id)
    theme = request.query_params.get("theme", "dark")
    metadata = live.cache_metadata(task_id, theme, task.current_data_revision)
    if len(metadata) == len(ChartName):
        task.artifact_input_revision = task.current_data_revision
        task.chart_urls = {item.chart: item.url for item in metadata}
    return render(
        "partials/charts_panel.html",
        request,
        fixtures.TargetChartsPanel(
            scope_type="task",
            scope_id=task_id,
            theme=request.query_params.get("theme", "dark"),
            cache_version=707,
            chart_urls=task.chart_urls,
            current_data_revision=task.current_data_revision,
            artifact_input_revision=task.artifact_input_revision,
        ),
    )


@app.get("/partials/tasks/{task_id}/status")
def status_partial(request: Request, task_id: UUID, ineligible: bool = False) -> HTMLResponse:
    task = live.view(request, task_id)
    return render(
        "partials/task_controls.html",
        request,
        fixtures.TargetTaskControls(
            task=task.task,
            steps=task.steps,
            allowed_actions=task.allowed_actions,
            can_export=False if ineligible else task.can_export,
        ),
    )


@lru_cache(maxsize=8)
def chart_image(theme: str, name: str) -> bytes:
    from matplotlib.figure import Figure

    figure = Figure(figsize=(8, 4.8), facecolor="#121c2e" if theme == "dark" else "white")
    axis = figure.subplots()
    axis.set_facecolor(figure.get_facecolor())
    color = "#edf2fa" if theme == "dark" else "#17263d"
    axis.bar(["Fixture A", "Fixture B"], [2, 1], color="#229f91")
    axis.tick_params(colors=color)
    axis.set_title(name.replace("_", " ") + " · fixture", color=color)
    buffer = BytesIO()
    figure.savefig(buffer, format="png")
    return buffer.getvalue()


@app.get("/api/dashboard/charts/{name}")
@app.get("/api/tasks/{scope_id}/charts/{name}")
@app.get("/api/projects/{scope_id}/charts/{name}")
def chart(
    request: Request, name: ChartName, theme: str = "dark", scope_id: UUID | None = None
) -> Response:
    if theme not in {"dark", "light"}:
        raise HTTPException(status_code=422)
    if scope_id is not None and "/tasks/" in request.url.path:
        live.record_chart(request, scope_id, theme, name)
    return Response(chart_image(theme, name.value), media_type="image/png")


@app.get("/api/tasks/{task_id}/analytics")
def task_analytics(request: Request, task_id: UUID) -> dict:
    return live.view(request, task_id).analytics.model_dump(mode="json")


@app.get("/api/tasks/{scope_id}/export")
@app.get("/api/projects/{scope_id}/export")
def export(request: Request, scope_id: UUID, format: str) -> Response:
    is_task = "/tasks/" in request.url.path
    known = (
        {fixtures.TASK_A, fixtures.TASK_SIBLING, fixtures.TASK_B}
        if is_task
        else {fixtures.PROJECT_A, fixtures.PROJECT_B, fixtures.PROJECT_EMPTY}
    )
    if scope_id not in known:
        raise HTTPException(status_code=404)
    if (is_task and scope_id == fixtures.TASK_SIBLING) or (
        not is_task and scope_id == fixtures.PROJECT_A
    ):
        return Response(status_code=409)
    rows = [
        row
        for row in fixtures.all_findings()
        if (row.task_id if is_task else row.project_id) == scope_id
    ]
    if format == "json":
        body = json.dumps([row.model_dump(mode="json") for row in rows])
        content_type = "application/json"
    elif format == "csv":
        buffer = StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "task_id", "project_id", "title"])
        writer.writerows([[row.id, row.task_id, row.project_id, row.title] for row in rows])
        body = buffer.getvalue()
        content_type = "text/csv"
    else:
        raise HTTPException(status_code=422)
    return Response(
        body,
        media_type=content_type,
        headers={"Content-Disposition": f'attachment; filename="fixture.{format}"'},
    )
