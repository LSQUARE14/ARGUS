"""Exercise standalone summary pages with stored data and isolated chart files."""

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from jinja2 import DictLoader, Environment, StrictUndefined
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import reporting_charts, reporting_summary_pages
from app.analytics.charts import PNG_SIGNATURE, ChartRenderer, ScopeType, Theme
from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.reporting_charts import ChartPresentation, StoredChartService
from app.schemas.analytics import AnalyticsSummary, DashboardAnalyticsSummary
from app.schemas.finding import PaginatedFindings
from app.schemas.project import ProjectRead
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import TaskSummary
from app.schemas.template import TemplateRead

_TARGET = "summary.example.invalid"
_PROJECT_NAME = "<stored project>"
_TASK_NAME = "<stored task>"
_FINDING_TITLE = "<stored finding>"
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")
_DASHBOARD = "pages/dashboard.html"
_PROJECT = "pages/project_detail.html"
_COMMON_KEYS = {
    "request",
    "theme",
    "chart_urls",
    "current_data_revision",
    "artifact_input_revision",
}
_CHARTS = (
    '<section data-theme="{{ theme }}" data-revision="{{ current_data_revision }}"'
    ' data-input-revision="{{ artifact_input_revision }}">'
    '{% for name, url in chart_urls.items() %}<img src="{{ url }}" alt="{{ name }}">{% endfor %}'
    "</section>"
)


class _Templates:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._templates = Jinja2Templates(
            env=Environment(
                autoescape=True,
                undefined=StrictUndefined,
                loader=DictLoader(
                    {
                        _DASHBOARD: (
                            '<div data-page="{{ findings_page.page }}">'
                            "{% for task in active_tasks %}<p>{{ task.name }}</p>{% endfor %}"
                            "{% for finding in findings_page['items'] %}"
                            '<a href="/tasks/{{ finding.task_id }}">{{ finding.title }}</a>'
                            '<a href="/projects/{{ finding.project_id }}">Project</a>'
                            "{% else %}<p>No stored findings.</p>{% endfor %}</div>" + _CHARTS
                        ),
                        _PROJECT: (
                            "<h1>{{ project.name }}</h1>"
                            "{% for task in tasks %}<p>{{ task.name }} "
                            "{{ task.updated_at.isoformat() }}</p>{% endfor %}"
                            '{% if can_export %}<a href="/api/projects/{{ project.id }}/export?'
                            'format=json">Download</a>{% endif %}' + _CHARTS
                        ),
                    }
                ),
            )
        )

    def TemplateResponse(  # noqa: N802 - mirrors the Starlette call
        self, *, request: Request, name: str, context: dict[str, Any]
    ) -> HTMLResponse:
        self.calls.append((name, context.copy()))
        return self._templates.TemplateResponse(request=request, name=name, context=context)


@pytest.fixture
def templates() -> _Templates:
    return _Templates()


@pytest.fixture
def renderer(tmp_path: Path) -> ChartRenderer:
    return ChartRenderer(tmp_path / "charts")


@pytest.fixture
def charts(
    session_factory: async_sessionmaker[AsyncSession], renderer: ChartRenderer
) -> StoredChartService:
    return StoredChartService(session_factory, renderer)


@pytest.fixture
async def summary_client(
    session_factory: async_sessionmaker[AsyncSession],
    templates: _Templates,
    charts: StoredChartService,
) -> AsyncIterator[httpx.AsyncClient]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"

    application = FastAPI()
    application.include_router(reporting_summary_pages.router)
    application.include_router(reporting_charts.router)
    application.dependency_overrides[reporting_summary_pages.get_session_factory] = lambda: (
        session_factory
    )
    application.dependency_overrides[reporting_summary_pages.get_templates] = lambda: templates
    application.dependency_overrides[reporting_charts.get_stored_chart_service] = lambda: charts
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def _add_task(
    session: AsyncSession, project: Project, status: TaskStatus
) -> tuple[ScanTask, TaskStep]:
    task = ScanTask(
        project_id=project.id,
        name=_TASK_NAME,
        targets=project.targets,
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config=_QUICK_CONFIG,
        status=status,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        task_id=task.id,
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        input_targets=project.targets,
    )
    session.add(step)
    await session.flush()
    return task, step


def _finding(task: ScanTask, step: TaskStep, number: int) -> Finding:
    return Finding(
        id=UUID(int=number),
        project_id=task.project_id,
        task_id=task.id,
        step_id=step.id,
        target=_TARGET,
        title=_FINDING_TITLE,
        tool_name=ToolName.SUBFINDER,
        finding_type=FindingType.SUBDOMAIN,
        severity=Severity.INFO,
        raw_line="Stored observation",
        dedup_key=f"{number:064x}",
        discovered_at=datetime(2026, 12, 15, tzinfo=UTC),
    )


async def test_empty_dashboard(summary_client: httpx.AsyncClient, templates: _Templates) -> None:
    response = await summary_client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "No stored findings." in response.text
    [(name, context)] = templates.calls
    assert name == _DASHBOARD
    assert set(context) == _COMMON_KEYS | {
        "project_count",
        "active_task_count",
        "total_findings_count",
        "active_tasks",
        "analytics",
        "findings_page",
    }
    assert isinstance(context["request"], Request)
    assert context["request"].url.path == "/"
    assert context["theme"] == "dark"
    for key in ("project_count", "active_task_count", "total_findings_count"):
        assert context[key] == 0
    assert context["active_tasks"] == []
    analytics = context["analytics"]
    assert isinstance(analytics, DashboardAnalyticsSummary)
    assert analytics.scope_type == "global"
    assert "scope_id" not in analytics.model_dump()
    assert context["findings_page"] == PaginatedFindings(
        items=[], page=1, page_size=50, total=0, pages=0
    )


async def test_paging_eligibility_and_chart_urls_match_their_scopes(
    summary_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    templates: _Templates,
    renderer: ChartRenderer,
) -> None:
    async with session_factory.begin() as writer:
        first = Project(name=_PROJECT_NAME, targets=[_TARGET])
        second = Project(name="Second project", targets=[_TARGET])
        writer.add_all([first, second])
        writer.add(
            ScanTemplate(name="Stored template", is_preset=False, tool_configs=_QUICK_CONFIG)
        )
        await writer.flush()
        running, running_step = await _add_task(writer, first, TaskStatus.RUNNING)
        completed, completed_step = await _add_task(writer, second, TaskStatus.COMPLETED)
        writer.add(_finding(running, running_step, 1))
        writer.add_all(_finding(completed, completed_step, number) for number in range(2, 52))

    dashboard = await summary_client.get("/?page=2&theme=light")
    project = await summary_client.get(f"/projects/{first.id}?theme=light")
    terminal = await summary_client.get(f"/projects/{second.id}")

    assert dashboard.status_code == project.status_code == terminal.status_code == 200
    [
        (dashboard_name, dashboard_context),
        (project_name, project_context),
        (_, terminal_context),
    ] = templates.calls
    assert dashboard_name == _DASHBOARD
    assert dashboard_context["project_count"] == 2
    assert dashboard_context["active_task_count"] == 1
    assert dashboard_context["total_findings_count"] == 51
    [active_task] = dashboard_context["active_tasks"]
    assert isinstance(active_task, TaskSummary)
    assert active_task.id == running.id
    page = dashboard_context["findings_page"]
    assert isinstance(page, PaginatedFindings)
    assert (page.page, page.pages, page.total) == (2, 2, 51)
    [finding] = page.items
    assert (finding.id, finding.task_id, finding.project_id) == (UUID(int=1), running.id, first.id)
    assert f'/tasks/{running.id}"' in dashboard.text
    assert f'/projects/{first.id}"' in dashboard.text
    assert _FINDING_TITLE not in dashboard.text
    assert "&lt;stored finding&gt;" in dashboard.text

    assert project_name == _PROJECT
    assert set(project_context) == _COMMON_KEYS | {
        "project",
        "tasks",
        "templates",
        "analytics",
        "can_export",
    }
    assert project_context["request"].url.path == f"/projects/{first.id}"
    assert isinstance(project_context["project"], ProjectRead)
    assert project_context["project"].id == first.id
    assert project_context["can_export"] is False
    assert terminal_context["can_export"] is True
    assert "/export?" not in project.text
    assert f"/api/projects/{second.id}/export?format=json" in terminal.text
    [project_task] = project_context["tasks"]
    assert isinstance(project_task, TaskSummary)
    assert project_task == active_task
    [stored_template] = project_context["templates"]
    assert isinstance(stored_template, TemplateRead)
    assert stored_template.name == "Stored template"
    analytics = project_context["analytics"]
    assert isinstance(analytics, AnalyticsSummary)
    assert (analytics.scope_type, analytics.scope_id, analytics.total_findings) == (
        "project",
        first.id,
        1,
    )
    assert _PROJECT_NAME not in project.text
    assert "&lt;stored project&gt;" in project.text
    assert _TASK_NAME not in project.text
    assert "&lt;stored task&gt;" in project.text

    scopes: tuple[tuple[ScopeType, UUID | None, str, dict[str, Any]], ...] = (
        ("global", None, "/api/dashboard/charts", dashboard_context),
        ("project", first.id, f"/api/projects/{first.id}/charts", project_context),
    )
    for scope, scope_id, prefix, context in scopes:
        assert context["theme"] == "light"
        assert context["current_data_revision"] >= 0
        assert context["current_data_revision"] == context["artifact_input_revision"]
        urls = cast(dict[ChartName, str], context["chart_urls"])
        assert set(urls) == set(ChartName)
        assert all(isinstance(name, ChartName) for name in urls)
        for chart, url in urls.items():
            parsed = urlsplit(url)
            assert parsed.path == f"{prefix}/{chart.value}.png"
            assert not parsed.netloc
            version = renderer.chart_path(scope, scope_id, "light", chart).stat().st_mtime_ns
            assert parse_qs(parsed.query) == {"theme": ["light"], "v": [str(version)]}
            image_response = await summary_client.get(url)
            assert image_response.status_code == 200
            assert image_response.content.startswith(PNG_SIGNATURE)


async def test_invalid_inputs_and_missing_project_render_nothing(
    summary_client: httpx.AsyncClient,
    templates: _Templates,
    renderer: ChartRenderer,
    charts: StoredChartService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    presentation = AsyncMock(wraps=charts.presentation)
    monkeypatch.setattr(charts, "presentation", presentation)
    missing = f"/projects/{uuid4()}"
    for url in (
        "/?page=0",
        "/?page=1.5",
        "/?page=9223372036854775808",
        "/?theme=invalid",
        "/projects/invalid",
        f"{missing}?theme=invalid",
    ):
        assert (await summary_client.get(url)).status_code == 422

    response = await summary_client.get(missing)
    assert response.status_code == 404
    assert response.json() == {"detail": "Project not found"}
    assert (await summary_client.post("/")).status_code == 405
    assert (await summary_client.post(missing)).status_code == 405
    presentation.assert_not_awaited()
    assert templates.calls == []
    assert not renderer.charts_dir.exists()


async def test_uncommitted_project_is_invisible_to_both_pages(
    summary_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    templates: _Templates,
) -> None:
    async with session_factory() as writer:
        pending = Project(name="Uncommitted report", targets=[_TARGET])
        writer.add(pending)
        await writer.flush()

        assert (await summary_client.get(f"/projects/{pending.id}")).status_code == 404
        assert (await summary_client.get("/")).status_code == 200
        assert templates.calls[0][1]["project_count"] == 0
        assert writer.in_transaction()

    async with session_factory() as reader:
        assert (await reader.scalars(select(Project.id))).all() == []


async def test_commit_between_report_and_chart_reads_preserves_each_projection(
    summary_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    charts: StoredChartService,
    templates: _Templates,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory.begin() as writer:
        project = Project(name="Stored project", targets=[_TARGET])
        writer.add(project)
        await writer.flush()
        task, step = await _add_task(writer, project, TaskStatus.COMPLETED)

    present = charts.presentation
    previous = await present("project", project.id, "dark")

    async def present_after_commit(
        scope: ScopeType, scope_id: UUID | None, theme: Theme
    ) -> ChartPresentation:
        async with session_factory.begin() as writer:
            writer.add(_finding(task, step, 1))
        return await present(scope, scope_id, theme)

    with monkeypatch.context() as patch:
        patch.setattr(charts, "presentation", present_after_commit)
        response = await summary_client.get(f"/projects/{project.id}")

    assert response.status_code == 200
    [(_, context)] = templates.calls
    assert context["analytics"].total_findings == 0
    assert context["tasks"][0].findings_count == 0
    current = await present("project", project.id, "dark")
    assert current.current_data_revision > previous.current_data_revision
    assert context["current_data_revision"] == current.current_data_revision
    assert context["artifact_input_revision"] == current.artifact_input_revision
    assert context["chart_urls"] == current.chart_urls

    assert (await summary_client.get(f"/projects/{project.id}")).status_code == 200
    assert templates.calls[-1][1]["analytics"].total_findings == 1


@pytest.mark.parametrize(
    ("presentation", "missing_or_invalid_field"),
    [
        (
            {"chart_urls": {}, "artifact_input_revision": None},
            "current_data_revision",
        ),
        (
            {"chart_urls": {}, "current_data_revision": -1, "artifact_input_revision": None},
            "current_data_revision",
        ),
        (
            {"chart_urls": {}, "current_data_revision": 0},
            "artifact_input_revision",
        ),
        (
            {"chart_urls": {}, "current_data_revision": 0, "artifact_input_revision": -1},
            "artifact_input_revision",
        ),
        (
            {"current_data_revision": 0, "artifact_input_revision": None},
            "chart_urls",
        ),
    ],
)
async def test_required_chart_revision_cannot_be_guessed(
    summary_client: httpx.AsyncClient,
    charts: StoredChartService,
    templates: _Templates,
    monkeypatch: pytest.MonkeyPatch,
    presentation: dict[str, Any],
    missing_or_invalid_field: str,
) -> None:
    monkeypatch.setattr(charts, "presentation", AsyncMock(return_value=presentation))

    with pytest.raises(ValidationError, match=missing_or_invalid_field):
        await summary_client.get("/")
    assert templates.calls == []
