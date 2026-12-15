"""Guarded PostgreSQL and ASGI checks for the standalone task detail page."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from html import escape as html_escape
from pathlib import Path
from typing import Any, cast
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from jinja2 import DictLoader, Environment, StrictUndefined
from pydantic import ValidationError
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.requests import Request

from app import reporting_charts, reporting_partials, reporting_task_pages
from app.analytics.charts import PNG_SIGNATURE, ChartRenderer, ScopeType, Theme
from app.db.session import get_db
from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_charts import ChartPresentation, StoredChartService
from app.reporting_findings import MAX_PAGE_SIZE
from app.reporting_task_detail import read_task_detail
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingFilterParams, PaginatedFindings
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import StepRead, TaskRead
from app.schemas.ui import TaskDetailViewModel

_PAGE = "pages/task_detail.html"
_PARTIAL = "partials/findings_table.html"
_TARGET = "task-page.example.invalid"
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")
_TIME = datetime(2026, 12, 15, 12, tzinfo=UTC)
_UI_ROOTS = ("app/templates", "app/static")

_PAGE_TEMPLATE = """\
{% set artifact_display = artifact_input_revision if artifact_input_revision is not none else '' %}
{% if artifact_input_revision is none %}
{% set chart_pending = 'true' %}
{% elif artifact_input_revision < current_data_revision %}
{% set chart_pending = 'true' %}
{% else %}
{% set chart_pending = 'false' %}
{% endif %}
<!doctype html>
<html data-theme="{{ theme }}">
<body>
<main id="task-detail" data-task-id="{{ task.id }}"
  data-task-status="{{ task.status.value }}"
  data-can-export="{{ 'true' if can_export else 'false' }}"
  data-current-data-revision="{{ current_data_revision }}"
  data-artifact-input-revision="{{ artifact_display }}"
  data-chart-pending="{{ chart_pending }}">
  <p class="request-path">{{ request.url.path }}</p>
  <h1>{{ task.name }}</h1>
  <p class="task-error">{{ task.error_message or '' }}</p>
  <p class="task-updated">{{ task.updated_at.isoformat() }}</p>
  <p class="task-count" data-findings-count="{{ task.findings_count }}">
    {{ task.findings_count }}
  </p>
  <p class="analytics" data-scope-type="{{ analytics.scope_type }}"
    data-scope-id="{{ analytics.scope_id }}"
    data-total="{{ analytics.total_findings }}">{{ analytics.total_findings }}</p>
  <div class="report-downloads" data-export-scope="task" data-export-id="{{ task.id }}"
    data-can-export="{{ 'true' if can_export else 'false' }}">
    {% if can_export %}
    <a href="/api/tasks/{{ task.id }}/export?format=json">Download JSON</a>
    <a href="/api/tasks/{{ task.id }}/export?format=csv">Download CSV</a>
    {% else %}
    <span class="export-ineligible">Export unavailable</span>
    {% endif %}
  </div>
  <ol class="steps">
    {% for step in steps %}
    <li data-step-id="{{ step.id }}" data-step-order="{{ step.step_order }}"
      data-step-tool="{{ step.tool_name.value }}" data-step-status="{{ step.status.value }}"
      data-step-allowed-actions="{{ step.allowed_actions | join(',') }}">
      {{ step.step_order }}|{{ step.tool_name.value }}|{{ step.status.value }}
      {% if step.started_at is not none %}|{{ step.started_at.isoformat() }}{% endif %}
      |{{ step.error_message or '' }}
    </li>
    {% else %}
    <li class="empty-steps">No steps recorded.</li>
    {% endfor %}
  </ol>
  <div class="task-actions" data-allowed-actions="{{ allowed_actions | join(',') }}">
    {% for action in allowed_actions %}
    <button data-action="{{ action }}">{{ action }}</button>
    {% endfor %}
  </div>
  <ul class="findings">
    {% for finding in findings_page['items'] %}
    <li data-finding-id="{{ finding.id }}" data-finding-tool="{{ finding.tool_name.value }}"
      data-finding-severity="{{ finding.severity.value }}"
      data-discovered-at="{{ finding.discovered_at.isoformat() }}">
      {{ finding.title }}|{{ finding.target }}|{{ finding.url or '' }}
    </li>
    {% else %}
    <li class="empty-findings">No stored findings.</li>
    {% endfor %}
  </ul>
  <section class="chart-section" data-chart-scope="task:{{ task.id }}"
    data-chart-theme="{{ theme }}">
    {% for chart_name, chart_url in chart_urls.items() %}
    <img src="{{ chart_url }}" alt="{{ chart_name.value }}" data-chart="{{ chart_name.value }}">
    {% endfor %}
  </section>
</main>
</body>
</html>
"""

_PARTIAL_TEMPLATE = """\
<section id="task-findings" data-task-id="{{ task_id }}"
  data-page="{{ findings_page.page }}" data-pages="{{ findings_page.pages }}"
  data-total="{{ findings_page.total }}" data-page-size="{{ findings_page.page_size }}">
  <p class="filters" data-tool="{{ filters.tool.value if filters.tool else '' }}"
    data-severity="{{ filters.severity.value if filters.severity else '' }}"
    data-q="{{ filters.q or '' }}" data-page="{{ filters.page }}"
    data-page-size="{{ filters.page_size }}"></p>
  {% for finding in findings_page['items'] %}
  <article data-finding-id="{{ finding.id }}">{{ finding.title }}</article>
  {% else %}
  <p class="empty-findings">No stored findings.</p>
  {% endfor %}
</section>
"""


@dataclass(frozen=True)
class _TemplateCall:
    name: str
    context: dict[str, Any]
    request: Request


class _Templates:
    def __init__(self) -> None:
        self.calls: list[_TemplateCall] = []
        self._templates = Jinja2Templates(
            env=Environment(
                autoescape=True,
                undefined=StrictUndefined,
                loader=DictLoader({_PAGE: _PAGE_TEMPLATE, _PARTIAL: _PARTIAL_TEMPLATE}),
            )
        )

    def TemplateResponse(  # noqa: N802 - mirrors the Starlette call
        self, *, request: Request, name: str, context: dict[str, Any]
    ) -> HTMLResponse:
        self.calls.append(_TemplateCall(name=name, context=context.copy(), request=request))
        return self._templates.TemplateResponse(request=request, name=name, context=context)


def _contexts_named(templates: _Templates, name: str) -> list[dict[str, Any]]:
    return [call.context for call in templates.calls if call.name == name]


def _ui_paths() -> set[Path]:
    root = Path(__file__).resolve().parents[2]
    paths: set[Path] = set()
    for relative in _UI_ROOTS:
        directory = root / relative
        if directory.exists():
            paths.update(directory.rglob("*"))
    return paths


def _dedup_key(task_id: UUID, finding_id: UUID) -> str:
    return hashlib.sha256(f"{task_id}:{finding_id}".encode()).hexdigest()


async def _create_project(session: AsyncSession, name: str = "Task page project") -> Project:
    project = Project(
        id=uuid4(),
        name=name,
        targets=[_TARGET],
        authorized_confirmed=True,
        created_at=_TIME,
        updated_at=_TIME,
    )
    session.add(project)
    await session.flush()
    return project


async def _create_task(
    session: AsyncSession,
    project: Project,
    *,
    name: str = "Stored task",
    status: TaskStatus = TaskStatus.COMPLETED,
    error_message: str | None = None,
) -> ScanTask:
    task = ScanTask(
        id=uuid4(),
        project_id=project.id,
        name=name,
        targets=project.targets,
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=_QUICK_CONFIG,
        status=status,
        error_message=error_message,
        created_at=_TIME,
        updated_at=_TIME,
    )
    session.add(task)
    await session.flush()
    return task


def _step(
    task: ScanTask,
    step_id: UUID,
    order: int,
    status: TaskStatus,
    *,
    tool: ToolName = ToolName.NMAP,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    exit_code: int | None = None,
    pid: int | None = None,
    pgid: int | None = None,
    error_message: str | None = None,
) -> TaskStep:
    return TaskStep(
        id=step_id,
        task_id=task.id,
        tool_name=tool,
        step_order=order,
        input_targets=task.targets,
        status=status,
        pid=pid,
        pgid=pgid,
        exit_code=exit_code,
        checkpoint_data={},
        started_at=started_at,
        finished_at=finished_at,
        error_message=error_message,
    )


def _finding(
    task: ScanTask,
    step: TaskStep,
    finding_id: UUID,
    *,
    title: str = "Stored finding",
    target: str = _TARGET,
    tool_name: ToolName | None = None,
    finding_type: FindingType = FindingType.PORT,
    severity: Severity = Severity.INFO,
    port: int | None = None,
    url: str | None = None,
    discovered_at: datetime = _TIME,
    project_id: UUID | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        task_id=task.id,
        step_id=step.id,
        project_id=task.project_id if project_id is None else project_id,
        tool_name=step.tool_name if tool_name is None else tool_name,
        finding_type=finding_type,
        target=target,
        title=title,
        severity=severity,
        port=port,
        url=url,
        details={},
        raw_line=f"stored raw line {finding_id}",
        dedup_key=_dedup_key(task.id, finding_id),
        discovered_at=discovered_at,
    )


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
async def guarded_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Prove the test session factory connects to the isolated recon_test database."""
    async with session_factory() as session:
        database = await session.scalar(text("SELECT current_database()"))
        assert database == "recon_test"
    yield session_factory


@pytest.fixture
async def page_client(
    guarded_factory: async_sessionmaker[AsyncSession],
    templates: _Templates,
    charts: StoredChartService,
) -> AsyncIterator[httpx.AsyncClient]:
    application = FastAPI()
    application.include_router(reporting_task_pages.router)
    application.include_router(reporting_partials.router)
    application.include_router(reporting_charts.router)

    async def guarded_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_factory() as session:
            yield session

    application.dependency_overrides[reporting_task_pages.get_session_factory] = lambda: (
        guarded_factory
    )
    application.dependency_overrides[reporting_task_pages.get_templates] = lambda: templates
    application.dependency_overrides[reporting_partials.get_templates] = lambda: templates
    application.dependency_overrides[get_db] = guarded_get_db
    application.dependency_overrides[reporting_charts.get_stored_chart_service] = lambda: charts
    transport = httpx.ASGITransport(app=application)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    finally:
        application.dependency_overrides.clear()


def test_router_exposes_only_standalone_get_task_page() -> None:
    api_routes = [
        route for route in reporting_task_pages.router.routes if isinstance(route, APIRoute)
    ]
    assert len(api_routes) == 1
    route = api_routes[0]
    assert route.path == "/tasks/{task_id}"
    assert route.methods == {"GET"}

    application = FastAPI()
    application.include_router(reporting_task_pages.router)
    schema = application.openapi()
    paths = cast("dict[str, dict[str, Any]]", schema["paths"])
    assert set(paths) == {"/tasks/{task_id}"}
    parameters = cast("list[dict[str, Any]]", paths["/tasks/{task_id}"]["get"]["parameters"])
    by_name = {parameter["name"]: parameter for parameter in parameters}
    assert set(by_name) == {"task_id", "tool", "severity", "q", "page", "page_size", "theme"}
    assert by_name["task_id"]["in"] == "path"
    for name in ("tool", "severity", "q", "page", "page_size", "theme"):
        assert by_name[name]["in"] == "query"


def test_default_templates_provider_creates_no_ui_files() -> None:
    before = _ui_paths()
    templates = reporting_task_pages.get_templates()
    assert isinstance(templates, Jinja2Templates)
    assert _ui_paths() == before


async def test_task_page_renders_flattened_typed_context_steps_and_scoped_charts(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
    renderer: ChartRenderer,
    tmp_path: Path,
) -> None:
    before_ui = _ui_paths()
    step_ids = [UUID(int=value) for value in range(101, 108)]
    finding_ids = [UUID(int=value) for value in range(11, 19)]
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "<stored project>")
        other_project = await _create_project(writer, "Other project")
        neighbor = await _create_task(
            writer, project, name="Neighbor task", status=TaskStatus.COMPLETED
        )
        task = await _create_task(
            writer,
            project,
            name="<stored task>",
            status=TaskStatus.COMPLETED,
            error_message="<script>task error</script>",
        )
        pending = _step(task, step_ids[0], 0, TaskStatus.PENDING)
        running = _step(
            task, step_ids[1], 1, TaskStatus.RUNNING, started_at=_TIME, pid=201, pgid=201
        )
        paused = _step(task, step_ids[2], 2, TaskStatus.PAUSED, started_at=_TIME, pid=202, pgid=202)
        pausing = _step(
            task, step_ids[3], 2, TaskStatus.PAUSING, started_at=_TIME, pid=203, pgid=203
        )
        completed = _step(
            task,
            step_ids[4],
            3,
            TaskStatus.COMPLETED,
            started_at=_TIME,
            finished_at=_TIME,
            exit_code=0,
        )
        stopped = _step(
            task,
            step_ids[5],
            4,
            TaskStatus.STOPPED,
            started_at=_TIME,
            finished_at=_TIME,
            exit_code=143,
            pid=204,
            pgid=204,
            error_message="<script>step error</script>",
        )
        failed = _step(
            task,
            step_ids[6],
            5,
            TaskStatus.FAILED,
            finished_at=_TIME,
            pid=0,
            pgid=-1,
        )
        neighbor_step = _step(
            neighbor,
            UUID(int=900),
            0,
            TaskStatus.COMPLETED,
            started_at=_TIME,
            finished_at=_TIME,
            exit_code=0,
        )
        writer.add_all(
            [pending, running, paused, pausing, completed, stopped, failed, neighbor_step]
        )
        await writer.flush()
        writer.add_all(
            [
                _finding(
                    task,
                    completed,
                    finding_ids[0],
                    title="<stored finding>",
                    target="https://untrusted.example/<script>target</script>",
                    tool_name=ToolName.NUCLEI,
                    finding_type=FindingType.VULNERABILITY,
                    severity=Severity.CRITICAL,
                    url="https://untrusted.example/<script>alert(1)</script>",
                    discovered_at=_TIME + timedelta(minutes=4),
                ),
                _finding(
                    task,
                    running,
                    finding_ids[1],
                    title="Stored result 100%_verified",
                    target="192.0.2.10",
                    tool_name=ToolName.NMAP,
                    severity=Severity.HIGH,
                    port=443,
                    discovered_at=_TIME + timedelta(minutes=3),
                ),
                _finding(
                    task,
                    stopped,
                    finding_ids[2],
                    title="Stored result 100%_verified",
                    target="192.0.2.11",
                    tool_name=ToolName.NMAP,
                    severity=Severity.HIGH,
                    port=443,
                    discovered_at=_TIME + timedelta(minutes=2),
                ),
                _finding(
                    task,
                    paused,
                    finding_ids[3],
                    title="Stored low result",
                    target="192.0.2.12",
                    tool_name=ToolName.NMAP,
                    severity=Severity.LOW,
                    discovered_at=_TIME + timedelta(minutes=1),
                ),
                _finding(
                    task,
                    failed,
                    finding_ids[4],
                    title="Excluded unlaunched finding",
                    target="excluded.invalid",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(minutes=5),
                ),
                _finding(
                    task,
                    pending,
                    finding_ids[5],
                    title="Excluded pending finding",
                    target="excluded.invalid",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(minutes=5),
                ),
                _finding(
                    neighbor,
                    neighbor_step,
                    finding_ids[6],
                    title="Excluded neighbor finding",
                    target="excluded.invalid",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(minutes=6),
                ),
                _finding(
                    task,
                    completed,
                    finding_ids[7],
                    title="Excluded wrong project",
                    target="excluded.invalid",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(minutes=7),
                    project_id=other_project.id,
                ),
            ]
        )
        task_id = task.id

    expected = await read_task_detail(guarded_factory, task_id)
    assert expected is not None
    response = await page_client.get(f"/tasks/{task_id}?theme=light")
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    [call] = templates.calls
    assert call.name == _PAGE
    context = call.context
    assert set(context) == {"request", "theme"} | set(TaskDetailViewModel.model_fields)
    assert isinstance(context["request"], Request)
    assert context["request"].url.path == f"/tasks/{task_id}"
    assert context["theme"] == "light"

    task_read = context["task"]
    assert isinstance(task_read, TaskRead)
    assert task_read == expected.task
    assert task_read.status is TaskStatus.COMPLETED
    assert task_read.name == "<stored task>"
    assert task_read.error_message == "<script>task error</script>"
    assert task_read.findings_count == 4
    assert task_read.updated_at.tzinfo is not None

    steps = context["steps"]
    assert all(isinstance(step, StepRead) for step in steps)
    assert steps == expected.steps
    assert [step.id for step in steps] == step_ids
    assert [step.status for step in steps] == [
        TaskStatus.PENDING,
        TaskStatus.RUNNING,
        TaskStatus.PAUSED,
        TaskStatus.PAUSING,
        TaskStatus.COMPLETED,
        TaskStatus.STOPPED,
        TaskStatus.FAILED,
    ]
    assert [step.allowed_actions for step in steps] == [
        [],
        ["pause", "stop"],
        ["resume", "stop"],
        ["stop"],
        ["restart"],
        ["resume", "restart"],
        ["restart"],
    ]
    assert context["allowed_actions"] == expected.allowed_actions == ["restart"]
    assert context["can_export"] is expected.can_export is True

    findings_page = context["findings_page"]
    assert isinstance(findings_page, PaginatedFindings)
    assert findings_page == expected.findings_page
    assert [item.id for item in findings_page.items] == finding_ids[:4]
    assert findings_page.total == 4
    analytics = context["analytics"]
    assert isinstance(analytics, AnalyticsSummary)
    assert analytics == expected.analytics
    assert (analytics.scope_type, analytics.scope_id) == ("task", task_id)
    assert analytics.total_findings == analytics.unique_findings == 4
    assert analytics.counts_by_severity == {
        Severity.CRITICAL: 1,
        Severity.HIGH: 2,
        Severity.LOW: 1,
    }
    assert analytics.counts_by_tool == {ToolName.NUCLEI: 1, ToolName.NMAP: 3}
    assert analytics.port_distribution == [{"port": 443, "count": 2}]

    assert context["current_data_revision"] >= 0
    assert context["current_data_revision"] == context["artifact_input_revision"]
    chart_urls = context["chart_urls"]
    assert isinstance(chart_urls, dict)
    assert set(chart_urls) == set(ChartName)
    assert all(isinstance(name, ChartName) for name in chart_urls)
    for chart, url in chart_urls.items():
        parsed = urlsplit(url)
        assert parsed.scheme == parsed.netloc == ""
        assert parsed.path == f"/api/tasks/{task_id}/charts/{chart.value}.png"
        version = renderer.chart_path("task", task_id, "light", chart).stat().st_mtime_ns
        assert parse_qs(parsed.query) == {"theme": ["light"], "v": [str(version)]}
        image_response = await page_client.get(url)
        assert image_response.status_code == 200
        assert image_response.content.startswith(PNG_SIGNATURE)

    rendered = response.text
    assert "&lt;stored task&gt;" in rendered
    assert "<stored task>" not in rendered
    assert "&lt;script&gt;task error&lt;/script&gt;" in rendered
    assert "&lt;script&gt;step error&lt;/script&gt;" in rendered
    assert "&lt;stored finding&gt;" in rendered
    assert "&lt;script&gt;target&lt;/script&gt;" in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert "<script>" not in rendered
    assert "<stored finding>" not in rendered
    for excluded in (
        "Excluded unlaunched finding",
        "Excluded pending finding",
        "Excluded neighbor finding",
        "Excluded wrong project",
    ):
        assert excluded not in rendered
    for status in TaskStatus:
        assert status.value in rendered
    assert f'data-task-id="{task_id}"' in rendered
    assert 'data-theme="light"' in rendered
    assert 'data-chart-pending="false"' in rendered
    assert f'data-chart-scope="task:{task_id}"' in rendered
    assert 'data-chart-theme="light"' in rendered
    assert f'<p class="request-path">/tasks/{task_id}</p>' in rendered
    assert f'data-export-id="{task_id}"' in rendered
    assert f"/api/tasks/{task_id}/export?format=json" in rendered
    assert f"/api/tasks/{task_id}/export?format=csv" in rendered
    assert "Export unavailable" not in rendered
    assert '<button data-action="restart">restart</button>' in rendered
    assert 'data-allowed-actions="restart"' in rendered
    for action_path in ("/pause", "/stop", "/resume", "/restart", "/stream"):
        assert action_path not in rendered
    for url in chart_urls.values():
        assert f'src="{html_escape(url, quote=True)}"' in rendered

    assert renderer.charts_dir == tmp_path / "charts"
    assert _ui_paths() == before_ui

    templates.calls.clear()
    default_response = await page_client.get(f"/tasks/{task_id}")
    assert default_response.status_code == 200
    [default_call] = templates.calls
    default_context = default_call.context
    assert default_context["theme"] == "dark"
    assert 'data-theme="dark"' in default_response.text
    assert 'data-chart-pending="false"' in default_response.text
    dark_chart = ChartName.SEVERITY_BREAKDOWN
    dark_url = default_context["chart_urls"][dark_chart]
    dark_version = renderer.chart_path("task", task_id, "dark", dark_chart).stat().st_mtime_ns
    assert parse_qs(urlsplit(dark_url).query) == {
        "theme": ["dark"],
        "v": [str(dark_version)],
    }


async def test_pending_task_is_ineligible_and_terminal_reload_shows_final_results(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
    renderer: ChartRenderer,
) -> None:
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "Eligibility project")
        task = await _create_task(
            writer, project, name="Eligibility task", status=TaskStatus.PENDING
        )
        step = _step(task, UUID(int=501), 0, TaskStatus.PENDING)
        writer.add(step)
        await writer.flush()
        task_id = task.id
        step_id = step.id

    response = await page_client.get(f"/tasks/{task_id}")
    assert response.status_code == 200
    [call] = templates.calls
    context = call.context
    assert context["task"].status is TaskStatus.PENDING
    assert context["steps"][0].status is TaskStatus.PENDING
    assert context["allowed_actions"] == []
    assert context["steps"][0].allowed_actions == []
    assert context["can_export"] is False
    assert context["task"].findings_count == 0
    assert context["analytics"].total_findings == 0
    assert context["findings_page"] == PaginatedFindings(
        items=[], total=0, page=1, page_size=50, pages=0
    )
    first_revision = context["current_data_revision"]
    first_urls = context["chart_urls"]
    assert 'data-can-export="false"' in response.text
    assert "Export unavailable" in response.text
    assert f"/api/tasks/{task_id}/export" not in response.text
    assert "<button" not in response.text

    async with guarded_factory.begin() as writer:
        await writer.execute(
            update(ScanTask)
            .where(ScanTask.id == task_id)
            .values(status=TaskStatus.COMPLETED, completed_at=_TIME, updated_at=_TIME)
        )
        await writer.execute(
            update(TaskStep)
            .where(TaskStep.id == step_id)
            .values(
                status=TaskStatus.COMPLETED,
                started_at=_TIME,
                finished_at=_TIME,
                exit_code=0,
            )
        )
        writer.add(
            Finding(
                id=UUID(int=71),
                task_id=task_id,
                step_id=step_id,
                project_id=project.id,
                tool_name=ToolName.NMAP,
                finding_type=FindingType.PORT,
                target=_TARGET,
                title="Final persisted result",
                severity=Severity.HIGH,
                port=443,
                details={},
                raw_line="final raw line",
                dedup_key=_dedup_key(task_id, UUID(int=71)),
                discovered_at=_TIME,
            )
        )

    templates.calls.clear()
    reload_response = await page_client.get(f"/tasks/{task_id}")
    assert reload_response.status_code == 200
    [reload_call] = templates.calls
    reload_context = reload_call.context
    assert reload_context["task"].status is TaskStatus.COMPLETED
    assert reload_context["steps"][0].status is TaskStatus.COMPLETED
    assert reload_context["allowed_actions"] == ["restart"]
    assert reload_context["steps"][0].allowed_actions == ["restart"]
    assert reload_context["can_export"] is True
    assert reload_context["task"].findings_count == reload_context["analytics"].total_findings == 1
    assert reload_context["analytics"].scope_type == "task"
    assert reload_context["analytics"].scope_id == task_id
    assert [item.id for item in reload_context["findings_page"].items] == [UUID(int=71)]
    assert reload_context["current_data_revision"] > first_revision
    assert reload_context["artifact_input_revision"] == reload_context["current_data_revision"]
    assert set(reload_context["chart_urls"]) == set(first_urls)
    for chart, url in reload_context["chart_urls"].items():
        parsed = urlsplit(url)
        version = renderer.chart_path("task", task_id, "dark", chart).stat().st_mtime_ns
        assert parsed.path == f"/api/tasks/{task_id}/charts/{chart.value}.png"
        assert parse_qs(parsed.query) == {"theme": ["dark"], "v": [str(version)]}
    assert f"/api/tasks/{task_id}/export?format=json" in reload_response.text
    assert f"/api/tasks/{task_id}/export?format=csv" in reload_response.text
    assert "Export unavailable" not in reload_response.text
    assert "Final persisted result" in reload_response.text

    templates.calls.clear()
    stable_response = await page_client.get(f"/tasks/{task_id}")
    assert stable_response.status_code == 200
    [stable_call] = templates.calls
    stable_context = stable_call.context
    assert stable_context["findings_page"] == reload_context["findings_page"]
    assert stable_context["analytics"] == reload_context["analytics"]
    assert stable_context["steps"] == reload_context["steps"]
    assert stable_context["task"] == reload_context["task"]
    assert stable_context["can_export"] is True
    assert stable_context["current_data_revision"] == reload_context["current_data_revision"]
    assert stable_context["artifact_input_revision"] == reload_context["artifact_input_revision"]
    assert stable_context["chart_urls"] == reload_context["chart_urls"]


async def test_filters_order_and_paging_match_findings_partial_projection(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "Filters project")
        other_project = await _create_project(writer, "Other project")
        task = await _create_task(writer, project, name="Filters task", status=TaskStatus.RUNNING)
        executed = _step(
            task, UUID(int=601), 0, TaskStatus.RUNNING, started_at=_TIME, pid=301, pgid=301
        )
        unlaunched = _step(task, UUID(int=602), 1, TaskStatus.FAILED, finished_at=_TIME)
        neighbor = await _create_task(writer, project, name="Neighbor", status=TaskStatus.COMPLETED)
        neighbor_step = _step(
            neighbor,
            UUID(int=603),
            0,
            TaskStatus.COMPLETED,
            started_at=_TIME,
            finished_at=_TIME,
            exit_code=0,
        )
        writer.add_all([executed, unlaunched, neighbor_step])
        await writer.flush()
        writer.add_all(
            [
                _finding(
                    task,
                    executed,
                    UUID(int=21),
                    target="10.0.0.10",
                    title="Database exposed",
                    tool_name=ToolName.NMAP,
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=6),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=22),
                    target="10.0.0.11",
                    title="SSH service",
                    tool_name=ToolName.NMAP,
                    severity=Severity.MEDIUM,
                    discovered_at=_TIME + timedelta(seconds=5),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=23),
                    target="https://admin.example.test",
                    title="Web admin panel",
                    tool_name=ToolName.NMAP,
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=4),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=24),
                    target="https://shop.example.test/login",
                    title="SQL injection",
                    tool_name=ToolName.NUCLEI,
                    finding_type=FindingType.VULNERABILITY,
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=3),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=25),
                    target="https://shop.example.test",
                    title="Missing header",
                    tool_name=ToolName.NUCLEI,
                    severity=Severity.LOW,
                    discovered_at=_TIME + timedelta(seconds=2),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=26),
                    target="https://shop.example.test/backup.zip",
                    title="Interesting backup",
                    tool_name=ToolName.DIRSEARCH,
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=1),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=27),
                    target="literal.example.test",
                    title="Stored result 100%_verified",
                    tool_name=ToolName.NMAP,
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=8),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=28),
                    target="literal.example.test",
                    title="Stored result 100ABverified",
                    tool_name=ToolName.NMAP,
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=9),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=29),
                    target="sub.example.test",
                    title="Subdomain discovered",
                    tool_name=ToolName.SUBFINDER,
                    finding_type=FindingType.SUBDOMAIN,
                    severity=Severity.INFO,
                    discovered_at=_TIME,
                ),
                _finding(
                    task,
                    unlaunched,
                    UUID(int=30),
                    target="excluded.invalid",
                    title="Excluded unlaunched",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=10),
                ),
                _finding(
                    neighbor,
                    neighbor_step,
                    UUID(int=31),
                    target="excluded.invalid",
                    title="Excluded neighbor",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=11),
                ),
                _finding(
                    task,
                    executed,
                    UUID(int=32),
                    target="excluded.invalid",
                    title="Excluded wrong project",
                    severity=Severity.HIGH,
                    discovered_at=_TIME + timedelta(seconds=12),
                    project_id=other_project.id,
                ),
            ]
        )
        task_id = task.id

    all_ids = [28, 27, 21, 22, 23, 24, 25, 26, 29]
    cases: list[tuple[dict[str, str] | None, list[int], int, FindingFilterParams]] = [
        (None, all_ids, 9, FindingFilterParams()),
        (
            {"tool": "nmap"},
            [28, 27, 21, 22, 23],
            5,
            FindingFilterParams(tool=ToolName.NMAP),
        ),
        (
            {"severity": "high"},
            [28, 27, 21, 23, 24, 26],
            6,
            FindingFilterParams(severity=Severity.HIGH),
        ),
        (
            {"q": "SHOP"},
            [24, 25, 26],
            3,
            FindingFilterParams(q="SHOP"),
        ),
        (
            {"tool": "nuclei", "severity": "high", "q": "sql"},
            [24],
            1,
            FindingFilterParams(tool=ToolName.NUCLEI, severity=Severity.HIGH, q="sql"),
        ),
        (
            {"q": "100%_verified"},
            [27],
            1,
            FindingFilterParams(q="100%_verified"),
        ),
        (
            {"tool": "", "severity": "", "q": "", "page": "1"},
            all_ids,
            9,
            FindingFilterParams(),
        ),
        (
            {"tool": "  ", "severity": "\t", "q": "   "},
            all_ids,
            9,
            FindingFilterParams(),
        ),
        (
            {"page": "1", "page_size": "2"},
            [28, 27],
            9,
            FindingFilterParams(page_size=2),
        ),
        (
            {"page": "2", "page_size": "2"},
            [21, 22],
            9,
            FindingFilterParams(page=2, page_size=2),
        ),
        (
            {"page": "6", "page_size": "2"},
            [],
            9,
            FindingFilterParams(page=6, page_size=2),
        ),
    ]
    baseline_analytics: AnalyticsSummary | None = None
    for params, expected_ids, expected_total, expected_filters in cases:
        templates.calls.clear()
        page_response = await page_client.get(f"/tasks/{task_id}", params=params)
        partial_response = await page_client.get(
            f"/partials/tasks/{task_id}/findings", params=params
        )
        assert page_response.status_code == partial_response.status_code == 200
        page_contexts = _contexts_named(templates, _PAGE)
        partial_contexts = _contexts_named(templates, _PARTIAL)
        assert len(page_contexts) == len(partial_contexts) == 1
        page_context = page_contexts[0]
        partial_context = partial_contexts[0]

        page = page_context["findings_page"]
        partial_page = partial_context["findings_page"]
        assert isinstance(page, PaginatedFindings)
        assert isinstance(partial_page, PaginatedFindings)
        assert page == partial_page
        assert [item.id.int for item in page.items] == expected_ids
        expected_pages = (
            expected_total + expected_filters.page_size - 1
        ) // expected_filters.page_size
        assert (page.total, page.pages, page.page, page.page_size) == (
            expected_total,
            expected_pages,
            expected_filters.page,
            expected_filters.page_size,
        )
        assert partial_context["filters"] == expected_filters
        assert partial_context["task_id"] == task_id

        expected_detail = await read_task_detail(guarded_factory, task_id, expected_filters)
        assert expected_detail is not None
        assert page == expected_detail.findings_page
        assert page_context["analytics"] == expected_detail.analytics
        assert page_context["task"] == expected_detail.task
        assert page_context["steps"] == expected_detail.steps
        assert (
            page_context["allowed_actions"]
            == expected_detail.allowed_actions
            == [
                "pause",
                "stop",
            ]
        )
        assert [step.allowed_actions for step in page_context["steps"]] == [
            step.allowed_actions for step in expected_detail.steps
        ]
        assert page_context["can_export"] is expected_detail.can_export is False
        assert page_context["analytics"].total_findings == 9
        assert page_context["task"].findings_count == 9
        if baseline_analytics is None:
            baseline_analytics = page_context["analytics"]
        else:
            assert page_context["analytics"] == baseline_analytics
        for excluded in (
            "Excluded unlaunched",
            "Excluded neighbor",
            "Excluded wrong project",
        ):
            assert excluded not in page_response.text

    templates.calls.clear()
    repeated_first = await page_client.get(
        f"/tasks/{task_id}", params={"page": "2", "page_size": "2"}
    )
    repeated_second = await page_client.get(
        f"/tasks/{task_id}", params={"page": "2", "page_size": "2"}
    )
    assert repeated_first.status_code == repeated_second.status_code == 200
    repeated_contexts = _contexts_named(templates, _PAGE)
    assert len(repeated_contexts) == 2
    assert repeated_contexts[0]["findings_page"] == repeated_contexts[1]["findings_page"]
    assert [item.id.int for item in repeated_contexts[0]["findings_page"].items] == [21, 22]

    templates.calls.clear()
    markup = "<b>sql</b>"
    markup_page = await page_client.get(f"/tasks/{task_id}", params={"q": markup})
    markup_partial = await page_client.get(
        f"/partials/tasks/{task_id}/findings", params={"q": markup}
    )
    assert markup_page.status_code == markup_partial.status_code == 200
    markup_page_context = _contexts_named(templates, _PAGE)[0]
    markup_partial_context = _contexts_named(templates, _PARTIAL)[0]
    assert markup_page_context["findings_page"].items == []
    assert markup_page_context["findings_page"].total == 0
    assert markup_partial_context["filters"].q == markup
    assert markup_page_context["findings_page"] == markup_partial_context["findings_page"]
    assert markup not in markup_partial.text
    assert "&lt;b&gt;sql&lt;/b&gt;" in markup_partial.text


async def test_commit_between_report_and_chart_reads_preserves_each_projection(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
    charts: StoredChartService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "Separate reads project")
        task = await _create_task(
            writer, project, name="Separate reads task", status=TaskStatus.RUNNING
        )
        step = _step(
            task, UUID(int=701), 0, TaskStatus.RUNNING, started_at=_TIME, pid=401, pgid=401
        )
        writer.add(step)
        await writer.flush()
        task_id = task.id
        step_id = step.id
        project_id = project.id

    present = charts.presentation
    previous = await present("task", task_id, "dark")

    async def present_after_commit(
        scope_type: ScopeType, scope_id: UUID | None, theme: Theme
    ) -> ChartPresentation:
        async with guarded_factory.begin() as writer:
            writer.add(
                Finding(
                    id=UUID(int=72),
                    task_id=task_id,
                    step_id=step_id,
                    project_id=project_id,
                    tool_name=ToolName.NMAP,
                    finding_type=FindingType.PORT,
                    target=_TARGET,
                    title="Committed between reads",
                    severity=Severity.HIGH,
                    port=443,
                    details={},
                    raw_line="between raw line",
                    dedup_key=_dedup_key(task_id, UUID(int=72)),
                    discovered_at=_TIME,
                )
            )
        return await present(scope_type, scope_id, theme)

    with monkeypatch.context() as patch:
        patch.setattr(charts, "presentation", present_after_commit)
        response = await page_client.get(f"/tasks/{task_id}")

    assert response.status_code == 200
    [call] = templates.calls
    context = call.context
    assert context["analytics"].total_findings == 0
    assert context["task"].findings_count == 0
    assert context["findings_page"] == PaginatedFindings(
        items=[], total=0, page=1, page_size=50, pages=0
    )
    assert context["task"].status is TaskStatus.RUNNING
    assert context["can_export"] is False
    current = await present("task", task_id, "dark")
    assert current.current_data_revision > previous.current_data_revision
    assert context["current_data_revision"] == current.current_data_revision
    assert (
        context["artifact_input_revision"]
        == current.artifact_input_revision
        == current.current_data_revision
    )
    assert context["chart_urls"] == current.chart_urls

    templates.calls.clear()
    second_response = await page_client.get(f"/tasks/{task_id}")
    assert second_response.status_code == 200
    [second_call] = templates.calls
    second_context = second_call.context
    assert second_context["analytics"].total_findings == 1
    assert second_context["task"].findings_count == 1
    assert [item.id.int for item in second_context["findings_page"].items] == [72]
    assert second_context["current_data_revision"] == current.current_data_revision


async def test_invalid_inputs_missing_tasks_and_mutations_fail_before_chart_or_template_work(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
    charts: StoredChartService,
    renderer: ChartRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "Validation project")
        task = await _create_task(
            writer, project, name="Validation task", status=TaskStatus.RUNNING
        )
        step = _step(
            task, UUID(int=801), 0, TaskStatus.RUNNING, started_at=_TIME, pid=501, pgid=501
        )
        finding_id = uuid4()
        writer.add(step)
        await writer.flush()
        writer.add(_finding(task, step, finding_id, title="Existing finding"))
        task_id = task.id
        project_id = project.id
        step_id = step.id

    presentation = AsyncMock(wraps=charts.presentation)
    read_spy = AsyncMock(wraps=reporting_task_pages.read_task_detail)
    monkeypatch.setattr(charts, "presentation", presentation)
    monkeypatch.setattr(reporting_task_pages, "read_task_detail", read_spy)

    invalid_requests: list[tuple[str, dict[str, str] | None]] = [
        ("/tasks/not-a-uuid", None),
        ("/tasks/00000000-0000-0000-0000-00000000000g", None),
        (f"/tasks/{task_id}", {"tool": "bogus"}),
        (f"/tasks/{task_id}", {"severity": "urgent"}),
        (f"/tasks/{task_id}", {"severity": "HIGH"}),
        (f"/tasks/{task_id}", {"page": "0"}),
        (f"/tasks/{task_id}", {"page": "abc"}),
        (f"/tasks/{task_id}", {"page_size": "0"}),
        (f"/tasks/{task_id}", {"page_size": str(MAX_PAGE_SIZE + 1)}),
        (f"/tasks/{task_id}", {"page_size": ""}),
        (f"/tasks/{task_id}", {"theme": "invalid"}),
        (f"/tasks/{task_id}", {"theme": "DARK"}),
        (f"/tasks/{uuid4()}", {"theme": "invalid"}),
    ]
    for path, params in invalid_requests:
        response = await page_client.get(path, params=params)
        assert response.status_code == 422
        payload = cast("dict[str, Any]", response.json())
        assert "detail" in payload
    presentation.assert_not_awaited()
    read_spy.assert_not_awaited()
    assert templates.calls == []
    assert not renderer.charts_dir.exists()

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert (await page_client.request(method, f"/tasks/{task_id}")).status_code == 405
    presentation.assert_not_awaited()
    read_spy.assert_not_awaited()
    assert templates.calls == []

    missing_ids = [uuid4(), project_id, step_id, finding_id]
    for missing_id in missing_ids:
        response = await page_client.get(f"/tasks/{missing_id}")
        assert response.status_code == 404
        assert response.json() == {"detail": "Task not found"}
        assert response.headers["content-type"] == "application/json"
    assert read_spy.await_count == len(missing_ids)
    presentation.assert_not_awaited()
    assert templates.calls == []
    assert not renderer.charts_dir.exists()

    pending_project_id = uuid4()
    pending_task_id = uuid4()
    async with guarded_factory() as writer:
        writer.add(
            Project(
                id=pending_project_id,
                name="Uncommitted project",
                targets=[_TARGET],
                authorized_confirmed=True,
                created_at=_TIME,
                updated_at=_TIME,
            )
        )
        await writer.flush()
        writer.add(
            ScanTask(
                id=pending_task_id,
                project_id=pending_project_id,
                name="Uncommitted task",
                targets=[_TARGET],
                execution_mode=ExecutionMode.SEQUENTIAL,
                chain_discovered_assets=False,
                resolved_config=_QUICK_CONFIG,
                status=TaskStatus.PENDING,
                created_at=_TIME,
                updated_at=_TIME,
            )
        )
        await writer.flush()
        response = await page_client.get(f"/tasks/{pending_task_id}")
        assert response.status_code == 404
        assert response.json() == {"detail": "Task not found"}
        assert writer.in_transaction()
    assert read_spy.await_count == len(missing_ids) + 1
    presentation.assert_not_awaited()
    assert templates.calls == []
    assert not renderer.charts_dir.exists()


@pytest.mark.parametrize(
    ("presentation", "missing_or_invalid_field"),
    [
        (
            {"chart_urls": {}, "artifact_input_revision": None},
            "current_data_revision",
        ),
        (
            {
                "chart_urls": {},
                "current_data_revision": -1,
                "artifact_input_revision": None,
            },
            "current_data_revision",
        ),
        (
            {"chart_urls": {}, "current_data_revision": 0},
            "artifact_input_revision",
        ),
        (
            {
                "chart_urls": {},
                "current_data_revision": 0,
                "artifact_input_revision": -1,
            },
            "artifact_input_revision",
        ),
        (
            {"current_data_revision": 0, "artifact_input_revision": None},
            "chart_urls",
        ),
    ],
)
async def test_required_chart_revision_cannot_be_guessed(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
    charts: StoredChartService,
    monkeypatch: pytest.MonkeyPatch,
    presentation: dict[str, Any],
    missing_or_invalid_field: str,
) -> None:
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "Chart validation project")
        task = await _create_task(
            writer, project, name="Chart validation task", status=TaskStatus.RUNNING
        )
        task_id = task.id
    monkeypatch.setattr(charts, "presentation", AsyncMock(return_value=presentation))
    with pytest.raises(ValidationError, match=missing_or_invalid_field):
        await page_client.get(f"/tasks/{task_id}")
    assert templates.calls == []


@pytest.mark.parametrize(
    ("current", "artifact", "pending_flag"),
    [(4, 2, "true"), (4, None, "true"), (4, 4, "false")],
)
async def test_chart_observation_preserves_separate_pending_revision_semantics(
    page_client: httpx.AsyncClient,
    templates: _Templates,
    guarded_factory: async_sessionmaker[AsyncSession],
    charts: StoredChartService,
    monkeypatch: pytest.MonkeyPatch,
    current: int,
    artifact: int | None,
    pending_flag: str,
) -> None:
    async with guarded_factory.begin() as writer:
        project = await _create_project(writer, "Revision project")
        task = await _create_task(writer, project, name="Revision task", status=TaskStatus.RUNNING)
        task_id = task.id
    chart_urls = {
        chart: f"/api/tasks/{task_id}/charts/{chart.value}.png?theme=dark&v=9"
        for chart in ChartName
    }
    monkeypatch.setattr(
        charts,
        "presentation",
        AsyncMock(
            return_value={
                "chart_urls": chart_urls,
                "current_data_revision": current,
                "artifact_input_revision": artifact,
            }
        ),
    )
    response = await page_client.get(f"/tasks/{task_id}")
    assert response.status_code == 200
    [call] = templates.calls
    context = call.context
    assert context["current_data_revision"] == current
    assert context["artifact_input_revision"] == artifact
    assert context["chart_urls"] == chart_urls
    assert f'data-chart-pending="{pending_flag}"' in response.text
