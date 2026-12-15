"""Bounded production registration checks for stored reporting pages and partials."""

from __future__ import annotations

import hashlib
import html
import io
import re
from collections.abc import AsyncIterator, Callable
from contextlib import redirect_stderr
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import pytest
import yaml
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from jinja2 import DictLoader, Environment, StrictUndefined
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from app import (
    reporting_catalog_pages,
    reporting_chart_partial,
    reporting_charts,
    reporting_partials,
    reporting_status,
    reporting_summary_pages,
)
from app.analytics.charts import ChartRenderer
from app.db import session as db_session
from app.db.session import get_db
from app.main import create_app
from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.reporting_charts import StoredChartService
from app.runtime import build_runtime
from app.schemas.scanner import PRESET_CONFIGS

_ROOT = Path(__file__).resolve().parents[2]
_UI_ROOTS = (_ROOT / "app" / "templates", _ROOT / "app" / "static")
_STATIC_ROOT = (_ROOT / "app" / "static").resolve()
_COMPOSE_FILE = _ROOT / "docker-compose.yml"
_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")

_DASHBOARD = "pages/dashboard.html"
_PROJECT_DETAIL = "pages/project_detail.html"
_PROJECTS = "pages/projects.html"
_TEMPLATES = "pages/templates.html"
_TASK_DETAIL = "pages/task_detail.html"
_FINDINGS_PARTIAL = "partials/findings_table.html"
_STATUS_PARTIAL = "partials/task_controls.html"
_CHARTS_PARTIAL = "partials/charts_panel.html"

_NEW_PAGE_PATHS = {
    "/",
    "/projects",
    "/projects/{project_id}",
    "/templates",
    "/tasks/{task_id}",
}
_NEW_PARTIAL_PATHS = {
    "/partials/tasks/{task_id}/findings",
    "/partials/tasks/{task_id}/status",
    "/partials/tasks/{task_id}/charts",
    "/partials/tasks/{task_id}/stream",
}
_EXISTING_GET_PATHS = {
    "/health",
    "/api/projects/{project_id}/pending-review",
    "/api/dashboard/analytics",
    "/api/projects/{project_id}/analytics",
    "/api/tasks/{task_id}/analytics",
    "/api/projects/{project_id}/export",
    "/api/tasks/{task_id}/export",
    "/api/dashboard/charts/{chart_name}",
    "/api/projects/{project_id}/charts/{chart_name}",
    "/api/tasks/{task_id}/charts/{chart_name}",
}
_PROJECT_RECORD_METHODS = {
    "/api/projects": {"get", "post"},
    "/api/projects/{project_id}": {"get", "patch", "delete"},
}
_DEMO_TASK_METHODS = {
    "/api/projects/{project_id}/tasks": {"get", "post"},
    "/api/tasks/{task_id}": {"get", "patch", "delete"},
    "/api/tasks/{task_id}/pause": {"post"},
    "/api/tasks/{task_id}/stop": {"post"},
    "/api/tasks/{task_id}/resume": {"post"},
    "/api/tasks/{task_id}/restart": {"post"},
    "/api/templates": {"get", "post"},
    "/api/templates/{template_id}": {"patch", "delete"},
}

_TEMPLATE_SOURCES: dict[str, str] = {
    _DASHBOARD: """\
<html data-page="dashboard" data-theme="{{ theme }}">
<body
  data-scope-type="{{ analytics.scope_type }}"
  data-project-count="{{ project_count }}"
  data-active-task-count="{{ active_task_count }}"
  data-findings-total="{{ total_findings_count }}"
  data-analytics-total="{{ analytics.total_findings }}"
  data-page-number="{{ findings_page.page }}">
  <p class="request-path">{{ request.url.path }}</p>
  <ul class="active-tasks">
    {% for task in active_tasks %}
    <li data-task-id="{{ task.id }}" data-task-status="{{ task.status.value }}">
      {{ task.name }}|{{ task.findings_count }}
    </li>
    {% else %}
    <li class="empty-tasks">No active tasks.</li>
    {% endfor %}
  </ul>
  <div class="dashboard-findings">
    {% for finding in findings_page['items'] %}
    <a class="finding" data-finding-id="{{ finding.id }}"
      href="/tasks/{{ finding.task_id }}">{{ finding.title }}</a>
    {% else %}
    <p class="empty-findings">No stored findings.</p>
    {% endfor %}
  </div>
  <section class="chart-section">
    {% for chart_name, chart_url in chart_urls.items() %}
    <img src="{{ chart_url }}" alt="{{ chart_name.value }}"
      data-chart="{{ chart_name.value }}">
    {% endfor %}
  </section>
</body>
</html>
""",
    _PROJECT_DETAIL: """\
<html data-page="project-detail" data-theme="{{ theme }}">
<body
  data-project-id="{{ project.id }}"
  data-scope-type="{{ analytics.scope_type }}"
  data-scope-id="{{ analytics.scope_id }}"
  data-analytics-total="{{ analytics.total_findings }}"
  data-can-export="{{ 'true' if can_export else 'false' }}">
  <p class="request-path">{{ request.url.path }}</p>
  <h1 class="project-name">{{ project.name }}</h1>
  <ul class="project-tasks">
    {% for task in tasks %}
    <li data-task-id="{{ task.id }}" data-task-status="{{ task.status.value }}">
      {{ task.name }}|{{ task.findings_count }}
    </li>
    {% else %}
    <li class="empty-tasks">No tasks.</li>
    {% endfor %}
  </ul>
  <ul class="project-templates">
    {% for template in templates %}
    <li data-template-id="{{ template.id }}">{{ template.name }}</li>
    {% else %}
    <li class="empty-templates">No templates.</li>
    {% endfor %}
  </ul>
  {% if can_export %}
  <a class="export-link" href="/api/projects/{{ project.id }}/export?format=json">Export</a>
  {% else %}
  <span class="export-ineligible">Export unavailable</span>
  {% endif %}
  <section class="chart-section">
    {% for chart_name, chart_url in chart_urls.items() %}
    <img src="{{ chart_url }}" alt="{{ chart_name.value }}"
      data-chart="{{ chart_name.value }}">
    {% endfor %}
  </section>
</body>
</html>
""",
    _PROJECTS: """\
<html data-page="projects">
<body>
  <p class="request-path">{{ request.url.path }}</p>
  {% for project in projects %}
  <article data-project-id="{{ project.id }}" data-task-count="{{ project.task_count }}"
    data-findings-count="{{ project.findings_count }}">
    {{ project.name }}|{{ project.task_count }}|{{ project.findings_count }}
  </article>
  {% else %}
  <p class="empty-projects">No projects recorded.</p>
  {% endfor %}
</body>
</html>
""",
    _TEMPLATES: """\
<html data-page="templates">
<body>
  <p class="request-path">{{ request.url.path }}</p>
  <ul class="presets">
    {% for template in presets %}
    <li data-kind="preset" data-template-id="{{ template.id }}">{{ template.name }}</li>
    {% else %}
    <li class="empty-presets">No presets recorded.</li>
    {% endfor %}
  </ul>
  <ul class="custom-templates">
    {% for template in custom_templates %}
    <li data-kind="custom" data-template-id="{{ template.id }}">{{ template.name }}</li>
    {% else %}
    <li class="empty-custom">No custom templates recorded.</li>
    {% endfor %}
  </ul>
  <p class="available-tools">
    {% for tool in available_tools %}
    <span data-tool="{{ tool.value }}">{{ tool.value }}</span>
    {% endfor %}
  </p>
</body>
</html>
""",
    _TASK_DETAIL: """\
<html data-page="task-detail" data-theme="{{ theme }}">
<body
  data-task-id="{{ task.id }}"
  data-task-status="{{ task.status.value }}"
  data-findings-count="{{ task.findings_count }}"
  data-scope-type="{{ analytics.scope_type }}"
  data-scope-id="{{ analytics.scope_id }}"
  data-analytics-total="{{ analytics.total_findings }}"
  data-can-export="{{ 'true' if can_export else 'false' }}"
  data-allowed-actions="{{ allowed_actions | join(',') }}">
  <p class="request-path">{{ request.url.path }}</p>
  <h1 class="task-name">{{ task.name }}</h1>
  <ol class="steps">
    {% for step in steps %}
    <li data-step-id="{{ step.id }}" data-step-order="{{ step.step_order }}"
      data-step-tool="{{ step.tool_name.value }}" data-step-status="{{ step.status.value }}"
      data-step-actions="{{ step.allowed_actions | join(',') }}">
      {{ step.step_order }}|{{ step.tool_name.value }}|{{ step.status.value }}
    </li>
    {% else %}
    <li class="empty-steps">No steps recorded.</li>
    {% endfor %}
  </ol>
  <div class="task-actions" data-allowed-actions="{{ allowed_actions | join(',') }}"></div>
  <ul class="findings">
    {% for finding in findings_page['items'] %}
    <li data-finding-id="{{ finding.id }}" data-severity="{{ finding.severity.value }}"
      data-tool="{{ finding.tool_name.value }}">
      {{ finding.title }}|{{ finding.target }}
    </li>
    {% else %}
    <li class="empty-findings">No stored findings.</li>
    {% endfor %}
  </ul>
  {% if can_export %}
  <a class="export-link" href="/api/tasks/{{ task.id }}/export?format=json">Download</a>
  {% else %}
  <span class="export-ineligible">Export unavailable</span>
  {% endif %}
  <section class="chart-section">
    {% for chart_name, chart_url in chart_urls.items() %}
    <img src="{{ chart_url }}" alt="{{ chart_name.value }}"
      data-chart="{{ chart_name.value }}">
    {% endfor %}
  </section>
</body>
</html>
""",
    _FINDINGS_PARTIAL: """\
<section data-partial="findings" data-task-id="{{ task_id }}"
  data-page="{{ findings_page.page }}" data-pages="{{ findings_page.pages }}"
  data-total="{{ findings_page.total }}" data-page-size="{{ findings_page.page_size }}"
  data-tool="{{ filters.tool.value if filters.tool else '' }}"
  data-severity="{{ filters.severity.value if filters.severity else '' }}"
  data-q="{{ filters.q or '' }}">
  <p class="request-path">{{ request.url.path }}</p>
  {% for finding in findings_page['items'] %}
  <article data-finding-id="{{ finding.id }}" data-severity="{{ finding.severity.value }}"
    data-tool="{{ finding.tool_name.value }}">
    {{ finding.title }}|{{ finding.target }}
  </article>
  {% else %}
  <p class="empty-findings">No stored findings.</p>
  {% endfor %}
</section>
""",
    _STATUS_PARTIAL: """\
<section data-partial="status" data-task-id="{{ task.id }}"
  data-task-status="{{ task.status.value }}"
  data-findings-count="{{ task.findings_count }}"
  data-can-export="{{ 'true' if can_export else 'false' }}"
  data-allowed-actions="{{ allowed_actions | join(',') }}">
  <p class="request-path">{{ request.url.path }}</p>
  <h1 class="task-name">{{ task.name }}</h1>
  <ol class="steps">
    {% for step in steps %}
    <li data-step-id="{{ step.id }}" data-step-order="{{ step.step_order }}"
      data-step-tool="{{ step.tool_name.value }}" data-step-status="{{ step.status.value }}"
      data-step-actions="{{ step.allowed_actions | join(',') }}">
      {{ step.step_order }}|{{ step.tool_name.value }}|{{ step.status.value }}
    </li>
    {% else %}
    <li class="empty-steps">No steps recorded.</li>
    {% endfor %}
  </ol>
</section>
""",
    _CHARTS_PARTIAL: """\
{% set artifact_revision = artifact_input_revision if artifact_input_revision is not none else '' %}
<section data-partial="charts" data-chart-scope="{{ scope_type }}:{{ scope_id }}"
  data-theme="{{ theme }}" data-cache-version="{{ cache_version }}"
  data-current-revision="{{ current_data_revision }}"
  data-artifact-revision="{{ artifact_revision }}">
  <p class="request-path">{{ request.url.path }}</p>
  {% for chart_name, chart_url in chart_urls.items() %}
  <figure data-chart-name="{{ chart_name.value }}">
    <img src="{{ chart_url }}" alt="{{ chart_name.value }}"
      data-chart="{{ chart_name.value }}">
  </figure>
  {% endfor %}
</section>
""",
}


@dataclass(frozen=True, slots=True)
class _StoredData:
    project_a_id: UUID
    project_b_id: UUID
    task_completed_id: UUID
    task_running_id: UUID
    task_b_id: UUID
    preset_id: UUID
    custom_id: UUID
    step_subfinder_id: UUID
    step_nmap_id: UUID
    step_running_id: UUID
    finding_subdomain_id: UUID
    finding_https_id: UUID
    finding_http_id: UUID


def _build_templates(*names: str) -> Jinja2Templates:
    environment = Environment(
        loader=DictLoader({name: _TEMPLATE_SOURCES[name] for name in names}),
        autoescape=True,
        undefined=StrictUndefined,
    )
    return Jinja2Templates(env=environment)


def _template_provider(templates: Jinja2Templates) -> Callable[[], Jinja2Templates]:
    def provide() -> Jinja2Templates:
        return templates

    return provide


def _chart_urls_from_html(body: str) -> dict[str, str]:
    pairs = re.findall(
        r'<img\s+src="([^"]+)"\s+alt="[^"]*"\s+data-chart="([^"]+)"',
        body,
    )
    return {chart: html.unescape(source) for source, chart in pairs}


def _assert_chart_urls(body: str, *, scope_path: str, theme: str) -> dict[str, int]:
    urls = _chart_urls_from_html(body)
    assert set(urls) == {chart.value for chart in ChartName}
    versions: dict[str, int] = {}
    for chart, url in urls.items():
        parsed = urlsplit(url)
        assert parsed.path == f"{scope_path}/{chart}.png"
        query = parse_qs(parsed.query, strict_parsing=True)
        assert set(query) == {"theme", "v"}
        assert query["theme"] == [theme]
        assert len(query["v"]) == 1
        assert query["v"][0].isdigit()
        versions[chart] = int(query["v"][0])
        assert versions[chart] > 0
    return versions


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


@pytest.fixture()
async def stored_data(
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> _StoredData:
    project_a_id = uuid4()
    project_b_id = uuid4()
    task_completed_id = uuid4()
    task_running_id = uuid4()
    task_b_id = uuid4()
    preset_id = uuid4()
    custom_id = uuid4()
    step_subfinder_id = uuid4()
    step_nmap_id = uuid4()
    step_running_id = uuid4()
    step_b_id = uuid4()
    finding_subdomain_id = uuid4()
    finding_https_id = uuid4()
    finding_http_id = uuid4()

    preset = ScanTemplate(
        id=preset_id,
        name="Preset <template>",
        is_preset=True,
        tool_configs=_QUICK_CONFIG,
        created_at=_TIME,
        updated_at=_TIME,
    )
    custom = ScanTemplate(
        id=custom_id,
        name="Custom <template>",
        is_preset=False,
        tool_configs=_QUICK_CONFIG,
        created_at=_TIME,
        updated_at=_TIME,
    )
    project_a = Project(
        id=project_a_id,
        name="Alpha <project>",
        description="Primary stored scope",
        targets=["alpha.example.test"],
        authorized_confirmed=True,
        created_at=_TIME,
        updated_at=_TIME,
    )
    project_b = Project(
        id=project_b_id,
        name="Beta project",
        description=None,
        targets=["beta.example.test"],
        authorized_confirmed=True,
        created_at=_TIME + timedelta(seconds=10),
        updated_at=_TIME + timedelta(seconds=10),
    )
    task_completed = ScanTask(
        id=task_completed_id,
        project_id=project_a_id,
        template_id=preset_id,
        name="Completed <task>",
        targets=["alpha.example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=_QUICK_CONFIG,
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        completed_at=_TIME + timedelta(minutes=1),
        created_at=_TIME,
        updated_at=_TIME + timedelta(minutes=1),
    )
    task_running = ScanTask(
        id=task_running_id,
        project_id=project_a_id,
        template_id=None,
        name="Running task",
        targets=["alpha.example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=_QUICK_CONFIG,
        status=TaskStatus.RUNNING,
        started_at=_TIME + timedelta(hours=1),
        created_at=_TIME + timedelta(hours=1),
        updated_at=_TIME + timedelta(hours=1),
    )
    task_b = ScanTask(
        id=task_b_id,
        project_id=project_b_id,
        template_id=custom_id,
        name="Beta task",
        targets=["beta.example.test"],
        execution_mode=ExecutionMode.PARALLEL,
        chain_discovered_assets=False,
        resolved_config=_QUICK_CONFIG,
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        completed_at=_TIME + timedelta(seconds=30),
        created_at=_TIME,
        updated_at=_TIME + timedelta(seconds=30),
    )
    step_subfinder = TaskStep(
        id=step_subfinder_id,
        task_id=task_completed_id,
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        input_targets=["alpha.example.test"],
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        finished_at=_TIME + timedelta(seconds=20),
        exit_code=0,
        checkpoint_data={},
    )
    step_nmap = TaskStep(
        id=step_nmap_id,
        task_id=task_completed_id,
        tool_name=ToolName.NMAP,
        step_order=1,
        input_targets=["alpha.example.test"],
        status=TaskStatus.COMPLETED,
        started_at=_TIME + timedelta(seconds=20),
        finished_at=_TIME + timedelta(seconds=40),
        exit_code=0,
        checkpoint_data={},
    )
    step_running = TaskStep(
        id=step_running_id,
        task_id=task_running_id,
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        input_targets=["alpha.example.test"],
        status=TaskStatus.RUNNING,
        pid=4242,
        pgid=4242,
        started_at=_TIME + timedelta(hours=1),
        checkpoint_data={"private_token": "do-not-render"},
    )
    step_b = TaskStep(
        id=step_b_id,
        task_id=task_b_id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=["beta.example.test"],
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        finished_at=_TIME + timedelta(seconds=20),
        exit_code=0,
        checkpoint_data={},
    )
    finding_subdomain = Finding(
        id=finding_subdomain_id,
        task_id=task_completed_id,
        step_id=step_subfinder_id,
        project_id=project_a_id,
        tool_name=ToolName.SUBFINDER,
        finding_type=FindingType.SUBDOMAIN,
        target="api.alpha.example.test",
        title="<stored finding>",
        severity=Severity.INFO,
        details={},
        raw_line="stored raw subdomain",
        dedup_key=hashlib.sha256(b"finding-subdomain").hexdigest(),
        discovered_at=_TIME + timedelta(minutes=2),
    )
    finding_https = Finding(
        id=finding_https_id,
        task_id=task_completed_id,
        step_id=step_nmap_id,
        project_id=project_a_id,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="alpha.example.test",
        title="HTTPS service",
        severity=Severity.HIGH,
        port=443,
        protocol="tcp",
        details={},
        raw_line="stored raw https",
        dedup_key=hashlib.sha256(b"finding-https").hexdigest(),
        discovered_at=_TIME + timedelta(minutes=3),
    )
    finding_http = Finding(
        id=finding_http_id,
        task_id=task_completed_id,
        step_id=step_nmap_id,
        project_id=project_a_id,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="alpha.example.test",
        title="HTTP service",
        severity=Severity.MEDIUM,
        port=80,
        protocol="tcp",
        details={},
        raw_line="stored raw http",
        dedup_key=hashlib.sha256(b"finding-http").hexdigest(),
        discovered_at=_TIME + timedelta(minutes=1),
    )

    async with guarded_session_factory.begin() as session:
        session.add_all([preset, custom, project_a, project_b])
        await session.flush()
        session.add_all([task_completed, task_running, task_b])
        await session.flush()
        session.add_all([step_subfinder, step_nmap, step_running, step_b])
        await session.flush()
        session.add_all([finding_subdomain, finding_https, finding_http])
    return _StoredData(
        project_a_id=project_a_id,
        project_b_id=project_b_id,
        task_completed_id=task_completed_id,
        task_running_id=task_running_id,
        task_b_id=task_b_id,
        preset_id=preset_id,
        custom_id=custom_id,
        step_subfinder_id=step_subfinder_id,
        step_nmap_id=step_nmap_id,
        step_running_id=step_running_id,
        finding_subdomain_id=finding_subdomain_id,
        finding_https_id=finding_https_id,
        finding_http_id=finding_http_id,
    )


@pytest.fixture()
async def chart_service(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> AsyncIterator[StoredChartService]:
    renderer = ChartRenderer(tmp_path / "charts")
    yield StoredChartService(guarded_session_factory, renderer)
    await renderer.drain()


@pytest.fixture()
async def registered_app(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    chart_service: StoredChartService,
) -> AsyncIterator[FastAPI]:
    application = create_app()
    summary_templates = _build_templates(_DASHBOARD, _PROJECT_DETAIL, _TASK_DETAIL)
    catalog_templates = _build_templates(_PROJECTS, _TEMPLATES)
    partial_templates = _build_templates(_FINDINGS_PARTIAL)
    status_templates = _build_templates(_STATUS_PARTIAL)
    chart_templates = _build_templates(_CHARTS_PARTIAL)

    async def override_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_session_factory() as session:
            yield session

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[reporting_summary_pages.get_session_factory] = lambda: (
        guarded_session_factory
    )
    application.dependency_overrides[reporting_summary_pages.get_templates] = _template_provider(
        summary_templates
    )
    application.dependency_overrides[reporting_catalog_pages.get_templates] = _template_provider(
        catalog_templates
    )
    application.dependency_overrides[reporting_partials.get_templates] = _template_provider(
        partial_templates
    )
    application.dependency_overrides[reporting_status.get_templates] = _template_provider(
        status_templates
    )
    application.dependency_overrides[reporting_chart_partial.get_templates] = _template_provider(
        chart_templates
    )
    application.dependency_overrides[reporting_charts.get_stored_chart_service] = lambda: (
        chart_service
    )
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


@pytest.fixture()
async def registered_client(registered_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=registered_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


def test_create_app_registers_exact_route_method_surface() -> None:
    application = create_app()

    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])
    expected_methods = _PROJECT_RECORD_METHODS | _DEMO_TASK_METHODS

    assert set(paths) == (
        _EXISTING_GET_PATHS | _NEW_PAGE_PATHS | _NEW_PARTIAL_PATHS | set(expected_methods)
    )
    assert all(
        set(methods) == expected_methods.get(path, {"get"}) for path, methods in paths.items()
    )
    for forbidden in ("approve", "authorize", "authorization", "action"):
        assert not any(forbidden in path.lower() for path in paths)


def _ui_paths() -> set[Path]:
    paths: set[Path] = set()
    for root in _UI_ROOTS:
        if root.exists():
            paths.update(root.rglob("*"))
    return paths


def test_static_mount_is_separate_module_relative_and_boot_preserves_ui_tree() -> None:
    before_ui = _ui_paths()
    assert before_ui

    application = create_app()

    mounts = [route for route in application.routes if isinstance(route, Mount)]
    assert len(mounts) == 1
    static_mount = mounts[0]
    assert static_mount.path == "/static"
    assert static_mount.name == "static"
    assert isinstance(static_mount.app, StaticFiles)
    assert static_mount.app.all_directories == [_STATIC_ROOT]
    assert static_mount.app.config_checked is False
    assert not any(
        isinstance(route, APIRoute) and route.path == "/static" for route in application.routes
    )
    paths = cast("dict[str, Any]", application.openapi()["paths"])
    assert "/static" not in paths
    assert _ui_paths() == before_ui


async def test_app_constructs_and_starts_without_database_or_cwd_ui_trees(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    before_ui = _ui_paths()
    assert before_ui
    monkeypatch.chdir(tmp_path)
    assert not (tmp_path / "app" / "templates").exists()
    assert not (tmp_path / "app" / "static").exists()

    class _ForbiddenDatabase:
        def __getattr__(self, attribute: str) -> object:
            raise AssertionError(f"construction touched database attribute {attribute!r}")

    monkeypatch.setattr(db_session, "engine", _ForbiddenDatabase())
    monkeypatch.setattr(db_session, "async_session_maker", _ForbiddenDatabase())

    # Construction must not touch the database.
    construction_app = create_app()
    assert isinstance(construction_app, FastAPI)

    # Lifespan startup uses only the guarded injected test session factory.
    application = create_app(
        runtime_factory=lambda: build_runtime(
            session_factory=guarded_session_factory,
            charts_dir=tmp_path / "charts",
        )
    )
    with redirect_stderr(io.StringIO()):
        async with application.router.lifespan_context(application):
            transport = httpx.ASGITransport(app=application)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                health_response = await client.get("/health")

    assert health_response.status_code == 200
    assert health_response.json() == {"status": "ok"}
    assert _ui_paths() == before_ui
    assert not (tmp_path / "app" / "templates").exists()
    assert not (tmp_path / "app" / "static").exists()


def test_compose_app_port_publishes_only_to_loopback() -> None:
    compose = cast("dict[str, Any]", yaml.safe_load(_COMPOSE_FILE.read_text(encoding="utf-8")))
    ports = cast("list[Any]", compose["services"]["app"]["ports"])
    assert len(ports) == 1
    binding = ports[0]
    if isinstance(binding, str):
        parts = binding.split(":")
        assert len(parts) == 3
        host_ip, host_port, container_port = parts
    else:
        mapping = cast("dict[str, Any]", binding)
        host_ip = mapping.get("host_ip")
        host_port = str(mapping.get("published"))
        container_port = str(mapping.get("target"))
    assert host_ip == "127.0.0.1"
    assert (host_port, container_port) == ("8000", "8000")


async def test_registered_pages_render_stored_scopes_and_chart_observations(
    registered_client: httpx.AsyncClient,
    stored_data: _StoredData,
    tmp_path: Path,
) -> None:
    before_ui = _ui_paths()
    dashboard_response = await registered_client.get("/")
    projects_response = await registered_client.get("/projects")
    templates_response = await registered_client.get("/templates")
    project_a_response = await registered_client.get(f"/projects/{stored_data.project_a_id}")
    project_b_response = await registered_client.get(f"/projects/{stored_data.project_b_id}")
    task_completed_response = await registered_client.get(
        f"/tasks/{stored_data.task_completed_id}", params={"theme": "light"}
    )
    task_running_response = await registered_client.get(f"/tasks/{stored_data.task_running_id}")

    for response in (
        dashboard_response,
        projects_response,
        templates_response,
        project_a_response,
        project_b_response,
        task_completed_response,
        task_running_response,
    ):
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith("text/html")

    dashboard = dashboard_response.text
    assert 'data-page="dashboard"' in dashboard
    assert 'data-theme="dark"' in dashboard
    assert 'data-scope-type="global"' in dashboard
    assert 'data-project-count="2"' in dashboard
    assert 'data-active-task-count="1"' in dashboard
    assert 'data-findings-total="3"' in dashboard
    assert 'data-analytics-total="3"' in dashboard
    assert f'data-task-id="{stored_data.task_running_id}" data-task-status="Running"' in dashboard
    assert "Running task" in dashboard
    assert "&lt;stored finding&gt;" in dashboard
    assert "<stored finding>" not in dashboard
    for finding_id in (
        stored_data.finding_subdomain_id,
        stored_data.finding_https_id,
        stored_data.finding_http_id,
    ):
        assert f'data-finding-id="{finding_id}"' in dashboard
    _assert_chart_urls(dashboard, scope_path="/api/dashboard/charts", theme="dark")

    projects_html = projects_response.text
    assert 'data-page="projects"' in projects_html
    assert '<p class="request-path">/projects</p>' in projects_html
    assert f'data-project-id="{stored_data.project_a_id}"' in projects_html
    assert f'data-project-id="{stored_data.project_b_id}"' in projects_html
    assert "Alpha &lt;project&gt;|2|3" in projects_html
    assert "Beta project|1|0" in projects_html
    assert projects_html.index(str(stored_data.project_a_id)) < projects_html.index(
        str(stored_data.project_b_id)
    )
    assert "<project>" not in projects_html

    templates_html = templates_response.text
    assert 'data-page="templates"' in templates_html
    assert (
        f'data-kind="preset" data-template-id="{stored_data.preset_id}">Preset &lt;template&gt;'
        in templates_html
    )
    assert (
        f'data-kind="custom" data-template-id="{stored_data.custom_id}">Custom &lt;template&gt;'
        in templates_html
    )
    assert "<template>" not in templates_html
    assert re.findall(r'data-tool="([^"]+)"', templates_html) == [
        "subfinder",
        "nmap",
        "dirsearch",
        "nuclei",
    ]

    project_a = project_a_response.text
    assert 'data-page="project-detail"' in project_a
    assert f'data-project-id="{stored_data.project_a_id}"' in project_a
    assert 'data-scope-type="project"' in project_a
    assert f'data-scope-id="{stored_data.project_a_id}"' in project_a
    assert 'data-analytics-total="3"' in project_a
    assert 'data-can-export="false"' in project_a
    assert "Alpha &lt;project&gt;" in project_a
    assert "<project>" not in project_a
    assert (
        f'data-task-id="{stored_data.task_completed_id}" data-task-status="Completed"' in project_a
    )
    assert f'data-task-id="{stored_data.task_running_id}" data-task-status="Running"' in project_a
    assert f'data-template-id="{stored_data.preset_id}"' in project_a
    assert f'data-template-id="{stored_data.custom_id}"' in project_a
    assert "export-ineligible" in project_a
    assert f"/api/projects/{stored_data.project_a_id}/export" not in project_a
    _assert_chart_urls(
        project_a,
        scope_path=f"/api/projects/{stored_data.project_a_id}/charts",
        theme="dark",
    )

    project_b = project_b_response.text
    assert f'data-project-id="{stored_data.project_b_id}"' in project_b
    assert 'data-can-export="true"' in project_b
    assert f'href="/api/projects/{stored_data.project_b_id}/export?format=json"' in project_b
    assert f'data-task-id="{stored_data.task_b_id}" data-task-status="Completed"' in project_b
    assert 'data-analytics-total="0"' in project_b
    _assert_chart_urls(
        project_b,
        scope_path=f"/api/projects/{stored_data.project_b_id}/charts",
        theme="dark",
    )

    task_completed = task_completed_response.text
    assert 'data-page="task-detail"' in task_completed
    assert 'data-theme="light"' in task_completed
    assert f'data-task-id="{stored_data.task_completed_id}"' in task_completed
    assert 'data-task-status="Completed"' in task_completed
    assert 'data-findings-count="3"' in task_completed
    assert 'data-scope-type="task"' in task_completed
    assert f'data-scope-id="{stored_data.task_completed_id}"' in task_completed
    assert 'data-analytics-total="3"' in task_completed
    assert 'data-can-export="true"' in task_completed
    assert 'data-allowed-actions="restart"' in task_completed
    assert "Completed &lt;task&gt;" in task_completed
    assert "<task>" not in task_completed
    assert f'data-step-id="{stored_data.step_subfinder_id}"' in task_completed
    assert f'data-step-id="{stored_data.step_nmap_id}"' in task_completed
    assert task_completed.index("0|subfinder|Completed") < task_completed.index("1|nmap|Completed")
    assert f'href="/api/tasks/{stored_data.task_completed_id}/export?format=json"' in task_completed
    assert "&lt;stored finding&gt;" in task_completed
    assert "<stored finding>" not in task_completed
    _assert_chart_urls(
        task_completed,
        scope_path=f"/api/tasks/{stored_data.task_completed_id}/charts",
        theme="light",
    )

    task_running = task_running_response.text
    assert f'data-task-id="{stored_data.task_running_id}"' in task_running
    assert 'data-task-status="Running"' in task_running
    assert 'data-findings-count="0"' in task_running
    assert 'data-can-export="false"' in task_running
    assert 'data-allowed-actions="pause,stop"' in task_running
    assert "Running task" in task_running
    assert "No stored findings." in task_running
    assert "export-ineligible" in task_running
    assert f"/api/tasks/{stored_data.task_running_id}/export" not in task_running
    assert f'data-step-id="{stored_data.step_running_id}"' in task_running
    assert "0|subfinder|Running" in task_running
    assert "do-not-render" not in task_running
    _assert_chart_urls(
        task_running,
        scope_path=f"/api/tasks/{stored_data.task_running_id}/charts",
        theme="dark",
    )

    assert _ui_paths() == before_ui
    charts_root = tmp_path / "charts"
    assert (charts_root / "dashboard" / "dark" / "port_distribution.png").is_file()
    assert (
        charts_root / "project" / str(stored_data.project_a_id) / "dark" / "port_distribution.png"
    ).is_file()
    assert (
        charts_root / "project" / str(stored_data.project_b_id) / "dark" / "port_distribution.png"
    ).is_file()
    assert (
        charts_root
        / "task"
        / str(stored_data.task_completed_id)
        / "light"
        / "port_distribution.png"
    ).is_file()
    assert (
        charts_root / "task" / str(stored_data.task_running_id) / "dark" / "port_distribution.png"
    ).is_file()


async def test_registered_partials_render_stored_scopes_and_filters(
    registered_client: httpx.AsyncClient,
    stored_data: _StoredData,
) -> None:
    before_ui = _ui_paths()
    unfiltered_response = await registered_client.get(
        f"/partials/tasks/{stored_data.task_completed_id}/findings"
    )
    filtered_response = await registered_client.get(
        f"/partials/tasks/{stored_data.task_completed_id}/findings",
        params={"tool": "nmap", "severity": "high", "q": "HTTPS", "page": 1, "page_size": 1},
    )
    status_completed_response = await registered_client.get(
        f"/partials/tasks/{stored_data.task_completed_id}/status"
    )
    status_running_response = await registered_client.get(
        f"/partials/tasks/{stored_data.task_running_id}/status"
    )
    charts_response = await registered_client.get(
        f"/partials/tasks/{stored_data.task_completed_id}/charts",
        params={"theme": "light"},
    )

    for response in (
        unfiltered_response,
        filtered_response,
        status_completed_response,
        status_running_response,
        charts_response,
    ):
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith("text/html")

    unfiltered = unfiltered_response.text
    assert 'data-partial="findings"' in unfiltered
    assert f'data-task-id="{stored_data.task_completed_id}"' in unfiltered
    assert 'data-page="1"' in unfiltered
    assert 'data-pages="1"' in unfiltered
    assert 'data-total="3"' in unfiltered
    assert 'data-page-size="50"' in unfiltered
    assert 'data-tool=""' in unfiltered
    assert 'data-severity=""' in unfiltered
    assert 'data-q=""' in unfiltered
    assert (
        unfiltered.index(str(stored_data.finding_https_id))
        < unfiltered.index(str(stored_data.finding_subdomain_id))
        < unfiltered.index(str(stored_data.finding_http_id))
    )
    assert "&lt;stored finding&gt;" in unfiltered
    assert "<stored finding>" not in unfiltered

    filtered = filtered_response.text
    assert 'data-partial="findings"' in filtered
    assert 'data-page="1"' in filtered
    assert 'data-pages="1"' in filtered
    assert 'data-total="1"' in filtered
    assert 'data-page-size="1"' in filtered
    assert 'data-tool="nmap"' in filtered
    assert 'data-severity="high"' in filtered
    assert 'data-q="HTTPS"' in filtered
    assert f'data-finding-id="{stored_data.finding_https_id}"' in filtered
    assert str(stored_data.finding_subdomain_id) not in filtered
    assert str(stored_data.finding_http_id) not in filtered
    assert "HTTPS service" in filtered

    status_completed = status_completed_response.text
    assert 'data-partial="status"' in status_completed
    assert f'data-task-id="{stored_data.task_completed_id}"' in status_completed
    assert 'data-task-status="Completed"' in status_completed
    assert 'data-findings-count="3"' in status_completed
    assert 'data-can-export="true"' in status_completed
    assert 'data-allowed-actions="restart"' in status_completed
    assert f'data-step-id="{stored_data.step_subfinder_id}" data-step-order="0"' in status_completed
    assert f'data-step-id="{stored_data.step_nmap_id}" data-step-order="1"' in status_completed
    assert 'data-step-actions="restart"' in status_completed
    assert "0|subfinder|Completed" in status_completed
    assert "1|nmap|Completed" in status_completed
    assert "Completed &lt;task&gt;" in status_completed
    assert "<task>" not in status_completed

    status_running = status_running_response.text
    assert 'data-partial="status"' in status_running
    assert f'data-task-id="{stored_data.task_running_id}"' in status_running
    assert 'data-task-status="Running"' in status_running
    assert 'data-findings-count="0"' in status_running
    assert 'data-can-export="false"' in status_running
    assert 'data-allowed-actions="pause,stop"' in status_running
    assert f'data-step-id="{stored_data.step_running_id}"' in status_running
    assert 'data-step-actions="pause,stop"' in status_running
    assert "0|subfinder|Running" in status_running

    charts = charts_response.text
    assert 'data-partial="charts"' in charts
    assert f'data-chart-scope="task:{stored_data.task_completed_id}"' in charts
    assert 'data-theme="light"' in charts
    versions = _assert_chart_urls(
        charts,
        scope_path=f"/api/tasks/{stored_data.task_completed_id}/charts",
        theme="light",
    )
    cache_version = re.search(r'data-cache-version="([^"]+)"', charts)
    assert cache_version is not None
    assert cache_version.group(1) == str(max(versions.values()))
    current_revision = re.search(r'data-current-revision="([^"]+)"', charts)
    artifact_revision = re.search(r'data-artifact-revision="([^"]*)"', charts)
    assert current_revision is not None
    assert artifact_revision is not None
    assert current_revision.group(1).isdigit()
    assert artifact_revision.group(1) == current_revision.group(1)
    assert _ui_paths() == before_ui


async def test_missing_and_invalid_targets_return_meaningful_errors(
    registered_client: httpx.AsyncClient,
    stored_data: _StoredData,
    tmp_path: Path,
) -> None:
    before_ui = _ui_paths()
    missing = uuid4()
    for path, detail in (
        (f"/projects/{missing}", "Project not found"),
        (f"/tasks/{missing}", "Task not found"),
        (f"/partials/tasks/{missing}/findings", "Task not found"),
        (f"/partials/tasks/{missing}/status", "Task not found"),
        (f"/partials/tasks/{missing}/charts", "Task not found"),
    ):
        response = await registered_client.get(path)
        assert response.status_code == 404, (path, response.text)
        assert response.json() == {"detail": detail}

    charts_root = tmp_path / "charts"
    assert not (charts_root / "project" / str(missing)).exists()
    assert not (charts_root / "task" / str(missing)).exists()

    for path in (
        "/projects/not-a-uuid",
        "/tasks/not-a-uuid",
        "/partials/tasks/not-a-uuid/findings",
        "/partials/tasks/not-a-uuid/status",
        "/partials/tasks/not-a-uuid/charts",
    ):
        response = await registered_client.get(path)
        assert response.status_code == 422, (path, response.text)

    for path, params in (
        ("/", {"page": 0}),
        (f"/tasks/{stored_data.task_completed_id}", {"theme": "neon"}),
        (f"/tasks/{stored_data.task_completed_id}", {"page": 0}),
        (f"/partials/tasks/{stored_data.task_completed_id}/charts", {"theme": "neon"}),
        (f"/partials/tasks/{stored_data.task_completed_id}/findings", {"page": 0}),
        (f"/partials/tasks/{stored_data.task_completed_id}/findings", {"page_size": 201}),
        (f"/partials/tasks/{stored_data.task_completed_id}/findings", {"tool": "unknown"}),
        (f"/partials/tasks/{stored_data.task_completed_id}/findings", {"severity": "urgent"}),
    ):
        response = await registered_client.get(path, params=params)
        assert response.status_code == 422, (path, params, response.text)

    assert not charts_root.exists()
    assert _ui_paths() == before_ui


async def test_mounted_routes_expose_no_action_flows(
    registered_app: FastAPI,
    stored_data: _StoredData,
) -> None:
    task_id = stored_data.task_completed_id
    project_id = stored_data.project_a_id
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=registered_app), base_url="http://test"
    ) as client:
        # Non-API pages and partials remain read-only: wrong methods are 405.
        for method, path in (
            ("POST", f"/tasks/{task_id}"),
            ("PUT", f"/tasks/{task_id}"),
            ("PATCH", f"/tasks/{task_id}"),
            ("DELETE", f"/tasks/{task_id}"),
            ("POST", f"/projects/{project_id}"),
            ("DELETE", f"/projects/{project_id}"),
            ("POST", f"/partials/tasks/{task_id}/status"),
            ("POST", f"/partials/tasks/{task_id}/findings"),
            ("PATCH", f"/partials/tasks/{task_id}/charts"),
            ("DELETE", "/"),
        ):
            response = await client.request(method, path)
            assert response.status_code == 405, (method, path, response.status_code)

        # Unregistered non-API action paths remain 404.
        for method, path in (
            ("POST", f"/tasks/{task_id}/pause"),
            ("POST", f"/tasks/{task_id}/resume"),
            ("POST", f"/tasks/{task_id}/stop"),
            ("POST", f"/tasks/{task_id}/restart"),
            ("POST", f"/projects/{project_id}/scan"),
            ("POST", f"/partials/tasks/{task_id}/approve"),
        ):
            response = await client.request(method, path)
            assert response.status_code == 404, (method, path, response.status_code)

        # Every unsafe /api write with a non-loopback Host is rejected by the
        # write-origin guard before routing, including approved task routes.
        for method, path in (
            ("POST", f"/api/projects/{project_id}/pending-review"),
            ("DELETE", f"/api/projects/{project_id}/pending-review"),
            ("POST", f"/api/tasks/{task_id}/start"),
            ("POST", f"/api/projects/{project_id}/delete"),
            ("POST", f"/api/projects/{project_id}/tasks"),
            ("POST", f"/api/tasks/{task_id}/pause"),
            ("POST", f"/api/tasks/{task_id}/stop"),
            ("POST", f"/api/tasks/{task_id}/resume"),
            ("POST", f"/api/tasks/{task_id}/restart"),
            (
                "POST",
                f"/api/projects/{project_id}/pending-review"
                f"/{stored_data.finding_subdomain_id}/approve",
            ),
        ):
            response = await client.request(method, path)
            assert response.status_code == 403, (method, path, response.status_code)
            assert "loopback Host" in response.json()["detail"]

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=registered_app),
        base_url="http://127.0.0.1:8000",
    ) as loopback_client:
        mismatched_origin = await loopback_client.post(
            f"/api/projects/{project_id}/pending-review",
            headers={"Origin": "http://evil.example", "Sec-Fetch-Site": "cross-site"},
        )
        assert mismatched_origin.status_code == 403

        # The pending-review path still accepts only GET.
        post_pending_review = await loopback_client.post(
            f"/api/projects/{project_id}/pending-review"
        )
        assert post_pending_review.status_code == 405

        # Nonexistent API action paths are 404, not 405.
        for method, path in (
            ("POST", f"/api/tasks/{task_id}/start"),
            ("POST", f"/api/projects/{project_id}/delete"),
            (
                "POST",
                f"/api/projects/{project_id}/pending-review"
                f"/{stored_data.finding_subdomain_id}/approve",
            ),
        ):
            response = await loopback_client.request(method, path)
            assert response.status_code == 404, (method, path, response.status_code)

        # Approved demo task routes are recognized routes: unknown tasks 404
        # with the task handler detail, invalid states 409, invalid payloads 422.
        missing_task = uuid4()
        for action in ("pause", "stop", "resume", "restart"):
            response = await loopback_client.post(f"/api/tasks/{missing_task}/{action}")
            assert response.status_code == 404, (action, response.status_code)
            assert response.json() == {"detail": "Task not found"}
        for action in ("pause", "stop", "resume"):
            response = await loopback_client.post(f"/api/tasks/{task_id}/{action}")
            assert response.status_code == 409, (action, response.status_code)
        invalid_create = await loopback_client.post(
            f"/api/projects/{project_id}/tasks", json={"name": "missing fields"}
        )
        assert invalid_create.status_code == 422
        unknown_project_create = await loopback_client.post(
            f"/api/projects/{uuid4()}/tasks",
            json={
                "name": "Unknown project task",
                "template_id": str(uuid4()),
                "targets": ["unknown.example.test"],
            },
        )
        assert unknown_project_create.status_code == 404
        assert unknown_project_create.json() == {"detail": "Project not found"}
