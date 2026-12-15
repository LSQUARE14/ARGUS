"""Guarded PostgreSQL and ASGI contract checks for the task charts partial."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from html import escape as html_escape
from io import BytesIO
from os import utime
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
from jinja2 import (
    DictLoader,
    Environment,
    FileSystemLoader,
    StrictUndefined,
    TemplateNotFound,
)
from PIL import Image
from pydantic import ValidationError
from sqlalchemy import ColumnElement, event, text, update
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from starlette.background import BackgroundTask
from starlette.requests import Request

from app import reporting_chart_partial, reporting_charts
from app.analytics.charts import (
    PNG_SIGNATURE,
    ChartFinding,
    ChartPublication,
    ChartRenderer,
    ScopeType,
    Theme,
    read_chart_findings,
)
from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_chart_partial import (
    TEMPLATE_NAME,
    TEMPLATES_DIR,
    get_templates,
    router,
)
from app.reporting_charts import StoredChartService
from app.schemas.ui import ChartObservationViewModel, ChartsPanelViewModel

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_CHARTS_PATH = "/partials/tasks/{task_id}/charts"
_SET_TRANSACTION_SQL = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
_UI_ROOTS = (_PROJECT_ROOT / "app" / "templates", _PROJECT_ROOT / "app" / "static")
_CONTEXT_KEYS = {
    "scope_type",
    "scope_id",
    "theme",
    "chart_urls",
    "cache_version",
    "current_data_revision",
    "artifact_input_revision",
    "request",
}

_CHARTS_PANEL_SOURCE = """\
{% set rev = artifact_input_revision %}
<section class="chart-section" data-chart-scope="{{ scope_type }}:{{ scope_id }}"
  data-chart-theme="{{ theme }}" data-cache-version="{{ cache_version }}"
  data-current-revision="{{ current_data_revision }}"
  data-artifact-revision="{{ rev if rev is not none else '' }}">
  <p class="request-path">{{ request.url.path }}</p>
  {% for chart in chart_urls %}
  <figure data-chart="{{ chart.value }}">
    <img src="{{ chart_urls[chart] }}" alt="{{ chart.value }}">
  </figure>
  {% endfor %}
</section>
"""


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


@dataclass(frozen=True)
class _TemplateCall:
    """Record one template render requested by the charts partial handler."""

    name: str
    context: dict[str, Any]
    request: Request


class _RecordingTemplates:
    """Test-only wrapper recording exact template names and flattened contexts."""

    def __init__(self, env: Environment) -> None:
        self.env = env
        self._templates = Jinja2Templates(env=env)
        self.calls: list[_TemplateCall] = []
        self.render_hook: Callable[[], None] | None = None

    def TemplateResponse(  # noqa: N802 - mirrors the Starlette method name
        self,
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
    ) -> HTMLResponse:
        self.calls.append(_TemplateCall(name=name, context=dict(context or {}), request=request))
        if self.render_hook is not None:
            self.render_hook()
        return self._templates.TemplateResponse(
            request=request,
            name=name,
            context=context,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )


class _RecordingRenderer(ChartRenderer):
    """Real chart renderer recording each scope render and optional hook state."""

    def __init__(self, charts_dir: Path) -> None:
        super().__init__(charts_dir)
        self.calls: list[tuple[ScopeType, UUID | None, tuple[ChartFinding, ...], int]] = []
        self.on_render: Callable[[], None] | None = None

    async def render_scope(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
        *,
        revision: int,
        generation: int | None = None,
        final: bool = False,
    ) -> ChartPublication:
        if self.on_render is not None:
            self.on_render()
        self.calls.append((scope_type, scope_id, tuple(findings), revision))
        return await super().render_scope(
            scope_type,
            scope_id,
            findings,
            revision=revision,
            generation=generation,
            final=final,
        )


@pytest.fixture()
def recording_templates() -> _RecordingTemplates:
    """Build an in-memory autoescaping template environment for tests only."""
    environment = Environment(
        loader=DictLoader({TEMPLATE_NAME: _CHARTS_PANEL_SOURCE}),
        autoescape=True,
        undefined=StrictUndefined,
    )
    return _RecordingTemplates(environment)


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Prove the test session factory connects to the isolated recon_test database."""
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


@pytest.fixture()
def renderer(tmp_path: Path) -> _RecordingRenderer:
    return _RecordingRenderer(tmp_path / "configured-charts")


@pytest.fixture()
async def chart_service(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> AsyncIterator[StoredChartService]:
    service = StoredChartService(guarded_session_factory, renderer)
    yield service
    await renderer.drain()


@pytest.fixture()
async def chart_partial_app(
    chart_service: StoredChartService,
    recording_templates: _RecordingTemplates,
) -> AsyncIterator[FastAPI]:
    application = FastAPI()
    application.include_router(router)
    application.include_router(reporting_charts.router)
    application.dependency_overrides[reporting_charts.get_stored_chart_service] = lambda: (
        chart_service
    )
    application.dependency_overrides[reporting_chart_partial.get_templates] = lambda: (
        recording_templates
    )
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


@pytest.fixture()
async def chart_partial_client(chart_partial_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=chart_partial_app), base_url="http://test"
    ) as client:
        yield client


async def _create_scope(session: AsyncSession) -> _Scope:
    target = "charts-partial.example.test"
    project = Project(
        name="Charts partial project",
        targets=[target],
        authorized_confirmed=True,
    )
    session.add(project)
    await session.flush()
    task = ScanTask(
        project_id=project.id,
        name="Charts partial task",
        targets=[target],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config={},
        status=TaskStatus.COMPLETED,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=[target],
        status=TaskStatus.COMPLETED,
        started_at=datetime(2026, 12, 1, tzinfo=UTC),
        checkpoint_data={},
    )
    session.add(step)
    await session.flush()
    return _Scope(project_id=project.id, task_id=task.id, step_id=step.id)


def _finding(scope: _Scope, severity: Severity, *, port: int = 443) -> Finding:
    return Finding(
        task_id=scope.task_id,
        step_id=scope.step_id,
        project_id=scope.project_id,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="charts-partial.example.test",
        port=port,
        title="Synthetic chart finding",
        severity=severity,
        raw_line="Synthetic chart fixture",
        dedup_key=hashlib.sha256(uuid4().bytes).hexdigest(),
        discovered_at=datetime(2026, 12, 1, tzinfo=UTC),
    )


def _path(task_id: UUID | str) -> str:
    return _CHARTS_PATH.format(task_id=task_id)


def _ui_paths() -> set[Path]:
    paths: set[Path] = set()
    for root in _UI_ROOTS:
        if root.exists():
            paths.update(root.rglob("*"))
    return paths


async def _snapshot_domain_tables(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
        for table in ("projects", "scan_templates", "scan_tasks", "task_steps", "findings"):
            rows = (await session.execute(text(f"SELECT * FROM {table} ORDER BY id"))).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


def _checked_out_connections(engine: AsyncEngine) -> int:
    return cast(int, cast(Any, engine.pool).checkedout())


@contextmanager
def _capture_sql(engine: AsyncEngine) -> Iterator[list[str]]:
    statements: list[str] = []

    def record(
        _conn: Any,
        _cursor: Any,
        statement: str,
        _parameters: Any,
        _context: Any,
        _executemany: bool,
    ) -> None:
        statements.append(" ".join(statement.split()))

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    try:
        yield statements
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", record)


def _assert_select_only(statements: list[str]) -> None:
    for statement in statements:
        upper = statement.upper()
        if statement == _SET_TRANSACTION_SQL:
            continue
        assert upper.startswith("SELECT"), f"unexpected statement: {statement}"


def _assert_chart_context(
    call: _TemplateCall,
    task_id: UUID,
    *,
    theme: Theme,
    renderer: ChartRenderer,
) -> dict[str, Any]:
    assert call.name == TEMPLATE_NAME
    context = call.context
    assert set(context) == _CONTEXT_KEYS
    ChartsPanelViewModel.model_validate(
        {field: context[field] for field in ChartsPanelViewModel.model_fields}
    )
    assert context["scope_type"] == "task"
    assert type(context["scope_type"]) is str
    assert context["scope_id"] == task_id
    assert type(context["scope_id"]) is UUID
    assert context["theme"] == theme
    assert context["theme"] in ("dark", "light")

    urls = context["chart_urls"]
    assert isinstance(urls, dict)
    assert set(urls) == set(ChartName)
    assert all(type(chart) is ChartName for chart in urls)
    assert all(isinstance(url, str) for url in urls.values())
    prefix = f"/api/tasks/{task_id}/charts"
    versions: list[int] = []
    for chart, url in urls.items():
        parsed = urlsplit(url)
        assert parsed.netloc == ""
        assert parsed.scheme == ""
        assert parsed.path == f"{prefix}/{chart.value}.png"
        version = renderer.chart_path("task", task_id, theme, chart).stat().st_mtime_ns
        versions.append(version)
        assert parse_qs(parsed.query) == {"theme": [theme], "v": [str(version)]}
    assert type(context["cache_version"]) is int
    assert context["cache_version"] == max(versions)

    assert type(context["current_data_revision"]) is int
    assert context["current_data_revision"] >= 0
    artifact_revision = context["artifact_input_revision"]
    assert artifact_revision is None or type(artifact_revision) is int
    if artifact_revision is not None:
        assert artifact_revision >= 0

    request = context["request"]
    assert isinstance(request, Request)
    assert request.url.path == _path(task_id)
    return context


def _assert_rendered(
    response: httpx.Response,
    task_id: UUID,
    *,
    theme: Theme,
    context: dict[str, Any],
) -> None:
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    body = response.text
    assert f'data-chart-scope="task:{task_id}"' in body
    assert f'data-chart-theme="{theme}"' in body
    assert f'data-cache-version="{context["cache_version"]}"' in body
    assert f'data-current-revision="{context["current_data_revision"]}"' in body
    artifact_revision = context["artifact_input_revision"]
    expected_artifact = "" if artifact_revision is None else str(artifact_revision)
    assert f'data-artifact-revision="{expected_artifact}"' in body
    assert f'<p class="request-path">{_path(task_id)}</p>' in body
    urls = cast(dict[ChartName, str], context["chart_urls"])
    for chart, url in urls.items():
        assert f'<figure data-chart="{chart.value}">' in body
        assert f'src="{html_escape(url, quote=True)}"' in body


async def _assert_chart_images(
    client: httpx.AsyncClient,
    context: dict[str, Any],
    *,
    theme: Theme,
) -> dict[ChartName, bytes]:
    assert context["theme"] == theme
    expected_pixel = (11, 18, 32) if theme == "dark" else (248, 250, 252)
    contents: dict[ChartName, bytes] = {}
    urls = cast(dict[ChartName, str], context["chart_urls"])
    for chart, url in urls.items():
        response = await client.get(url)
        assert response.status_code == 200, response.content[:300]
        assert response.headers["content-type"] == "image/png"
        assert response.headers["cache-control"] == "no-store"
        assert response.content.startswith(PNG_SIGNATURE)
        with Image.open(BytesIO(response.content)) as image:
            assert image.format == "PNG"
            assert image.size == (520, 320)
            image.load()
            assert image.convert("RGB").getpixel((0, 0)) == expected_pixel
        contents[chart] = response.content
    return contents


def test_router_registers_only_charts_get_route_and_default_templates_are_inert() -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert len(api_routes) == 1
    route = api_routes[0]
    assert route.path == _CHARTS_PATH
    assert route.methods == {"GET"}

    before = _ui_paths()
    templates = get_templates()
    assert isinstance(templates, Jinja2Templates)
    assert _ui_paths() == before
    loader = templates.env.loader
    assert isinstance(loader, FileSystemLoader)
    assert [Path(path).resolve() for path in loader.searchpath] == [TEMPLATES_DIR.resolve()]
    assert TEMPLATES_DIR.resolve() == (_PROJECT_ROOT / "app" / "templates").resolve()
    autoescape = templates.env.autoescape
    assert callable(autoescape)
    assert autoescape(TEMPLATE_NAME) is True
    assert autoescape("pages/dashboard.html") is True
    assert (TEMPLATES_DIR / TEMPLATE_NAME).is_file()
    assert (_PROJECT_ROOT / "app" / "static").is_dir()
    loaded = templates.env.get_template(TEMPLATE_NAME)
    assert loaded.name == TEMPLATE_NAME
    with pytest.raises(TemplateNotFound):
        templates.env.get_template("pages/__missing__.html")


async def test_mounted_openapi_exposes_only_charts_get_route_and_parameters(
    chart_partial_app: FastAPI,
) -> None:
    schema = chart_partial_app.openapi()
    paths = cast("dict[str, dict[str, Any]]", schema["paths"])
    assert _CHARTS_PATH in paths
    operations = paths[_CHARTS_PATH]
    assert set(operations) == {"get"}
    parameters = cast("list[dict[str, Any]]", operations["get"]["parameters"])
    by_name = {parameter["name"]: parameter for parameter in parameters}
    assert set(by_name) == {"task_id", "theme"}
    assert by_name["task_id"]["in"] == "path"
    assert by_name["task_id"]["required"] is True
    assert by_name["theme"]["in"] == "query"
    assert by_name["theme"]["required"] is False
    assert by_name["theme"]["schema"]["default"] == "dark"
    assert by_name["theme"]["schema"]["enum"] == ["dark", "light"]


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"])
async def test_charts_route_rejects_non_get_methods(
    chart_partial_client: httpx.AsyncClient,
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
    method: str,
) -> None:
    response = await chart_partial_client.request(method, _path(uuid4()))
    assert response.status_code == 405
    assert recording_templates.calls == []
    assert renderer.calls == []
    assert not renderer.charts_dir.exists()


async def test_empty_task_scope_renders_exact_typed_chart_context(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)

    before = await _snapshot_domain_tables(guarded_session_factory)
    response = await chart_partial_client.get(_path(scope.task_id))

    assert response.status_code == 200
    assert len(recording_templates.calls) == 1
    context = _assert_chart_context(
        recording_templates.calls[0],
        scope.task_id,
        theme="dark",
        renderer=renderer,
    )
    assert context["current_data_revision"] == 1
    assert context["artifact_input_revision"] == 1
    assert context["cache_version"] != context["current_data_revision"]
    assert renderer.calls == [("task", scope.task_id, (), 1)]
    _assert_rendered(response, scope.task_id, theme="dark", context=context)
    images = await _assert_chart_images(chart_partial_client, context, theme="dark")
    assert set(images) == set(ChartName)
    assert await _snapshot_domain_tables(guarded_session_factory) == before


async def test_dark_default_and_light_theme_use_scoped_urls_and_theme_versions(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)
        session.add_all(
            [
                _finding(scope, Severity.HIGH, port=443),
                _finding(scope, Severity.LOW, port=80),
            ]
        )

    dark_response = await chart_partial_client.get(_path(scope.task_id))
    light_response = await chart_partial_client.get(_path(scope.task_id), params={"theme": "light"})

    assert dark_response.status_code == 200
    assert light_response.status_code == 200
    assert len(recording_templates.calls) == 2
    dark_context = _assert_chart_context(
        recording_templates.calls[0], scope.task_id, theme="dark", renderer=renderer
    )
    light_context = _assert_chart_context(
        recording_templates.calls[1], scope.task_id, theme="light", renderer=renderer
    )
    _assert_rendered(dark_response, scope.task_id, theme="dark", context=dark_context)
    _assert_rendered(light_response, scope.task_id, theme="light", context=light_context)
    assert renderer.calls[0][:2] == ("task", scope.task_id)
    assert renderer.calls[0][3] == 1
    assert len(renderer.calls) == 1
    for context in (dark_context, light_context):
        assert context["current_data_revision"] == context["artifact_input_revision"] == 1
        assert context["cache_version"] != context["current_data_revision"]

    dark_urls = cast(dict[ChartName, str], dark_context["chart_urls"])
    light_urls = cast(dict[ChartName, str], light_context["chart_urls"])
    for chart in ChartName:
        dark_version = renderer.chart_path("task", scope.task_id, "dark", chart).stat().st_mtime_ns
        light_version = (
            renderer.chart_path("task", scope.task_id, "light", chart).stat().st_mtime_ns
        )
        assert f"theme=dark&v={dark_version}" in dark_urls[chart]
        assert f"theme=light&v={light_version}" in light_urls[chart]
        assert dark_urls[chart] != light_urls[chart]
    assert dark_context["cache_version"] == max(
        renderer.chart_path("task", scope.task_id, "dark", chart).stat().st_mtime_ns
        for chart in ChartName
    )
    assert light_context["cache_version"] == max(
        renderer.chart_path("task", scope.task_id, "light", chart).stat().st_mtime_ns
        for chart in ChartName
    )

    dark_images = await _assert_chart_images(chart_partial_client, dark_context, theme="dark")
    light_images = await _assert_chart_images(chart_partial_client, light_context, theme="light")
    assert all(dark_images[chart] != light_images[chart] for chart in ChartName)
    assert len(renderer.calls) == 1


async def test_committed_data_update_changes_revision_urls_and_cache_version(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)
        finding = _finding(scope, Severity.CRITICAL, port=8443)
        session.add(finding)
        await session.flush()
        finding_id = finding.id

    first_response = await chart_partial_client.get(_path(scope.task_id))
    repeat_response = await chart_partial_client.get(_path(scope.task_id))
    assert first_response.status_code == repeat_response.status_code == 200
    assert len(recording_templates.calls) == 2
    first_context = _assert_chart_context(
        recording_templates.calls[0], scope.task_id, theme="dark", renderer=renderer
    )
    repeat_context = _assert_chart_context(
        recording_templates.calls[1], scope.task_id, theme="dark", renderer=renderer
    )
    assert repeat_context["chart_urls"] == first_context["chart_urls"]
    assert repeat_context["cache_version"] == first_context["cache_version"]
    assert repeat_context["current_data_revision"] == first_context["current_data_revision"]
    assert repeat_context["artifact_input_revision"] == first_context["artifact_input_revision"]
    assert first_context["current_data_revision"] == first_context["artifact_input_revision"] == 1
    assert len(renderer.calls) == 1

    first_images = await _assert_chart_images(chart_partial_client, first_context, theme="dark")

    async with guarded_session_factory.begin() as session:
        await session.execute(
            update(Finding).where(Finding.id == finding_id).values(severity=Severity.HIGH)
        )

    updated_response = await chart_partial_client.get(_path(scope.task_id))
    assert updated_response.status_code == 200
    assert len(recording_templates.calls) == 3
    updated_context = _assert_chart_context(
        recording_templates.calls[2], scope.task_id, theme="dark", renderer=renderer
    )
    assert (
        updated_context["current_data_revision"] == updated_context["artifact_input_revision"] == 2
    )
    assert updated_context["current_data_revision"] > first_context["current_data_revision"]
    assert updated_context["cache_version"] == max(
        renderer.chart_path("task", scope.task_id, "dark", chart).stat().st_mtime_ns
        for chart in ChartName
    )
    assert updated_context["cache_version"] != updated_context["current_data_revision"]
    assert updated_context["chart_urls"] != first_context["chart_urls"]
    _assert_rendered(updated_response, scope.task_id, theme="dark", context=updated_context)
    updated_images = await _assert_chart_images(chart_partial_client, updated_context, theme="dark")
    assert (
        updated_images[ChartName.SEVERITY_BREAKDOWN] != first_images[ChartName.SEVERITY_BREAKDOWN]
    )
    assert [row.severity for row in renderer.calls[0][2]] == [Severity.CRITICAL]
    assert [row.severity for row in renderer.calls[1][2]] == [Severity.HIGH]
    assert len(renderer.calls) == 2


async def test_cache_recovery_repairs_missing_and_corrupt_pngs_without_new_revision(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)
        session.add(_finding(scope, Severity.MEDIUM, port=8080))
    repaired_chart = ChartName.SEVERITY_BREAKDOWN
    path = renderer.chart_path("task", scope.task_id, "dark", repaired_chart)

    initial_response = await chart_partial_client.get(_path(scope.task_id))
    assert initial_response.status_code == 200
    initial = _assert_chart_context(
        recording_templates.calls[0], scope.task_id, theme="dark", renderer=renderer
    )
    initial_bytes = path.read_bytes()
    assert len(renderer.calls) == 1

    path.unlink()
    missing_response = await chart_partial_client.get(_path(scope.task_id))
    assert missing_response.status_code == 200
    after_missing = _assert_chart_context(
        recording_templates.calls[1], scope.task_id, theme="dark", renderer=renderer
    )
    assert after_missing["current_data_revision"] == initial["current_data_revision"]
    assert after_missing["artifact_input_revision"] == initial["artifact_input_revision"]
    assert after_missing["cache_version"] != after_missing["current_data_revision"]
    assert after_missing["chart_urls"][repaired_chart] != initial["chart_urls"][repaired_chart]
    assert path.read_bytes() == initial_bytes
    assert len(renderer.calls) == 2
    _assert_rendered(missing_response, scope.task_id, theme="dark", context=after_missing)
    await _assert_chart_images(chart_partial_client, after_missing, theme="dark")

    info = path.stat()
    path.write_bytes(initial_bytes[: len(initial_bytes) // 2])
    utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    corrupt_response = await chart_partial_client.get(_path(scope.task_id))
    assert corrupt_response.status_code == 200
    after_corrupt = _assert_chart_context(
        recording_templates.calls[2], scope.task_id, theme="dark", renderer=renderer
    )
    assert after_corrupt["current_data_revision"] == initial["current_data_revision"]
    assert after_corrupt["artifact_input_revision"] == initial["artifact_input_revision"]
    assert after_corrupt["cache_version"] != after_corrupt["current_data_revision"]
    assert (
        after_corrupt["chart_urls"][repaired_chart] != after_missing["chart_urls"][repaired_chart]
    )
    assert path.read_bytes() == initial_bytes
    assert len(renderer.calls) == 3
    _assert_rendered(corrupt_response, scope.task_id, theme="dark", context=after_corrupt)
    await _assert_chart_images(chart_partial_client, after_corrupt, theme="dark")


async def test_missing_malformed_and_bad_arguments_return_errors_without_render_or_cache(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)
        session.add(_finding(scope, Severity.HIGH))
    before = await _snapshot_domain_tables(guarded_session_factory)

    for missing_id in (uuid4(), scope.project_id, scope.step_id):
        response = await chart_partial_client.get(_path(missing_id))
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/json")
        assert response.json() == {"detail": "Task not found"}

    for malformed in ("not-a-uuid", "123", "00000000-0000-0000-0002-00000000000g"):
        response = await chart_partial_client.get(_path(malformed))
        assert response.status_code == 422
        assert "detail" in cast("dict[str, Any]", response.json())

    for invalid_theme in ("invalid", "DARK", "../light", ""):
        response = await chart_partial_client.get(
            _path(scope.task_id), params={"theme": invalid_theme}
        )
        assert response.status_code == 422
        assert "detail" in cast("dict[str, Any]", response.json())

    assert recording_templates.calls == []
    assert renderer.calls == []
    assert not renderer.charts_dir.exists()
    assert await _snapshot_domain_tables(guarded_session_factory) == before


def test_public_charts_panel_view_model_inherits_chart_observation_contract() -> None:
    assert issubclass(ChartsPanelViewModel, ChartObservationViewModel)
    assert set(ChartsPanelViewModel.model_fields) == {
        "scope_type",
        "scope_id",
        "theme",
        "chart_urls",
        "cache_version",
        "current_data_revision",
        "artifact_input_revision",
    }
    base: dict[str, Any] = {
        "scope_type": "task",
        "scope_id": UUID(int=1),
        "theme": "dark",
        "chart_urls": {ChartName.SEVERITY_BREAKDOWN: "/api/tasks/x/charts/a.png?theme=dark&v=1"},
        "cache_version": 7,
        "current_data_revision": 3,
        "artifact_input_revision": 2,
    }
    valid = ChartsPanelViewModel.model_validate(base)
    assert isinstance(valid, ChartObservationViewModel)
    assert valid.current_data_revision == 3
    assert valid.artifact_input_revision == 2
    assert valid.cache_version == 7
    assert valid.chart_urls == base["chart_urls"]

    zero_and_null = ChartsPanelViewModel.model_validate(
        {**base, "current_data_revision": 0, "artifact_input_revision": None}
    )
    assert zero_and_null.current_data_revision == 0
    assert zero_and_null.artifact_input_revision is None
    zero_artifact = ChartsPanelViewModel.model_validate({**base, "artifact_input_revision": 0})
    assert zero_artifact.artifact_input_revision == 0

    for field in ("chart_urls", "current_data_revision", "artifact_input_revision"):
        payload = {key: value for key, value in base.items() if key != field}
        with pytest.raises(ValidationError, match=field):
            ChartsPanelViewModel.model_validate(payload)
    for field in ("current_data_revision", "artifact_input_revision"):
        with pytest.raises(ValidationError, match=field):
            ChartsPanelViewModel.model_validate({**base, field: -1})


async def test_invalid_or_missing_presentation_revisions_fail_context_validation(
    chart_partial_client: httpx.AsyncClient,
    chart_service: StoredChartService,
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task_id = uuid4()
    chart_urls = {
        chart: f"/api/tasks/{task_id}/charts/{chart.value}.png?theme=dark&v={10 + index}"
        for index, chart in enumerate(ChartName)
    }
    valid_payload: dict[str, Any] = {
        "chart_urls": chart_urls,
        "cache_version": 17,
        "current_data_revision": 4,
        "artifact_input_revision": None,
    }
    monkeypatch.setattr(chart_service, "presentation", AsyncMock(return_value=valid_payload))
    response = await chart_partial_client.get(_path(task_id))
    assert response.status_code == 200
    assert len(recording_templates.calls) == 1
    context = recording_templates.calls[0].context
    assert set(context) == _CONTEXT_KEYS
    assert context["scope_type"] == "task"
    assert type(context["scope_id"]) is UUID
    assert context["scope_id"] == task_id
    assert context["theme"] == "dark"
    assert context["chart_urls"] == chart_urls
    assert context["cache_version"] == 17
    assert context["current_data_revision"] == 4
    assert context["artifact_input_revision"] is None
    assert isinstance(context["request"], Request)
    _assert_rendered(response, task_id, theme="dark", context=context)

    invalid_payloads = (
        (
            {key: value for key, value in valid_payload.items() if key != "current_data_revision"},
            "current_data_revision",
        ),
        (
            {
                key: value
                for key, value in valid_payload.items()
                if key != "artifact_input_revision"
            },
            "artifact_input_revision",
        ),
        ({**valid_payload, "current_data_revision": -1}, "current_data_revision"),
        ({**valid_payload, "artifact_input_revision": -1}, "artifact_input_revision"),
        (
            {key: value for key, value in valid_payload.items() if key != "cache_version"},
            "cache_version",
        ),
        ({**valid_payload, "cache_version": -1}, "cache_version"),
        (
            {key: value for key, value in valid_payload.items() if key != "chart_urls"},
            "chart_urls",
        ),
    )
    calls_before = len(recording_templates.calls)
    for payload, field in invalid_payloads:
        monkeypatch.setattr(chart_service, "presentation", AsyncMock(return_value=payload))
        with pytest.raises(ValidationError, match=field):
            await chart_partial_client.get(_path(task_id))
    assert len(recording_templates.calls) == calls_before
    assert renderer.calls == []


async def test_chart_partial_releases_db_before_chart_and_template_rendering(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    test_engine: AsyncEngine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with guarded_session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"

    engine = create_async_engine(test_engine.url, pool_size=1, max_overflow=0)
    pooled_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with engine.connect() as connection:
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
        async with pooled_factory.begin() as session:
            scope = await _create_scope(session)
            session.add(_finding(scope, Severity.HIGH, port=443))
        assert _checked_out_connections(engine) == 0

        observed_settings: list[tuple[str, str]] = []
        observed_sessions: list[AsyncSession] = []
        original_read = read_chart_findings

        async def observe_snapshot(
            session: AsyncSession,
            scope_type: ScopeType,
            scope_id: UUID | None,
            *,
            predicate: ColumnElement[bool] | None = None,
        ) -> tuple[ChartFinding, ...]:
            isolation = str(
                await session.scalar(text("SELECT current_setting('transaction_isolation')"))
            )
            read_only = str(
                await session.scalar(text("SELECT current_setting('transaction_read_only')"))
            )
            observed_settings.append((isolation, read_only))
            observed_sessions.append(session)
            return await original_read(session, scope_type, scope_id, predicate=predicate)

        monkeypatch.setattr(reporting_charts, "read_chart_findings", observe_snapshot)

        renderer = _RecordingRenderer(tmp_path / "configured-charts")
        renderer_state: list[int] = []
        renderer.on_render = lambda: renderer_state.append(_checked_out_connections(engine))
        service = StoredChartService(pooled_factory, renderer)
        template_state: list[int] = []
        recording_templates.render_hook = lambda: template_state.append(
            _checked_out_connections(engine)
        )

        application = FastAPI()
        application.include_router(router)
        application.dependency_overrides[reporting_charts.get_stored_chart_service] = lambda: (
            service
        )
        application.dependency_overrides[reporting_chart_partial.get_templates] = lambda: (
            recording_templates
        )
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=application), base_url="http://test"
            ) as client:
                with _capture_sql(engine) as statements:
                    response = await client.get(_path(scope.task_id))
                assert response.status_code == 200
                context = _assert_chart_context(
                    recording_templates.calls[0],
                    scope.task_id,
                    theme="dark",
                    renderer=renderer,
                )
                assert context["current_data_revision"] == context["artifact_input_revision"] == 1
                assert observed_settings == [("repeatable read", "on")]
                assert statements[0] == _SET_TRANSACTION_SQL
                _assert_select_only(statements)
                assert renderer_state == [0]
                assert template_state == [0]
                assert observed_sessions
                assert not observed_sessions[0].in_transaction()
                assert _checked_out_connections(engine) == 0
        finally:
            application.dependency_overrides.clear()
            await renderer.drain()
    finally:
        await engine.dispose()


async def test_chart_snapshot_is_independent_of_later_committed_updates(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)
        finding = _finding(scope, Severity.CRITICAL, port=8443)
        session.add(finding)
        await session.flush()
        finding_id = finding.id

    projecting = asyncio.Event()
    resume_projection = asyncio.Event()
    observed_sessions: list[AsyncSession] = []
    original_read = read_chart_findings

    async def observe_snapshot(
        session: AsyncSession,
        scope_type: ScopeType,
        scope_id: UUID | None,
        *,
        predicate: ColumnElement[bool] | None = None,
    ) -> tuple[ChartFinding, ...]:
        assert await session.scalar(text("SHOW transaction_read_only")) == "on"
        assert await session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
        observed_sessions.append(session)
        projecting.set()
        await resume_projection.wait()
        return await original_read(session, scope_type, scope_id, predicate=predicate)

    monkeypatch.setattr(reporting_charts, "read_chart_findings", observe_snapshot)
    render_state: dict[str, object] = {}

    def on_render() -> None:
        render_state["in_transaction"] = observed_sessions[-1].in_transaction()

    recording_templates.render_hook = on_render
    async with asyncio.timeout(15), asyncio.TaskGroup() as requests:
        first = requests.create_task(chart_partial_client.get(_path(scope.task_id)))
        await projecting.wait()
        async with guarded_session_factory.begin() as session:
            await session.execute(
                update(Finding).where(Finding.id == finding_id).values(severity=Severity.HIGH)
            )
        resume_projection.set()

    response = first.result()
    assert response.status_code == 200
    first_context = _assert_chart_context(
        recording_templates.calls[0], scope.task_id, theme="dark", renderer=renderer
    )
    assert first_context["current_data_revision"] == first_context["artifact_input_revision"] == 1
    assert renderer.calls[-1][3] == 1
    assert [row.severity for row in renderer.calls[-1][2]] == [Severity.CRITICAL]
    assert not observed_sessions[0].in_transaction()
    assert render_state == {"in_transaction": False}

    refreshed = await chart_partial_client.get(_path(scope.task_id))
    assert refreshed.status_code == 200
    second_context = _assert_chart_context(
        recording_templates.calls[1], scope.task_id, theme="dark", renderer=renderer
    )
    assert second_context["current_data_revision"] == second_context["artifact_input_revision"] == 2
    assert [row.severity for row in renderer.calls[-1][2]] == [Severity.HIGH]
    assert len(renderer.calls) == 2


async def test_chart_partial_does_not_mutate_rows_or_create_ui_files(
    chart_partial_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    renderer: _RecordingRenderer,
    tmp_path: Path,
) -> None:
    async with guarded_session_factory.begin() as session:
        scope = await _create_scope(session)
        session.add(_finding(scope, Severity.LOW))

    before_rows = await _snapshot_domain_tables(guarded_session_factory)
    before_ui = _ui_paths()
    response = await chart_partial_client.get(_path(scope.task_id))

    assert response.status_code == 200
    assert len(recording_templates.calls) == 1
    assert await _snapshot_domain_tables(guarded_session_factory) == before_rows
    assert _ui_paths() == before_ui
    assert (_PROJECT_ROOT / "app" / "templates" / TEMPLATE_NAME).is_file()
    assert (_PROJECT_ROOT / "app" / "static").is_dir()
    assert renderer.charts_dir.is_relative_to(tmp_path)
    png_files = list(renderer.charts_dir.rglob("*.png"))
    assert len(png_files) == 8
    assert all(path.is_file() for path in png_files)
    assert not list(renderer.charts_dir.rglob("*.tmp"))
