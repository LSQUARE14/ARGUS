"""Guarded ASGI checks for the read-only task findings partial."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from jinja2 import (
    DictLoader,
    Environment,
    FileSystemLoader,
    TemplateNotFound,
    select_autoescape,
)
from sqlalchemy import ColumnElement, event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from starlette.requests import Request
from starlette.templating import Jinja2Templates

from app import reporting_partials
from app.db.session import get_db
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_findings import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    query_findings_page,
)
from app.reporting_partials import (
    TEMPLATE_NAME,
    TEMPLATES_DIR,
    get_templates,
    router,
)
from app.reporting_task_detail import read_task_detail
from app.schemas.finding import FindingFilterParams, FindingRead, PaginatedFindings
from app.schemas.scanner import PRESET_CONFIGS

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
PARTIAL_PATH = "/partials/tasks/{task_id}/findings"
SET_TRANSACTION_SQL = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"

FINDINGS_TEMPLATE_SOURCE = """\
<section id="task-findings" data-task-id="{{ task_id }}"
  data-page="{{ findings_page.page }}" data-pages="{{ findings_page.pages }}"
  data-total="{{ findings_page.total }}" data-page-size="{{ findings_page.page_size }}">
  <p class="request-path">{{ request.url.path }}</p>
  <p class="filters" data-tool="{{ filters.tool.value if filters.tool else '' }}"
    data-severity="{{ filters.severity.value if filters.severity else '' }}"
    data-q="{{ filters.q or '' }}" data-page="{{ filters.page }}"
    data-page-size="{{ filters.page_size }}"></p>
  {% for finding in findings_page['items'] %}
  <article class="finding" data-id="{{ finding.id }}"
    data-tool="{{ finding.tool_name.value }}"
    data-type="{{ finding.finding_type.value }}"
    data-severity="{{ finding.severity.value }}"
    data-discovered-at="{{ finding.discovered_at.strftime('%Y-%m-%dT%H:%M:%S%z') }}">
    <span class="title">{{ finding.title }}</span>
    <span class="target">{{ finding.target }}</span>
    <span class="url">{{ finding.url or '' }}</span>
    <span class="raw-line">{{ finding.raw_line }}</span>
  </article>
  {% endfor %}
  {{ probe(task_id, findings_page, filters, request) }}
</section>
"""


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


@dataclass
class _RenderRecord:
    template_names: list[str] = field(default_factory=list)
    task_id: object | None = None
    findings_page: object | None = None
    filters: object | None = None
    request: object | None = None
    render_hook: Callable[[], None] | None = None


@dataclass(frozen=True)
class _TemplateHarness:
    templates: Jinja2Templates
    record: _RenderRecord


@dataclass(frozen=True)
class _Harness:
    app: FastAPI
    client: httpx.AsyncClient
    template_harness: _TemplateHarness


class _RecordingDictLoader(DictLoader):
    def __init__(self, mapping: dict[str, str], requested: list[str]) -> None:
        super().__init__(mapping)
        self._requested = requested

    def get_source(
        self,
        environment: Environment,
        template: str,
    ) -> tuple[str, None, Callable[[], bool]]:
        self._requested.append(template)
        return super().get_source(environment, template)


@pytest.fixture()
def template_harness() -> _TemplateHarness:
    """Provide a tests-only in-memory Jinja environment with HTML autoescape."""
    record = _RenderRecord()

    def probe(
        task_id: object,
        findings_page: object,
        filters: object,
        request: object,
    ) -> str:
        record.task_id = task_id
        record.findings_page = findings_page
        record.filters = filters
        record.request = request
        if record.render_hook is not None:
            record.render_hook()
        return ""

    environment = Environment(
        loader=_RecordingDictLoader(
            {TEMPLATE_NAME: FINDINGS_TEMPLATE_SOURCE}, record.template_names
        ),
        autoescape=select_autoescape(["html", "xml"]),
    )
    environment.globals["probe"] = probe
    return _TemplateHarness(templates=Jinja2Templates(env=environment), record=record)


@pytest.fixture()
async def guarded_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Prove the test session factory is bound to the isolated recon_test database."""
    async with session_factory() as session:
        database = await session.scalar(text("SELECT current_database()"))
        assert database == "recon_test"
    yield session_factory


@pytest.fixture()
async def harness(
    guarded_factory: async_sessionmaker[AsyncSession],
    template_harness: _TemplateHarness,
) -> AsyncIterator[_Harness]:
    application = FastAPI()
    application.include_router(router)

    async def guarded_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_factory() as session:
            yield session

    application.dependency_overrides[get_db] = guarded_get_db
    application.dependency_overrides[get_templates] = lambda: template_harness.templates
    transport = httpx.ASGITransport(app=application)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield _Harness(app=application, client=client, template_harness=template_harness)
    finally:
        application.dependency_overrides.clear()


@asynccontextmanager
async def _asgi_client(
    session_factory: async_sessionmaker[AsyncSession],
    templates: Jinja2Templates,
    *,
    sessions: list[AsyncSession] | None = None,
    prepare_session: Callable[[AsyncSession], Awaitable[None]] | None = None,
) -> AsyncIterator[httpx.AsyncClient]:
    application = FastAPI()
    application.include_router(router)

    async def guarded_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            if prepare_session is not None:
                await prepare_session(session)
            if sessions is not None:
                sessions.append(session)
            yield session

    application.dependency_overrides[get_db] = guarded_get_db
    application.dependency_overrides[get_templates] = lambda: templates
    transport = httpx.ASGITransport(app=application)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    finally:
        application.dependency_overrides.clear()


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
        if statement == SET_TRANSACTION_SQL:
            continue
        assert upper.startswith("SELECT"), f"unexpected statement: {statement}"


def _checked_out_connections(engine: AsyncEngine) -> int:
    return cast(int, cast(Any, engine.pool).checkedout())


def _path(task_id: UUID | str) -> str:
    return f"/partials/tasks/{task_id}/findings"


def _ids(page: PaginatedFindings) -> list[UUID]:
    return [item.id for item in page.items]


async def _create_project(session: AsyncSession, name: str) -> UUID:
    project = Project(
        id=uuid4(),
        name=name,
        targets=["example.test"],
        authorized_confirmed=True,
    )
    session.add(project)
    await session.flush()
    return project.id


async def _create_scope(session: AsyncSession, project_id: UUID, name: str) -> _Scope:
    task = ScanTask(
        id=uuid4(),
        project_id=project_id,
        name=name,
        targets=["example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
        status=TaskStatus.RUNNING,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        id=uuid4(),
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=["example.test"],
        status=TaskStatus.RUNNING,
        started_at=BASE_TIME,
        checkpoint_data={},
    )
    session.add(step)
    await session.flush()
    return _Scope(project_id=project_id, task_id=task.id, step_id=step.id)


def _dedup_key(task_id: UUID, finding_id: UUID) -> str:
    return hashlib.sha256(f"{task_id}:{finding_id}".encode()).hexdigest()


def _add_finding(
    session: AsyncSession,
    scope: _Scope,
    *,
    finding_id: UUID | None = None,
    target: str = "example.test",
    title: str | None = None,
    tool_name: ToolName = ToolName.NMAP,
    finding_type: FindingType = FindingType.PORT,
    severity: Severity = Severity.INFO,
    port: int | None = None,
    protocol: str | None = None,
    url: str | None = None,
    status_code: int | None = None,
    details: dict[str, Any] | None = None,
    raw_line: str | None = None,
    discovered_at: datetime = BASE_TIME,
) -> UUID:
    identity = finding_id if finding_id is not None else uuid4()
    session.add(
        Finding(
            id=identity,
            task_id=scope.task_id,
            step_id=scope.step_id,
            project_id=scope.project_id,
            tool_name=tool_name,
            finding_type=finding_type,
            target=target,
            title=target if title is None else title,
            severity=severity,
            port=port,
            protocol=protocol,
            url=url,
            status_code=status_code,
            details={} if details is None else details,
            raw_line=f"raw line for {target}" if raw_line is None else raw_line,
            dedup_key=_dedup_key(scope.task_id, identity),
            discovered_at=discovered_at,
        )
    )
    return identity


async def _snapshot_domain_tables(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with session_factory() as session:
        for table in ("projects", "scan_templates", "scan_tasks", "task_steps", "findings"):
            rows = (await session.execute(text(f"SELECT * FROM {table} ORDER BY id"))).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


async def _get_page(
    harness: _Harness,
    task_id: UUID,
    params: dict[str, str] | None = None,
) -> tuple[httpx.Response, PaginatedFindings, FindingFilterParams]:
    response = await harness.client.get(_path(task_id), params=params)
    assert response.status_code == 200
    record = harness.template_harness.record
    assert isinstance(record.findings_page, PaginatedFindings)
    assert isinstance(record.filters, FindingFilterParams)
    return response, record.findings_page, record.filters


def test_router_and_openapi_expose_standalone_get_findings_partial(harness: _Harness) -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert len(api_routes) == 1
    route = api_routes[0]
    assert route.path == PARTIAL_PATH
    assert route.methods == {"GET"}

    schema = harness.app.openapi()
    paths = cast("dict[str, dict[str, Any]]", schema["paths"])
    assert set(paths) == {PARTIAL_PATH}
    parameters = cast("list[dict[str, Any]]", paths[PARTIAL_PATH]["get"]["parameters"])
    by_name = {parameter["name"]: parameter for parameter in parameters}
    assert set(by_name) == {"task_id", "tool", "severity", "q", "page", "page_size"}
    assert by_name["task_id"]["in"] == "path"
    for name in ("tool", "severity", "q", "page", "page_size"):
        assert by_name[name]["in"] == "query"


async def test_task_scope_and_flattened_typed_context(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with guarded_factory() as session:
        first_project = await _create_project(session, "Primary project")
        task_a = await _create_scope(session, first_project, "Task A")
        task_b = await _create_scope(session, first_project, "Task B")
        second_project = await _create_project(session, "Other project")
        task_c = await _create_scope(session, second_project, "Task C")
        older = _add_finding(
            session,
            task_a,
            target="older.example.test",
            title="Older task finding",
            discovered_at=BASE_TIME,
        )
        newest = _add_finding(
            session,
            task_a,
            target="newest.example.test",
            title="Newest task finding",
            tool_name=ToolName.NUCLEI,
            finding_type=FindingType.VULNERABILITY,
            severity=Severity.CRITICAL,
            port=443,
            protocol="tcp",
            url="https://newest.example.test/",
            status_code=200,
            details={"nested": {"rules": ["a"]}},
            raw_line="rich raw line",
            discovered_at=BASE_TIME + timedelta(hours=1),
        )
        task_b_finding = _add_finding(
            session, task_b, target="task-b.example.test", title="Task B finding"
        )
        task_c_finding = _add_finding(
            session, task_c, target="task-c.example.test", title="Task C finding"
        )
        await session.commit()

    response = await harness.client.get(_path(task_a.task_id))
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    record = harness.template_harness.record
    assert record.template_names == [TEMPLATE_NAME]
    assert record.task_id == task_a.task_id
    assert isinstance(record.task_id, UUID)
    assert isinstance(record.findings_page, PaginatedFindings)
    assert isinstance(record.filters, FindingFilterParams)
    assert record.filters == FindingFilterParams()
    assert isinstance(record.request, Request)
    request = cast(Request, record.request)
    assert request.url.path == _path(task_a.task_id)

    page = record.findings_page
    assert _ids(page) == [newest, older]
    assert (page.total, page.pages, page.page, page.page_size) == (
        2,
        1,
        1,
        DEFAULT_PAGE_SIZE,
    )
    assert all(isinstance(item, FindingRead) for item in page.items)
    rich = page.items[0]
    assert rich.title == "Newest task finding"
    assert isinstance(rich.discovered_at, datetime)
    assert rich.discovered_at == BASE_TIME + timedelta(hours=1)
    assert rich.severity is Severity.CRITICAL
    assert rich.tool_name is ToolName.NUCLEI
    assert rich.finding_type is FindingType.VULNERABILITY
    assert rich.details == {"nested": {"rules": ["a"]}}

    rendered = response.text
    assert f'data-task-id="{task_a.task_id}"' in rendered
    assert response.text.index(f'data-id="{newest}"') < response.text.index(f'data-id="{older}"')
    assert "Newest task finding" in rendered
    assert "Older task finding" in rendered
    for excluded in (task_b_finding, task_c_finding):
        assert str(excluded) not in rendered
    assert "Task B finding" not in rendered
    assert "Task C finding" not in rendered


async def test_partial_matches_initial_task_page_for_executed_findings(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    title = "Stored result 100%_verified"
    async with guarded_factory.begin() as session:
        project = await _create_project(session, "Task detail project")
        task = await _create_scope(session, project, "Reported task")
        other_project = await _create_project(session, "Other project")
        neighbor = await _create_scope(session, project, "Other task")
        pgid_only = TaskStep(
            id=uuid4(),
            task_id=task.task_id,
            tool_name=ToolName.NMAP,
            step_order=1,
            input_targets=["example.test"],
            status=TaskStatus.FAILED,
            pgid=120,
        )
        never_launched = TaskStep(
            id=uuid4(),
            task_id=task.task_id,
            tool_name=ToolName.NMAP,
            step_order=2,
            input_targets=["example.test"],
            status=TaskStatus.FAILED,
            pid=0,
            pgid=-1,
            finished_at=BASE_TIME,
            checkpoint_data={"attempted": True},
        )
        session.add_all([pgid_only, never_launched])
        await session.flush()
        first_id = _add_finding(
            session,
            replace(task, step_id=pgid_only.id),
            finding_id=UUID(int=2),
            title=title,
            severity=Severity.HIGH,
        )
        second_id = _add_finding(
            session, task, finding_id=UUID(int=1), title=title, severity=Severity.HIGH
        )
        unfiltered_only = _add_finding(session, task, title="Other stored result")
        excluded_ids = [
            _add_finding(session, scope, title=title, severity=Severity.HIGH)
            for scope in (
                replace(task, step_id=never_launched.id),
                replace(task, project_id=other_project),
                replace(task, step_id=neighbor.step_id),
                replace(task, task_id=neighbor.task_id),
            )
        ]

    initial_unfiltered = await read_task_detail(guarded_factory, task.task_id)
    assert initial_unfiltered is not None
    _, refreshed_unfiltered, _ = await _get_page(harness, task.task_id)
    assert refreshed_unfiltered == initial_unfiltered.findings_page
    assert set(_ids(refreshed_unfiltered)) == {first_id, second_id, unfiltered_only}

    for number, expected in enumerate(([first_id], [second_id], []), start=1):
        params = {
            "tool": ToolName.NMAP.value,
            "severity": Severity.HIGH.value,
            "q": "100%_VERIFIED",
            "page_size": "1",
            "page": str(number),
        }
        initial = await read_task_detail(
            guarded_factory, task.task_id, FindingFilterParams.model_validate(params)
        )
        assert initial is not None
        response, refreshed, _ = await _get_page(harness, task.task_id, params)
        assert refreshed == initial.findings_page
        assert _ids(refreshed) == expected
        assert (refreshed.total, refreshed.pages, refreshed.page_size, refreshed.page) == (
            2,
            2,
            1,
            number,
        )
        assert all(str(excluded) not in response.text for excluded in excluded_ids)
        assert initial.analytics.total_findings == initial.task.findings_count == 3


async def test_filters_normalize_blanks_and_combine(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Filters project")
        scope = await _create_scope(session, project_id, "Filters task")
        other_scope = await _create_scope(session, project_id, "Other task")
        f1 = _add_finding(
            session,
            scope,
            target="10.0.0.10",
            title="Database exposed",
            tool_name=ToolName.NMAP,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=6),
        )
        f2 = _add_finding(
            session,
            scope,
            target="10.0.0.11",
            title="SSH service",
            tool_name=ToolName.NMAP,
            severity=Severity.MEDIUM,
            discovered_at=BASE_TIME + timedelta(seconds=5),
        )
        f3 = _add_finding(
            session,
            scope,
            target="https://admin.example.test",
            title="Web admin panel",
            tool_name=ToolName.NMAP,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=4),
        )
        f4 = _add_finding(
            session,
            scope,
            target="https://shop.example.test/login",
            title="SQL injection",
            tool_name=ToolName.NUCLEI,
            finding_type=FindingType.VULNERABILITY,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=3),
        )
        f5 = _add_finding(
            session,
            scope,
            target="https://shop.example.test",
            title="Missing header",
            tool_name=ToolName.NUCLEI,
            severity=Severity.LOW,
            discovered_at=BASE_TIME + timedelta(seconds=2),
        )
        f6 = _add_finding(
            session,
            scope,
            target="https://shop.example.test/backup.zip",
            title="Interesting backup",
            tool_name=ToolName.DIRSEARCH,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=1),
        )
        _add_finding(
            session,
            scope,
            target="dev.example.test",
            title="Subdomain discovered",
            tool_name=ToolName.SUBFINDER,
            finding_type=FindingType.SUBDOMAIN,
            severity=Severity.INFO,
            discovered_at=BASE_TIME,
        )
        _add_finding(
            session,
            other_scope,
            target="https://shop.example.test/other",
            title="SQL injection duplicate",
            tool_name=ToolName.NMAP,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=7),
        )
        await session.commit()

    _, nmap_page, nmap_filters = await _get_page(harness, scope.task_id, {"tool": "nmap"})
    assert _ids(nmap_page) == [f1, f2, f3]
    assert nmap_filters.tool is ToolName.NMAP
    assert nmap_filters.severity is None
    assert nmap_filters.q is None

    _, high_page, high_filters = await _get_page(harness, scope.task_id, {"severity": "high"})
    assert _ids(high_page) == [f1, f3, f4, f6]
    assert high_filters.severity is Severity.HIGH
    assert high_filters.tool is None

    _, query_page, query_filters = await _get_page(harness, scope.task_id, {"q": "SHOP"})
    assert _ids(query_page) == [f4, f5, f6]
    assert query_filters.q == "SHOP"
    assert query_filters.tool is None
    assert query_filters.severity is None

    _, combined_page, combined_filters = await _get_page(
        harness,
        scope.task_id,
        {"tool": "nuclei", "severity": "high", "q": "sql"},
    )
    assert _ids(combined_page) == [f4]
    assert combined_filters == FindingFilterParams(
        tool=ToolName.NUCLEI,
        severity=Severity.HIGH,
        q="sql",
    )

    empty_response, empty_page, empty_filters = await _get_page(
        harness, scope.task_id, {"q": "does-not-exist"}
    )
    assert empty_filters.q == "does-not-exist"
    assert empty_page.items == []
    assert (empty_page.total, empty_page.pages, empty_page.page) == (0, 0, 1)
    assert 'data-total="0"' in empty_response.text
    assert 'data-pages="0"' in empty_response.text

    blank_response, all_page, blank_filters = await _get_page(
        harness,
        scope.task_id,
        {"tool": "", "severity": "", "q": "", "page": "1"},
    )
    assert blank_filters == FindingFilterParams()
    assert all_page.total == 7
    assert all_page.page == 1
    assert 'data-q=""' in blank_response.text

    _, whitespace_page, whitespace_filters = await _get_page(
        harness,
        scope.task_id,
        {"tool": "  ", "severity": "\t", "q": "   "},
    )
    assert whitespace_filters == FindingFilterParams()
    assert whitespace_page.total == 7


async def test_invalid_uuid_query_and_bounds_return_422_without_rendering_or_sql(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
    test_engine: AsyncEngine,
) -> None:
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Validation project")
        scope = await _create_scope(session, project_id, "Validation task")
        await session.commit()

    invalid_requests: list[tuple[str, dict[str, str] | None]] = [
        (_path("not-a-uuid"), None),
        (_path("00000000-0000-0000-0000-00000000000g"), None),
        (_path(scope.task_id), {"tool": "bogus"}),
        (_path(scope.task_id), {"severity": "urgent"}),
        (_path(scope.task_id), {"severity": "HIGH"}),
        (_path(scope.task_id), {"page": "0"}),
        (_path(scope.task_id), {"page": "abc"}),
        (_path(scope.task_id), {"page_size": "0"}),
        (_path(scope.task_id), {"page_size": str(MAX_PAGE_SIZE + 1)}),
        (_path(scope.task_id), {"page_size": ""}),
    ]
    rendered_before = list(harness.template_harness.record.template_names)
    for path, params in invalid_requests:
        with _capture_sql(test_engine) as statements:
            response = await harness.client.get(path, params=params)
        assert response.status_code == 422
        payload = cast("dict[str, Any]", response.json())
        assert "detail" in payload
        assert statements == []
    assert harness.template_harness.record.template_names == rendered_before
    assert harness.template_harness.record.task_id is None


async def test_pagination_is_deterministic_bounded_and_out_of_range_is_empty(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    ids = [UUID(int=value) for value in range(1, 6)]
    timestamps = {
        ids[0]: BASE_TIME,
        ids[1]: BASE_TIME + timedelta(seconds=1),
        ids[2]: BASE_TIME + timedelta(seconds=2),
        ids[3]: BASE_TIME + timedelta(seconds=2),
        ids[4]: BASE_TIME,
    }
    expected_order = [ids[3], ids[2], ids[1], ids[4], ids[0]]
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Paging project")
        scope = await _create_scope(session, project_id, "Paging task")
        for index, finding_id in enumerate(ids):
            _add_finding(
                session,
                scope,
                finding_id=finding_id,
                target=f"paging-{index}.example.test",
                severity=Severity.HIGH if finding_id in {ids[0], ids[1], ids[2]} else Severity.LOW,
                discovered_at=timestamps[finding_id],
            )
        await session.commit()

    page_one_response, page_one, filters = await _get_page(
        harness, scope.task_id, {"page": "1", "page_size": "2"}
    )
    assert (page_one.total, page_one.pages, page_one.page, page_one.page_size) == (5, 3, 1, 2)
    assert filters.page == 1
    assert filters.page_size == 2
    assert filters.tool is None
    assert _ids(page_one) == expected_order[:2]

    repeated_response, repeated_page, _ = await _get_page(
        harness, scope.task_id, {"page": "1", "page_size": "2"}
    )
    assert repeated_page == page_one
    assert repeated_response.text == page_one_response.text

    _, page_two, _ = await _get_page(harness, scope.task_id, {"page": "2", "page_size": "2"})
    assert (page_two.total, page_two.pages, page_two.page) == (5, 3, 2)
    assert _ids(page_two) == expected_order[2:4]

    _, page_three, _ = await _get_page(harness, scope.task_id, {"page": "3", "page_size": "2"})
    assert (page_three.total, page_three.pages, page_three.page) == (5, 3, 3)
    assert _ids(page_three) == expected_order[4:]

    out_of_range_response, page_four, _ = await _get_page(
        harness, scope.task_id, {"page": "4", "page_size": "2"}
    )
    assert page_four.items == []
    assert (page_four.total, page_four.pages, page_four.page) == (5, 3, 4)
    assert 'data-page="4"' in out_of_range_response.text

    huge_page_param = str(10**30)
    _, huge_page, _ = await _get_page(
        harness, scope.task_id, {"page": huge_page_param, "page_size": "2"}
    )
    assert huge_page.items == []
    assert (huge_page.total, huge_page.pages, huge_page.page) == (5, 3, 10**30)

    filtered_one_response, filtered_one, _ = await _get_page(
        harness,
        scope.task_id,
        {"severity": "high", "page": "1", "page_size": "2"},
    )
    assert filtered_one.total == 3
    assert filtered_one.pages == 2
    assert _ids(filtered_one) == [ids[2], ids[1]]
    assert 'data-severity="high"' in filtered_one_response.text

    _, filtered_two, _ = await _get_page(
        harness,
        scope.task_id,
        {"severity": "high", "page": "2", "page_size": "2"},
    )
    assert filtered_two.total == 3
    assert filtered_two.pages == 2
    assert _ids(filtered_two) == [ids[0]]

    _, default_page, default_filters = await _get_page(harness, scope.task_id)
    assert default_filters.page_size == DEFAULT_PAGE_SIZE
    assert default_page.page_size == DEFAULT_PAGE_SIZE
    assert _ids(default_page) == expected_order

    _, max_page, max_filters = await _get_page(
        harness, scope.task_id, {"page_size": str(MAX_PAGE_SIZE)}
    )
    assert max_filters.page_size == MAX_PAGE_SIZE
    assert max_page.page_size == MAX_PAGE_SIZE
    assert _ids(max_page) == expected_order


async def test_new_insert_appears_on_refreshed_page_one(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Insert project")
        scope = await _create_scope(session, project_id, "Insert task")
        old_ids = [
            _add_finding(
                session,
                scope,
                target=f"old-{index}.example.test",
                discovered_at=BASE_TIME + timedelta(minutes=index),
            )
            for index in range(5)
        ]
        await session.commit()

    _, first_page, _ = await _get_page(harness, scope.task_id, {"page": "1", "page_size": "2"})
    assert _ids(first_page) == [old_ids[4], old_ids[3]]
    assert (first_page.total, first_page.pages) == (5, 3)

    async with guarded_factory() as session:
        newest = _add_finding(
            session,
            scope,
            target="newest.example.test",
            discovered_at=BASE_TIME + timedelta(minutes=10),
        )
        await session.commit()

    response, refreshed, _ = await _get_page(
        harness, scope.task_id, {"page": "1", "page_size": "2"}
    )
    assert _ids(refreshed) == [newest, old_ids[4]]
    assert (refreshed.total, refreshed.pages) == (6, 3)
    assert response.text.index(f'data-id="{newest}"') < response.text.index(
        f'data-id="{old_ids[4]}"'
    )


async def test_missing_task_returns_404_before_findings_queries(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
    test_engine: AsyncEngine,
) -> None:
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Existing project")
        scope = await _create_scope(session, project_id, "Existing task")
        _add_finding(session, scope, target="existing.example.test")
        await session.commit()

    before = await _snapshot_domain_tables(guarded_factory)
    for missing_id in (uuid4(), project_id, scope.step_id):
        with _capture_sql(test_engine) as statements:
            response = await harness.client.get(_path(missing_id))
        assert response.status_code == 404
        assert response.json() == {"detail": "Task not found"}
        assert response.headers["content-type"] == "application/json"
        assert statements[0] == SET_TRANSACTION_SQL
        assert any("FROM scan_tasks" in statement for statement in statements)
        assert not any("findings" in statement.lower() for statement in statements)
        _assert_select_only(statements)
    assert harness.template_harness.record.template_names == []
    assert harness.template_harness.record.task_id is None
    assert await _snapshot_domain_tables(guarded_factory) == before


async def test_single_read_only_repeatable_read_transaction_released_before_render(
    guarded_factory: async_sessionmaker[AsyncSession],
    template_harness: _TemplateHarness,
    test_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with guarded_factory() as session:
        database = await session.scalar(text("SELECT current_database()"))
        assert database == "recon_test"

    engine = create_async_engine(test_engine.url, pool_size=1, max_overflow=0)
    pooled_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with engine.connect() as connection:
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
        async with pooled_factory() as session:
            project_id = await _create_project(session, "Transaction project")
            scope = await _create_scope(session, project_id, "Transaction task")
            _add_finding(
                session,
                scope,
                target="transaction.example.test",
                title="Stored in transaction",
                severity=Severity.HIGH,
            )
            await session.commit()
        assert _checked_out_connections(engine) == 0

        observed_settings: list[tuple[str, str]] = []

        async def wrapped_query_findings_page(
            session: AsyncSession,
            filters: FindingFilterParams | None = None,
            *,
            scope: ColumnElement[bool] | None = None,
        ) -> PaginatedFindings:
            isolation = str(
                await session.scalar(
                    text("SELECT current_setting('transaction_isolation')").execution_options(
                        autoflush=False
                    )
                )
            )
            read_only = str(
                await session.scalar(
                    text("SELECT current_setting('transaction_read_only')").execution_options(
                        autoflush=False
                    )
                )
            )
            observed_settings.append((isolation, read_only))
            return await query_findings_page(session, filters, scope=scope)

        monkeypatch.setattr(
            reporting_partials,
            "query_findings_page",
            wrapped_query_findings_page,
        )

        sessions: list[AsyncSession] = []
        render_state: dict[str, object] = {}

        def on_render() -> None:
            active_session = sessions[-1]
            render_state["in_transaction"] = active_session.in_transaction()
            render_state["checkedout"] = _checked_out_connections(engine)

        template_harness.record.render_hook = on_render
        async with _asgi_client(
            pooled_factory,
            template_harness.templates,
            sessions=sessions,
        ) as client:
            with _capture_sql(engine) as statements:
                response = await client.get(_path(scope.task_id))
            assert response.status_code == 200
            assert "Stored in transaction" in response.text
            assert observed_settings == [("repeatable read", "on")]
            assert statements.count(SET_TRANSACTION_SQL) == 1
            assert statements[0] == SET_TRANSACTION_SQL
            task_index = next(
                index
                for index, statement in enumerate(statements)
                if "FROM scan_tasks" in statement
            )
            count_index = next(
                index
                for index, statement in enumerate(statements)
                if "count(findings.id)" in statement
            )
            items_index = next(
                index
                for index, statement in enumerate(statements)
                if "FROM findings" in statement and "count(findings.id)" not in statement
            )
            assert 0 < task_index < count_index < items_index
            _assert_select_only(statements)
            assert render_state == {"in_transaction": False, "checkedout": 0}
            assert _checked_out_connections(engine) == 0

            observed_settings.clear()
            with _capture_sql(engine) as missing_statements:
                missing = await client.get(_path(uuid4()))
            assert missing.status_code == 404
            assert observed_settings == []
            assert not any("findings" in statement.lower() for statement in missing_statements)
            assert _checked_out_connections(engine) == 0
    finally:
        await engine.dispose()


async def test_pending_orm_state_is_not_flushed_and_requests_write_nothing(
    guarded_factory: async_sessionmaker[AsyncSession],
    template_harness: _TemplateHarness,
    test_engine: AsyncEngine,
) -> None:
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Read-only project")
        scope = await _create_scope(session, project_id, "Read-only task")
        stored_id = _add_finding(
            session,
            scope,
            target="stored.example.test",
            title="Stored original",
        )
        await session.commit()

    before = await _snapshot_domain_tables(guarded_factory)

    async def add_pending_rows(session: AsyncSession) -> None:
        pending_project = Project(
            id=uuid4(),
            name="Pending project",
            targets=["pending.example.test"],
            authorized_confirmed=True,
        )
        pending_id = uuid4()
        pending_finding = Finding(
            id=pending_id,
            task_id=scope.task_id,
            step_id=scope.step_id,
            project_id=scope.project_id,
            tool_name=ToolName.NMAP,
            finding_type=FindingType.PORT,
            target="pending.example.test",
            title="Unflushed pending finding",
            severity=Severity.HIGH,
            details={},
            raw_line="pending raw line",
            dedup_key=_dedup_key(scope.task_id, pending_id),
            discovered_at=BASE_TIME + timedelta(hours=2),
        )
        session.add_all([pending_project, pending_finding])

    async with _asgi_client(
        guarded_factory,
        template_harness.templates,
        prepare_session=add_pending_rows,
    ) as client:
        with _capture_sql(test_engine) as statements:
            response = await client.get(_path(scope.task_id))
        assert response.status_code == 200
        assert "Stored original" in response.text
        assert "Unflushed pending finding" not in response.text
        assert statements[0] == SET_TRANSACTION_SQL
        _assert_select_only(statements)
        record = template_harness.record
        page = cast(PaginatedFindings, record.findings_page)
        assert _ids(page) == [stored_id]

        with _capture_sql(test_engine) as missing_statements:
            missing = await client.get(_path(uuid4()))
        assert missing.status_code == 404
        assert missing.json() == {"detail": "Task not found"}
        _assert_select_only(missing_statements)
        assert not any("findings" in statement.lower() for statement in missing_statements)

        with _capture_sql(test_engine) as invalid_statements:
            invalid = await client.get(_path(scope.task_id), params={"severity": "bad"})
        assert invalid.status_code == 422
        assert invalid_statements == []

    assert await _snapshot_domain_tables(guarded_factory) == before


async def test_uncommitted_pending_task_returns_404_from_persisted_data(
    guarded_factory: async_sessionmaker[AsyncSession],
    template_harness: _TemplateHarness,
    test_engine: AsyncEngine,
) -> None:
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Pending task project")
        await session.commit()

    pending_task_id = uuid4()
    before = await _snapshot_domain_tables(guarded_factory)

    async def add_pending_task(session: AsyncSession) -> None:
        session.add(
            ScanTask(
                id=pending_task_id,
                project_id=project_id,
                name="Uncommitted pending task",
                targets=["pending.example.test"],
                execution_mode=ExecutionMode.SEQUENTIAL,
                chain_discovered_assets=False,
                resolved_config={},
                status=TaskStatus.PENDING,
            )
        )

    async with _asgi_client(
        guarded_factory,
        template_harness.templates,
        prepare_session=add_pending_task,
    ) as client:
        with _capture_sql(test_engine) as statements:
            response = await client.get(_path(pending_task_id))
        assert response.status_code == 404
        assert response.json() == {"detail": "Task not found"}
        assert statements[0] == SET_TRANSACTION_SQL
        assert not any("findings" in statement.lower() for statement in statements)
        _assert_select_only(statements)

    assert template_harness.record.template_names == []
    assert await _snapshot_domain_tables(guarded_factory) == before


async def test_escaping_renders_untrusted_fields_and_query_as_text(
    harness: _Harness,
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    malicious_title = '<script>alert("title")</script>'
    malicious_target = '"><img src=x onerror=alert(1)>'
    malicious_url = "javascript:alert('url')"
    malicious_raw = "<svg/onload=alert(2)>"
    malicious_details = {"payload": "<b>details</b>"}
    async with guarded_factory() as session:
        project_id = await _create_project(session, "Escaping project")
        scope = await _create_scope(session, project_id, "Escaping task")
        _add_finding(
            session,
            scope,
            target=malicious_target,
            title=malicious_title,
            url=malicious_url,
            details=malicious_details,
            raw_line=malicious_raw,
            severity=Severity.CRITICAL,
        )
        await session.commit()

    response = await harness.client.get(_path(scope.task_id))
    assert response.status_code == 200
    rendered = response.text
    assert malicious_title not in rendered
    assert malicious_target not in rendered
    assert malicious_raw not in rendered
    assert "<script>" not in rendered
    assert "<img" not in rendered
    assert "<svg" not in rendered
    assert "<a " not in rendered
    assert "href=" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
    assert "&lt;svg/onload=alert(2)&gt;" in rendered
    assert "javascript:alert(&#39;url&#39;)" in rendered

    record = harness.template_harness.record
    page = cast(PaginatedFindings, record.findings_page)
    assert page.items[0].title == malicious_title
    assert page.items[0].target == malicious_target
    assert page.items[0].url == malicious_url
    assert page.items[0].raw_line == malicious_raw
    assert page.items[0].details == malicious_details

    query_markup = "<b>sql</b>"
    filtered = await harness.client.get(_path(scope.task_id), params={"q": query_markup})
    assert filtered.status_code == 200
    assert isinstance(record.filters, FindingFilterParams)
    assert record.filters.q == query_markup
    assert query_markup not in filtered.text
    assert "&lt;b&gt;sql&lt;/b&gt;" in filtered.text


def test_default_templates_root_uses_app_templates_with_autoescape() -> None:
    templates = get_templates()
    loader = templates.env.loader
    assert isinstance(loader, FileSystemLoader)
    assert [Path(path).resolve() for path in loader.searchpath] == [TEMPLATES_DIR.resolve()]
    assert TEMPLATES_DIR.resolve() == (PROJECT_ROOT / "app" / "templates").resolve()
    autoescape = templates.env.autoescape
    assert callable(autoescape)
    assert autoescape(TEMPLATE_NAME) is True
    assert autoescape("pages/dashboard.html") is True
    assert (TEMPLATES_DIR / TEMPLATE_NAME).is_file()
    assert (PROJECT_ROOT / "app" / "static").is_dir()
    loaded = templates.env.get_template(TEMPLATE_NAME)
    assert loaded.name == TEMPLATE_NAME
    with pytest.raises(TemplateNotFound):
        templates.env.get_template("pages/__missing__.html")
