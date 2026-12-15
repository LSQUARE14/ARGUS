"""ASGI integration checks for the terminal-only export reporting routes."""

from __future__ import annotations

import csv
import hashlib
import io
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from starlette.requests import ClientDisconnect
from starlette.types import Message, Scope

from app.analytics.exporter import (
    CSV_COLUMNS,
    TERMINAL_EXPORT_STATUSES,
    ExportDownload,
    ExportFormat,
    ExportScope,
    ExportService,
    ExportStreamingResponse,
)
from app.main import create_app
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_exports import (
    export_project,
    export_task,
    get_export_service,
    router,
)
from app.schemas.finding import FindingRead

TASK_PATH = "/api/tasks/{task_id}/export"
PROJECT_PATH = "/api/projects/{project_id}/export"
BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


@dataclass
class _Harness:
    app: FastAPI
    client: httpx.AsyncClient
    prepared: list[tuple[ExportScope, UUID, ExportFormat]]
    downloads: list[ExportDownload]


class _SpyExportService(ExportService):
    """Record route calls and retain prepared downloads for lifecycle checks."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        prepared: list[tuple[ExportScope, UUID, ExportFormat]],
        downloads: list[ExportDownload],
    ) -> None:
        super().__init__(session_factory)
        self._prepared = prepared
        self._downloads = downloads

    async def prepare(
        self,
        scope_type: ExportScope | str,
        scope_id: UUID,
        export_format: ExportFormat | str,
    ) -> ExportDownload:
        scope = scope_type if isinstance(scope_type, ExportScope) else ExportScope(scope_type)
        report_format = (
            export_format
            if isinstance(export_format, ExportFormat)
            else ExportFormat(export_format)
        )
        self._prepared.append((scope, scope_id, report_format))
        download = await super().prepare(scope, scope_id, report_format)
        self._downloads.append(download)
        return download


def _task_export_path(task_id: UUID, export_format: str) -> str:
    return f"/api/tasks/{task_id}/export?format={export_format}"


def _project_export_path(project_id: UUID, export_format: str) -> str:
    return f"/api/projects/{project_id}/export?format={export_format}"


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


async def _create_task(
    session: AsyncSession,
    project_id: UUID,
    name: str,
    *,
    status: TaskStatus = TaskStatus.COMPLETED,
    tool_name: ToolName = ToolName.NMAP,
) -> _Scope:
    task = ScanTask(
        id=uuid4(),
        project_id=project_id,
        name=name,
        targets=["example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config={},
        status=status,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        id=uuid4(),
        task_id=task.id,
        tool_name=tool_name,
        step_order=0,
        input_targets=["example.test"],
        status=TaskStatus.PENDING,
        checkpoint_data={},
    )
    session.add(step)
    await session.flush()
    return _Scope(project_id=project_id, task_id=task.id, step_id=step.id)


def _add_finding(
    session: AsyncSession,
    scope: _Scope,
    *,
    finding_id: UUID,
    dedup_label: str,
    target: str = "example.test",
    title: str = "Stored finding",
    finding_type: FindingType = FindingType.PORT,
    tool_name: ToolName = ToolName.NMAP,
    severity: Severity = Severity.INFO,
    port: int | None = 443,
    protocol: str | None = "tcp",
    url: str | None = None,
    status_code: int | None = None,
    details: dict[str, Any] | None = None,
    raw_line: str = "raw line",
    discovered_at: datetime = BASE_TIME,
) -> Finding:
    finding = Finding(
        id=finding_id,
        task_id=scope.task_id,
        step_id=scope.step_id,
        project_id=scope.project_id,
        tool_name=tool_name,
        finding_type=finding_type,
        target=target,
        title=title,
        severity=severity,
        port=port,
        protocol=protocol,
        url=url,
        status_code=status_code,
        details={} if details is None else details,
        raw_line=raw_line,
        dedup_key=hashlib.sha256(dedup_label.encode()).hexdigest(),
        discovered_at=discovered_at,
    )
    session.add(finding)
    return finding


async def _snapshot_rows(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with session_factory() as session:
        for table in ("findings", "task_steps", "scan_tasks", "scan_templates", "projects"):
            rows = (await session.execute(text(f"SELECT * FROM {table} ORDER BY id"))).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


def _csv_rows(raw: bytes) -> list[list[str]]:
    return list(csv.reader(io.StringIO(raw.decode("utf-8"), newline="")))


def _assert_download_headers(
    response: httpx.Response,
    *,
    scope_type: ExportScope,
    scope_id: UUID,
    export_format: ExportFormat,
) -> None:
    expected_content_type = (
        "application/json; charset=utf-8"
        if export_format is ExportFormat.JSON
        else "text/csv; charset=utf-8"
    )
    assert response.headers["content-type"] == expected_content_type
    assert response.headers["content-disposition"] == (
        f'attachment; filename="{scope_type.value}-{scope_id}.{export_format.value}"'
    )


def _assert_empty_export(
    response: httpx.Response,
    *,
    scope_type: ExportScope,
    scope_id: UUID,
    export_format: ExportFormat,
) -> None:
    assert response.status_code == 200
    _assert_download_headers(
        response,
        scope_type=scope_type,
        scope_id=scope_id,
        export_format=export_format,
    )
    if export_format is ExportFormat.JSON:
        assert response.json() == {
            "scope_type": scope_type.value,
            "scope_id": str(scope_id),
            "findings": [],
        }
    else:
        assert _csv_rows(response.content) == [list(CSV_COLUMNS)]


def _checked_out_connections(engine: AsyncEngine) -> int:
    return cast(int, cast(Any, engine.pool).checkedout())


def _http_scope(path: str, query_string: bytes) -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query_string,
        "root_path": "",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }


@pytest.fixture()
async def harness(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[_Harness]:
    async with session_factory() as session:
        database = (await session.execute(text("SELECT current_database()"))).scalar_one()
        assert database == "recon_test"

    prepared: list[tuple[ExportScope, UUID, ExportFormat]] = []
    downloads: list[ExportDownload] = []
    application = create_app()

    def inject_export_service() -> ExportService:
        return _SpyExportService(session_factory, prepared, downloads)

    application.dependency_overrides[get_export_service] = inject_export_service
    transport = httpx.ASGITransport(app=application)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield _Harness(
                app=application,
                client=client,
                prepared=prepared,
                downloads=downloads,
            )
    finally:
        application.dependency_overrides.clear()


def test_router_and_mounted_openapi_expose_two_get_export_routes(harness: _Harness) -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    routes_by_path = {route.path: route for route in api_routes}

    assert len(api_routes) == 2
    assert set(routes_by_path) == {TASK_PATH, PROJECT_PATH}
    assert all(route.methods == {"GET"} for route in api_routes)

    schema = harness.app.openapi()
    paths = cast("dict[str, dict[str, Any]]", schema["paths"])
    components = cast("dict[str, dict[str, Any]]", schema["components"]["schemas"])
    assert {path for path in paths if path.endswith("/export")} == {TASK_PATH, PROJECT_PATH}
    assert all(set(paths[path]) == {"get"} for path in (TASK_PATH, PROJECT_PATH))

    expected_parameters = {
        TASK_PATH: {"task_id", "format"},
        PROJECT_PATH: {"project_id", "format"},
    }
    for path, parameter_names in expected_parameters.items():
        parameters = cast("list[dict[str, Any]]", paths[path]["get"]["parameters"])
        by_name = {parameter["name"]: parameter for parameter in parameters}
        assert set(by_name) == parameter_names
        format_parameter = by_name["format"]
        assert format_parameter["in"] == "query"
        assert format_parameter["required"] is True
        format_schema = cast("dict[str, Any]", format_parameter["schema"])
        referenced_name = cast("str", format_schema["$ref"]).rsplit("/", 1)[-1]
        assert components[referenced_name]["enum"] == ["json", "csv"]


@pytest.mark.parametrize("status", list(TaskStatus))
async def test_task_export_eligibility_matrix(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
    status: TaskStatus,
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, f"Task eligibility {status.value}")
        scope = await _create_task(session, project_id, "Export task", status=status)
        await session.commit()

    eligible = status in TERMINAL_EXPORT_STATUSES
    for export_format in ExportFormat:
        response = await harness.client.get(_task_export_path(scope.task_id, export_format.value))
        if eligible:
            _assert_empty_export(
                response,
                scope_type=ExportScope.TASK,
                scope_id=scope.task_id,
                export_format=export_format,
            )
        else:
            assert response.status_code == 409
            assert "content-disposition" not in response.headers
            payload = cast("dict[str, Any]", response.json())
            assert set(payload) == {"detail"}
            assert status.value in cast("str", payload["detail"])

    assert harness.prepared == [
        (ExportScope.TASK, scope.task_id, export_format) for export_format in ExportFormat
    ]
    if eligible:
        assert len(harness.downloads) == len(ExportFormat)
        assert all(download.closed for download in harness.downloads)
    else:
        assert harness.downloads == []


@pytest.mark.parametrize(
    ("child_statuses", "eligible"),
    [
        ((), True),
        ((TaskStatus.COMPLETED,), True),
        ((TaskStatus.STOPPED, TaskStatus.FAILED), True),
        ((TaskStatus.COMPLETED, TaskStatus.PENDING), False),
        ((TaskStatus.COMPLETED, TaskStatus.RUNNING), False),
        ((TaskStatus.COMPLETED, TaskStatus.PAUSING), False),
        ((TaskStatus.COMPLETED, TaskStatus.PAUSED), False),
        ((TaskStatus.PAUSING, TaskStatus.RUNNING, TaskStatus.PAUSED, TaskStatus.PENDING), False),
    ],
)
async def test_project_export_eligibility_matrix(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
    child_statuses: tuple[TaskStatus, ...],
    eligible: bool,
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Project eligibility")
        for index, status in enumerate(child_statuses):
            await _create_task(session, project_id, f"Child {index}", status=status)
        await session.commit()

    for export_format in ExportFormat:
        response = await harness.client.get(_project_export_path(project_id, export_format.value))
        if eligible:
            _assert_empty_export(
                response,
                scope_type=ExportScope.PROJECT,
                scope_id=project_id,
                export_format=export_format,
            )
        else:
            assert response.status_code == 409
            assert "content-disposition" not in response.headers
            payload = cast("dict[str, Any]", response.json())
            assert set(payload) == {"detail"}
            detail = cast("str", payload["detail"])
            for status in child_statuses:
                if status not in TERMINAL_EXPORT_STATUSES:
                    assert status.value in detail

    assert harness.prepared == [
        (ExportScope.PROJECT, project_id, export_format) for export_format in ExportFormat
    ]
    if eligible:
        assert len(harness.downloads) == len(ExportFormat)
        assert all(download.closed for download in harness.downloads)
    else:
        assert harness.downloads == []


async def test_task_and_project_exports_are_scoped_ordered_and_use_exporter_formats(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Primary project")
        task_one = await _create_task(
            session, project_id, "Primary task", status=TaskStatus.COMPLETED
        )
        task_two = await _create_task(
            session, project_id, "Sibling task", status=TaskStatus.STOPPED
        )
        other_project_id = await _create_project(session, "Other project")
        other_task = await _create_task(
            session, other_project_id, "Other task", status=TaskStatus.FAILED
        )

        oldest = _add_finding(
            session,
            task_one,
            finding_id=UUID(int=5),
            dedup_label="task-one-oldest",
            target="old.example.test",
            title="Oldest endpoint",
            finding_type=FindingType.ENDPOINT,
            severity=Severity.LOW,
            port=None,
            protocol=None,
            url="http://old.example.test/",
            status_code=200,
            raw_line="old raw",
            discovered_at=BASE_TIME,
        )
        tie_low = _add_finding(
            session,
            task_one,
            finding_id=UUID(int=11),
            dedup_label="task-one-tie-low",
            target="11.example.test",
            title="=SUM(1,1)",
            severity=Severity.HIGH,
            port=443,
            raw_line="tie low raw",
            discovered_at=BASE_TIME + timedelta(seconds=10),
        )
        tie_high = _add_finding(
            session,
            task_one,
            finding_id=UUID(int=12),
            dedup_label="task-one-tie-high",
            target="12.example.test",
            title="Tie high",
            severity=Severity.MEDIUM,
            port=8443,
            details={"service": "https", "tls": True},
            raw_line="tie high raw",
            discovered_at=BASE_TIME + timedelta(seconds=10),
        )
        sibling = _add_finding(
            session,
            task_two,
            finding_id=UUID(int=20),
            dedup_label="task-two",
            target="sibling.example.test",
            title="Sibling",
            tool_name=ToolName.NUCLEI,
            finding_type=FindingType.VULNERABILITY,
            severity=Severity.CRITICAL,
            port=443,
            discovered_at=BASE_TIME + timedelta(seconds=20),
        )
        excluded = _add_finding(
            session,
            other_task,
            finding_id=UUID(int=30),
            dedup_label="other-project",
            target="other.example.test",
            title="Other project",
            discovered_at=BASE_TIME + timedelta(seconds=30),
        )
        await session.commit()

    expected_by_id = {
        str(finding.id): FindingRead.model_validate(finding).model_dump(mode="json")
        for finding in (oldest, tie_low, tie_high, sibling, excluded)
    }
    task_order = [str(tie_high.id), str(tie_low.id), str(oldest.id)]
    project_order = [str(sibling.id), *task_order]

    task_json = await harness.client.get(_task_export_path(task_one.task_id, "json"))
    assert task_json.status_code == 200
    _assert_download_headers(
        task_json,
        scope_type=ExportScope.TASK,
        scope_id=task_one.task_id,
        export_format=ExportFormat.JSON,
    )
    report = cast("dict[str, Any]", task_json.json())
    assert set(report) == {"scope_type", "scope_id", "findings"}
    assert report["scope_type"] == "task"
    assert report["scope_id"] == str(task_one.task_id)
    task_findings = cast("list[dict[str, Any]]", report["findings"])
    assert [item["id"] for item in task_findings] == task_order
    assert all(set(item) == set(FindingRead.model_fields) for item in task_findings)
    for item in task_findings:
        assert item == expected_by_id[cast("str", item["id"])]

    task_csv = await harness.client.get(_task_export_path(task_one.task_id, "csv"))
    assert task_csv.status_code == 200
    _assert_download_headers(
        task_csv,
        scope_type=ExportScope.TASK,
        scope_id=task_one.task_id,
        export_format=ExportFormat.CSV,
    )
    assert task_csv.content.endswith(b"\r\n")
    task_rows = _csv_rows(task_csv.content)
    assert task_rows[0] == list(CSV_COLUMNS)
    assert task_csv.content.count(b"\r\n") == len(task_rows)
    assert [row[0] for row in task_rows[1:]] == task_order
    csv_by_id = {row[0]: dict(zip(CSV_COLUMNS, row, strict=True)) for row in task_rows[1:]}
    assert csv_by_id[str(tie_low.id)]["title"] == "'=SUM(1,1)"
    assert csv_by_id[str(tie_high.id)]["details"] == '{"service":"https","tls":true}'
    assert (
        csv_by_id[str(tie_high.id)]["discovered_at"]
        == expected_by_id[str(tie_high.id)]["discovered_at"]
    )

    project_json = await harness.client.get(_project_export_path(project_id, "json"))
    assert project_json.status_code == 200
    _assert_download_headers(
        project_json,
        scope_type=ExportScope.PROJECT,
        scope_id=project_id,
        export_format=ExportFormat.JSON,
    )
    project_report = cast("dict[str, Any]", project_json.json())
    assert set(project_report) == {"scope_type", "scope_id", "findings"}
    assert project_report["scope_type"] == "project"
    assert project_report["scope_id"] == str(project_id)
    project_findings = cast("list[dict[str, Any]]", project_report["findings"])
    assert [item["id"] for item in project_findings] == project_order
    for item in project_findings:
        assert item == expected_by_id[cast("str", item["id"])]

    project_csv = await harness.client.get(_project_export_path(project_id, "csv"))
    assert project_csv.status_code == 200
    _assert_download_headers(
        project_csv,
        scope_type=ExportScope.PROJECT,
        scope_id=project_id,
        export_format=ExportFormat.CSV,
    )
    project_rows = _csv_rows(project_csv.content)
    assert project_rows[0] == list(CSV_COLUMNS)
    assert [row[0] for row in project_rows[1:]] == project_order
    assert str(excluded.id) not in {row[0] for row in project_rows[1:]}

    other_json = await harness.client.get(_project_export_path(other_project_id, "json"))
    assert other_json.status_code == 200
    other_report = cast("dict[str, Any]", other_json.json())
    other_findings = cast("list[dict[str, Any]]", other_report["findings"])
    assert [item["id"] for item in other_findings] == [str(excluded.id)]

    assert harness.prepared == [
        (ExportScope.TASK, task_one.task_id, ExportFormat.JSON),
        (ExportScope.TASK, task_one.task_id, ExportFormat.CSV),
        (ExportScope.PROJECT, project_id, ExportFormat.JSON),
        (ExportScope.PROJECT, project_id, ExportFormat.CSV),
        (ExportScope.PROJECT, other_project_id, ExportFormat.JSON),
    ]
    assert len(harness.downloads) == len(harness.prepared)
    assert all(download.closed for download in harness.downloads)


async def test_unknown_or_mismatched_scope_ids_return_not_found(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Existing project")
        scope = await _create_task(session, project_id, "Existing task")
        await session.commit()

    for missing_task_id in (uuid4(), project_id):
        for export_format in ExportFormat:
            response = await harness.client.get(
                _task_export_path(missing_task_id, export_format.value)
            )
            assert response.status_code == 404
            assert response.json() == {"detail": "Task not found"}
            assert "content-disposition" not in response.headers

    for missing_project_id in (uuid4(), scope.task_id):
        for export_format in ExportFormat:
            response = await harness.client.get(
                _project_export_path(missing_project_id, export_format.value)
            )
            assert response.status_code == 404
            assert response.json() == {"detail": "Project not found"}
            assert "content-disposition" not in response.headers

    assert len(harness.prepared) == 8
    assert harness.downloads == []


async def test_missing_or_invalid_format_and_uuid_return_422(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Validation project")
        scope = await _create_task(session, project_id, "Validation task")
        await session.commit()

    paths = [
        f"/api/tasks/{scope.task_id}/export",
        f"/api/tasks/{scope.task_id}/export?format=",
        f"/api/tasks/{scope.task_id}/export?format=xml",
        f"/api/tasks/{scope.task_id}/export?format=JSON",
        f"/api/tasks/{scope.task_id}/export?format=pdf",
        f"/api/projects/{project_id}/export",
        f"/api/projects/{project_id}/export?format=xml",
        "/api/tasks/not-a-uuid/export?format=json",
        "/api/projects/123/export?format=csv",
        "/api/tasks/00000000-0000-0000-0000-00000000000g/export?format=json",
    ]
    for path in paths:
        response = await harness.client.get(path)
        assert response.status_code == 422
        assert "detail" in cast("dict[str, Any]", response.json())
        assert "content-disposition" not in response.headers

    assert harness.prepared == []
    assert harness.downloads == []


async def test_export_routes_are_read_only_and_reject_other_methods(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Read-only project")
        completed = await _create_task(session, project_id, "Completed task")
        _add_finding(
            session,
            completed,
            finding_id=UUID(int=41),
            dedup_label="read-only-finding",
            title="Read only",
        )
        pending_project_id = await _create_project(session, "Active project")
        pending = await _create_task(
            session, pending_project_id, "Pending task", status=TaskStatus.PENDING
        )
        await session.commit()

    before = await _snapshot_rows(session_factory)

    successful = [
        await harness.client.get(_task_export_path(completed.task_id, "json")),
        await harness.client.get(_task_export_path(completed.task_id, "csv")),
        await harness.client.get(_project_export_path(project_id, "json")),
        await harness.client.get(_project_export_path(project_id, "csv")),
    ]
    assert [response.status_code for response in successful] == [200, 200, 200, 200]

    blocked = [
        await harness.client.get(_task_export_path(pending.task_id, "json")),
        await harness.client.get(_task_export_path(pending.task_id, "csv")),
        await harness.client.get(_project_export_path(pending_project_id, "json")),
        await harness.client.get(_project_export_path(pending_project_id, "csv")),
    ]
    assert [response.status_code for response in blocked] == [409, 409, 409, 409]

    missing = [
        await harness.client.get(_task_export_path(uuid4(), "json")),
        await harness.client.get(_project_export_path(uuid4(), "csv")),
    ]
    assert [response.status_code for response in missing] == [404, 404]

    assert await _snapshot_rows(session_factory) == before
    assert len(harness.downloads) == len(successful)
    assert all(download.closed for download in harness.downloads)

    prepared_before_methods = len(harness.prepared)
    urls = (
        f"/api/tasks/{completed.task_id}/export?format=json",
        f"/api/projects/{project_id}/export?format=csv",
    )
    for url in urls:
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"):
            response = await harness.client.request(method, url)
            assert response.status_code == 405
    assert len(harness.prepared) == prepared_before_methods
    assert len(harness.downloads) == len(successful)


async def test_prepare_runs_before_headers_and_response_uses_download_adapter(
    harness: _Harness,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Adapter project")
        task = await _create_task(session, project_id, "Adapter task")
        _add_finding(
            session,
            task,
            finding_id=UUID(int=51),
            dedup_label="adapter-finding",
        )
        active_project_id = await _create_project(session, "Active adapter project")
        active_task = await _create_task(
            session, active_project_id, "Active adapter task", status=TaskStatus.RUNNING
        )
        await session.commit()

    adapted: list[ExportStreamingResponse] = []
    original_as_response = ExportDownload.as_response

    def tracking_as_response(download: ExportDownload) -> ExportStreamingResponse:
        response = original_as_response(download)
        adapted.append(response)
        return response

    monkeypatch.setattr(ExportDownload, "as_response", tracking_as_response)

    response = await harness.client.get(_task_export_path(task.task_id, "json"))
    assert response.status_code == 200
    assert harness.prepared == [(ExportScope.TASK, task.task_id, ExportFormat.JSON)]
    assert len(harness.downloads) == 1
    download = harness.downloads[0]
    assert len(adapted) == 1
    assert isinstance(adapted[0], ExportStreamingResponse)
    assert adapted[0].download is download
    assert download.scope_type is ExportScope.TASK
    assert download.scope_id == task.task_id
    assert download.export_format is ExportFormat.JSON
    assert download.closed is True

    blocked_response = await harness.client.get(_task_export_path(active_task.task_id, "csv"))
    assert blocked_response.status_code == 409
    assert "content-disposition" not in blocked_response.headers
    assert harness.prepared[-1] == (ExportScope.TASK, active_task.task_id, ExportFormat.CSV)
    assert len(harness.downloads) == 1
    assert len(adapted) == 1
    assert download.closed is True


async def test_route_response_adapter_releases_pooled_connection_on_disconnect(
    session_factory: async_sessionmaker[AsyncSession],
    test_engine: AsyncEngine,
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Disconnect project")
        task = await _create_task(session, project_id, "Disconnect task")
        for index in range(5):
            _add_finding(
                session,
                task,
                finding_id=UUID(int=100 + index),
                dedup_label=f"disconnect-{index}",
                title=f"Finding {index}",
                discovered_at=BASE_TIME + timedelta(seconds=index),
            )
        await session.commit()

    engine = create_async_engine(test_engine.url, pool_size=1, max_overflow=0)
    pooled_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with engine.connect() as connection:
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
        service = ExportService(pooled_factory)
        assert _checked_out_connections(engine) == 0

        response = await export_task(task.task_id, ExportFormat.JSON, service)
        assert isinstance(response, ExportStreamingResponse)
        assert _checked_out_connections(engine) == 1
        body_messages = 0

        async def receive() -> Message:
            raise AssertionError("ASGI 2.4 response must not wait for receive")

        async def send(message: Message) -> None:
            nonlocal body_messages
            if message["type"] != "http.response.body" or not message.get("body"):
                return
            body_messages += 1
            if body_messages >= 2:
                raise OSError("client disconnected after the first finding")

        with pytest.raises(ClientDisconnect):
            await response(
                _http_scope(f"/api/tasks/{task.task_id}/export", b"format=json"),
                receive,
                send,
            )

        download = response.download
        assert download.closed is True
        assert download.items_written == 1
        assert _checked_out_connections(engine) == 0

        follow_up = await export_project(project_id, ExportFormat.CSV, service)
        assert isinstance(follow_up, ExportStreamingResponse)
        assert _checked_out_connections(engine) == 1
        messages: list[Message] = []

        async def collect(message: Message) -> None:
            messages.append(message)

        await follow_up(
            _http_scope(f"/api/projects/{project_id}/export", b"format=csv"),
            receive,
            collect,
        )
        body = b"".join(
            cast("bytes", message.get("body", b""))
            for message in messages
            if message["type"] == "http.response.body"
        )
        assert follow_up.download.closed is True
        assert len(_csv_rows(body)) == 6
        assert _checked_out_connections(engine) == 0
    finally:
        await engine.dispose()
