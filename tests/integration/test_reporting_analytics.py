"""ASGI integration checks for the read-only analytics reporting routes."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, Literal, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import get_db
from app.main import create_app
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_analytics import router
from app.schemas.analytics import AnalyticsSummary, DashboardAnalyticsSummary

DASHBOARD_PATH = "/api/dashboard/analytics"
PROJECT_PATH = "/api/projects/{project_id}/analytics"
TASK_PATH = "/api/tasks/{task_id}/analytics"
BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
LOCAL_OFFSET_TIME = datetime(2026, 12, 15, 1, 0, tzinfo=timezone(timedelta(hours=7)))
EARLIER_TIME = datetime(2026, 12, 13, 3, 0, tzinfo=UTC)
EMPTY_METRICS: dict[str, Any] = {
    "total_findings": 0,
    "unique_findings": 0,
    "counts_by_severity": {},
    "counts_by_tool": {},
    "counts_by_type": {},
    "port_distribution": [],
    "timeline_buckets": [],
}


def _project_path(project_id: UUID) -> str:
    return f"/api/projects/{project_id}/analytics"


def _task_path(task_id: UUID) -> str:
    return f"/api/tasks/{task_id}/analytics"


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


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


async def _create_task_scope(
    session: AsyncSession,
    project_id: UUID,
    name: str,
    *,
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
        status=TaskStatus.PENDING,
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
    dedup_label: str = "a",
    target: str = "example.test",
    finding_type: FindingType = FindingType.PORT,
    tool_name: ToolName = ToolName.NMAP,
    severity: Severity = Severity.INFO,
    port: int | None = None,
    discovered_at: datetime = BASE_TIME,
) -> UUID:
    finding_id = uuid4()
    session.add(
        Finding(
            id=finding_id,
            task_id=scope.task_id,
            step_id=scope.step_id,
            project_id=scope.project_id,
            tool_name=tool_name,
            finding_type=finding_type,
            target=target,
            title=f"Stored {target}",
            severity=severity,
            port=port,
            details={"fixture": True},
            raw_line=f"raw line for {target}",
            dedup_key=hashlib.sha256(dedup_label.encode()).hexdigest(),
            discovered_at=discovered_at,
        )
    )
    return finding_id


def _assert_empty_scope_summary(
    response: httpx.Response, *, scope_type: Literal["task", "project"], scope_id: UUID
) -> None:
    assert response.status_code == 200
    payload = cast("dict[str, Any]", response.json())
    assert set(payload) == {
        "scope_type",
        "scope_id",
        "total_findings",
        "unique_findings",
        "counts_by_severity",
        "counts_by_tool",
        "counts_by_type",
        "port_distribution",
        "timeline_buckets",
    }
    summary = AnalyticsSummary.model_validate(payload)
    assert summary.scope_type == scope_type
    assert summary.scope_id == scope_id
    assert summary.model_dump(exclude={"scope_type", "scope_id"}) == EMPTY_METRICS


async def _snapshot_rows(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with session_factory() as session:
        for table in ("findings", "task_steps", "scan_tasks", "scan_templates", "projects"):
            rows = (await session.execute(text(f"SELECT * FROM {table} ORDER BY id"))).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


@pytest.fixture()
def analytics_app(session_factory: async_sessionmaker[AsyncSession]) -> Iterator[FastAPI]:
    application = FastAPI()
    application.include_router(router)

    async def guarded_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            database = str((await session.execute(text("SELECT current_database()"))).scalar_one())
            assert database == "recon_test"
            yield session

    application.dependency_overrides[get_db] = guarded_get_db
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


@pytest.fixture()
async def analytics_client(analytics_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=analytics_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def test_mounted_analytics_does_not_flush_pending_session_writes(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    application = create_app()
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
        project_id = await _create_project(session, "Reporting scope")
        scope = await _create_task_scope(session, project_id, "Reporting task")
        await session.commit()

        # This incomplete object would fail if a GET flushed it to PostgreSQL.
        pending = Project()
        session.add(pending)

        async def dirty_session() -> AsyncIterator[AsyncSession]:
            yield session

        application.dependency_overrides[get_db] = dirty_session
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            for path in (DASHBOARD_PATH, _project_path(project_id), _task_path(scope.task_id)):
                response = await client.get(path)
                assert response.status_code == 200
                assert response.json()["total_findings"] == 0
                assert pending in session.new


def test_router_and_openapi_expose_only_three_get_analytics_routes(
    analytics_app: FastAPI,
) -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    routes_by_path = {route.path: route for route in api_routes}

    assert len(api_routes) == 3
    assert set(routes_by_path) == {DASHBOARD_PATH, PROJECT_PATH, TASK_PATH}
    assert all(route.methods == {"GET"} for route in api_routes)
    assert routes_by_path[DASHBOARD_PATH].response_model is DashboardAnalyticsSummary
    assert routes_by_path[PROJECT_PATH].response_model is AnalyticsSummary
    assert routes_by_path[TASK_PATH].response_model is AnalyticsSummary

    paths = cast("dict[str, dict[str, Any]]", analytics_app.openapi()["paths"])
    assert set(paths) == {DASHBOARD_PATH, PROJECT_PATH, TASK_PATH}
    assert all(set(methods) == {"get"} for methods in paths.values())


async def test_dashboard_empty_state_is_a_typed_global_summary(
    analytics_client: httpx.AsyncClient,
) -> None:
    response = await analytics_client.get(DASHBOARD_PATH)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    payload = cast("dict[str, Any]", response.json())
    assert set(payload) == {
        "scope_type",
        "total_findings",
        "unique_findings",
        "counts_by_severity",
        "counts_by_tool",
        "counts_by_type",
        "port_distribution",
        "timeline_buckets",
    }
    summary = DashboardAnalyticsSummary.model_validate(payload)
    assert summary.scope_type == "global"
    assert summary.model_dump(exclude={"scope_type"}) == EMPTY_METRICS
    assert "scope_id" not in payload


async def test_existing_project_and_task_scopes_return_meaningful_empty_summaries(
    analytics_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Empty project")
        scope = await _create_task_scope(session, project_id, "Empty task")
        await session.commit()

    project_response = await analytics_client.get(_project_path(project_id))
    task_response = await analytics_client.get(_task_path(scope.task_id))

    _assert_empty_scope_summary(project_response, scope_type="project", scope_id=project_id)
    _assert_empty_scope_summary(task_response, scope_type="task", scope_id=scope.task_id)


async def test_task_analytics_uses_only_findings_for_the_requested_task(
    analytics_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Task scope")
        first_task = await _create_task_scope(session, project_id, "Nmap task")
        second_task = await _create_task_scope(
            session, project_id, "Nuclei task", tool_name=ToolName.NUCLEI
        )
        _add_finding(
            session,
            first_task,
            dedup_label="task-one-port",
            target="10.0.0.1",
            port=443,
            discovered_at=BASE_TIME,
        )
        _add_finding(
            session,
            first_task,
            dedup_label="task-one-vulnerability",
            target="http://example.test/",
            finding_type=FindingType.VULNERABILITY,
            severity=Severity.HIGH,
            port=8443,
            discovered_at=LOCAL_OFFSET_TIME,
        )
        _add_finding(
            session,
            second_task,
            dedup_label="task-two-port",
            target="10.0.0.2",
            tool_name=ToolName.NUCLEI,
            severity=Severity.LOW,
            port=22,
            discovered_at=EARLIER_TIME,
        )
        await session.commit()

    first_response = await analytics_client.get(_task_path(first_task.task_id))
    assert first_response.status_code == 200
    first_payload = cast("dict[str, Any]", first_response.json())
    first_summary = AnalyticsSummary.model_validate(first_payload)
    assert first_summary.scope_type == "task"
    assert first_summary.scope_id == first_task.task_id
    assert first_payload == {
        "scope_type": "task",
        "scope_id": str(first_task.task_id),
        "total_findings": 2,
        "unique_findings": 2,
        "counts_by_severity": {"info": 1, "high": 1},
        "counts_by_tool": {"nmap": 2},
        "counts_by_type": {"port": 1, "vulnerability": 1},
        "port_distribution": [{"port": 443, "count": 1}],
        "timeline_buckets": [
            {"bucket": "2026-12-14T00:00:00+00:00", "count": 1},
            {"bucket": "2026-12-15T00:00:00+00:00", "count": 1},
        ],
    }

    second_response = await analytics_client.get(_task_path(second_task.task_id))
    assert second_response.status_code == 200
    second_payload = cast("dict[str, Any]", second_response.json())
    second_summary = AnalyticsSummary.model_validate(second_payload)
    assert second_summary.scope_type == "task"
    assert second_summary.scope_id == second_task.task_id
    assert second_payload == {
        "scope_type": "task",
        "scope_id": str(second_task.task_id),
        "total_findings": 1,
        "unique_findings": 1,
        "counts_by_severity": {"low": 1},
        "counts_by_tool": {"nuclei": 1},
        "counts_by_type": {"port": 1},
        "port_distribution": [{"port": 22, "count": 1}],
        "timeline_buckets": [{"bucket": "2026-12-13T00:00:00+00:00", "count": 1}],
    }


async def test_project_analytics_is_isolated_deduplicated_and_matches_dashboard(
    analytics_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        first_project = await _create_project(session, "First project")
        first_task = await _create_task_scope(session, first_project, "First task")
        second_task = await _create_task_scope(
            session, first_project, "Second task", tool_name=ToolName.NMAP
        )
        _add_finding(
            session,
            first_task,
            dedup_label="shared-key",
            target="10.0.0.1",
            port=443,
            severity=Severity.INFO,
            discovered_at=BASE_TIME,
        )
        _add_finding(
            session,
            second_task,
            dedup_label="shared-key",
            target="10.0.0.1",
            port=443,
            severity=Severity.LOW,
            discovered_at=EARLIER_TIME,
        )

        second_project = await _create_project(session, "Second project")
        other_task = await _create_task_scope(
            session, second_project, "Other task", tool_name=ToolName.NUCLEI
        )
        subdomain_task = await _create_task_scope(
            session, second_project, "Discovery task", tool_name=ToolName.SUBFINDER
        )
        _add_finding(
            session,
            other_task,
            dedup_label="shared-key",
            target="10.0.0.9",
            tool_name=ToolName.NUCLEI,
            severity=Severity.CRITICAL,
            port=443,
            discovered_at=BASE_TIME,
        )
        _add_finding(
            session,
            subdomain_task,
            dedup_label="unique-subdomain",
            target="api.example.test",
            finding_type=FindingType.SUBDOMAIN,
            tool_name=ToolName.SUBFINDER,
            severity=Severity.LOW,
            discovered_at=EARLIER_TIME,
        )
        await session.commit()

    first_response = await analytics_client.get(_project_path(first_project))
    assert first_response.status_code == 200
    first_payload = cast("dict[str, Any]", first_response.json())
    first_summary = AnalyticsSummary.model_validate(first_payload)
    assert first_summary.scope_type == "project"
    assert first_summary.scope_id == first_project
    assert first_payload == {
        "scope_type": "project",
        "scope_id": str(first_project),
        "total_findings": 2,
        "unique_findings": 1,
        "counts_by_severity": {"info": 1, "low": 1},
        "counts_by_tool": {"nmap": 2},
        "counts_by_type": {"port": 2},
        "port_distribution": [{"port": 443, "count": 2}],
        "timeline_buckets": [
            {"bucket": "2026-12-13T00:00:00+00:00", "count": 1},
            {"bucket": "2026-12-15T00:00:00+00:00", "count": 1},
        ],
    }

    second_response = await analytics_client.get(_project_path(second_project))
    assert second_response.status_code == 200
    second_payload = cast("dict[str, Any]", second_response.json())
    second_summary = AnalyticsSummary.model_validate(second_payload)
    assert second_summary.scope_type == "project"
    assert second_summary.scope_id == second_project
    assert second_payload == {
        "scope_type": "project",
        "scope_id": str(second_project),
        "total_findings": 2,
        "unique_findings": 2,
        "counts_by_severity": {"low": 1, "critical": 1},
        "counts_by_tool": {"nuclei": 1, "subfinder": 1},
        "counts_by_type": {"port": 1, "subdomain": 1},
        "port_distribution": [{"port": 443, "count": 1}],
        "timeline_buckets": [
            {"bucket": "2026-12-13T00:00:00+00:00", "count": 1},
            {"bucket": "2026-12-15T00:00:00+00:00", "count": 1},
        ],
    }

    dashboard_response = await analytics_client.get(DASHBOARD_PATH)
    assert dashboard_response.status_code == 200
    dashboard_payload = cast("dict[str, Any]", dashboard_response.json())
    dashboard = DashboardAnalyticsSummary.model_validate(dashboard_payload)
    assert dashboard.scope_type == "global"
    assert "scope_id" not in dashboard_payload
    assert dashboard_payload == {
        "scope_type": "global",
        "total_findings": 4,
        "unique_findings": 3,
        "counts_by_severity": {"info": 1, "low": 2, "critical": 1},
        "counts_by_tool": {"nmap": 2, "nuclei": 1, "subfinder": 1},
        "counts_by_type": {"port": 3, "subdomain": 1},
        "port_distribution": [{"port": 443, "count": 3}],
        "timeline_buckets": [
            {"bucket": "2026-12-13T00:00:00+00:00", "count": 2},
            {"bucket": "2026-12-15T00:00:00+00:00", "count": 2},
        ],
    }


async def test_unknown_or_mismatched_scope_ids_return_not_found(
    analytics_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Existing project")
        scope = await _create_task_scope(session, project_id, "Existing task")
        _add_finding(session, scope, port=443)
        await session.commit()

    for missing_project in (uuid4(), scope.task_id):
        response = await analytics_client.get(_project_path(missing_project))
        assert response.status_code == 404
        assert response.json() == {"detail": "Project not found"}

    for missing_task in (uuid4(), project_id):
        response = await analytics_client.get(_task_path(missing_task))
        assert response.status_code == 404
        assert response.json() == {"detail": "Task not found"}


@pytest.mark.parametrize(
    "path",
    [
        "/api/projects/not-a-uuid/analytics",
        "/api/tasks/not-a-uuid/analytics",
        "/api/projects/123/analytics",
        "/api/tasks/00000000-0000-0000-0000-00000000000g/analytics",
    ],
)
async def test_invalid_scope_uuid_returns_422(
    analytics_client: httpx.AsyncClient, path: str
) -> None:
    response = await analytics_client.get(path)

    assert response.status_code == 422
    assert "detail" in cast("dict[str, Any]", response.json())


async def test_get_analytics_are_read_only_and_reject_mutating_methods(
    analytics_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        project_id = await _create_project(session, "Read only")
        scope = await _create_task_scope(session, project_id, "Read only task")
        _add_finding(session, scope, port=443)
        await session.commit()

    before = await _snapshot_rows(session_factory)
    urls = (DASHBOARD_PATH, _project_path(project_id), _task_path(scope.task_id))
    responses = [await analytics_client.get(url) for url in urls]
    assert [response.status_code for response in responses] == [200, 200, 200]
    assert await _snapshot_rows(session_factory) == before

    for url in urls:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            response = await analytics_client.request(method, url)
            assert response.status_code == 405
