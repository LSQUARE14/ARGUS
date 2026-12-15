"""Integration checks for the read-only Pending Review subdomain listing."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast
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
from app.pending_review import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    PENDING_REVIEW_STATUS,
    PendingReviewPage,
    router,
)

PENDING_REVIEW_PATH = "/api/projects/{project_id}/pending-review"
BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def _url(project_id: UUID) -> str:
    return f"/api/projects/{project_id}/pending-review"


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


async def _create_scope(session: AsyncSession, name: str) -> _Scope:
    project = Project(
        id=uuid4(),
        name=name,
        targets=["example.test"],
        authorized_confirmed=True,
    )
    session.add(project)
    await session.flush()
    task = ScanTask(
        id=uuid4(),
        project_id=project.id,
        name=f"{name} task",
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
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        input_targets=["example.test"],
        status=TaskStatus.PENDING,
        checkpoint_data={},
    )
    session.add(step)
    await session.flush()
    return _Scope(project_id=project.id, task_id=task.id, step_id=step.id)


def _add_finding(
    session: AsyncSession,
    scope: _Scope,
    *,
    target: str,
    discovered_at: datetime = BASE_TIME,
    finding_type: FindingType = FindingType.SUBDOMAIN,
    tool_name: ToolName = ToolName.SUBFINDER,
    title: str | None = None,
    severity: Severity = Severity.INFO,
    finding_id: UUID | None = None,
    details: dict[str, Any] | None = None,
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
            details={"fixture": True} if details is None else details,
            raw_line=f"raw line for {target}",
            dedup_key=hashlib.sha256(f"{scope.task_id}:{identity}".encode()).hexdigest(),
            discovered_at=discovered_at,
        )
    )
    return identity


async def _get_page(
    client: httpx.AsyncClient,
    project_id: UUID,
    params: dict[str, int] | None = None,
) -> PendingReviewPage:
    response = await client.get(_url(project_id), params=params)
    assert response.status_code == 200, response.text
    return PendingReviewPage.model_validate(response.json())


_TABLE_COLUMNS: dict[str, tuple[str, ...]] = {
    "projects": (
        "id",
        "name",
        "description",
        "targets",
        "authorized_confirmed",
        "created_at",
        "updated_at",
    ),
    "scan_templates": (
        "id",
        "name",
        "is_preset",
        "tool_configs",
        "created_at",
        "updated_at",
    ),
    "scan_tasks": (
        "id",
        "project_id",
        "template_id",
        "name",
        "targets",
        "execution_mode",
        "chain_discovered_assets",
        "resolved_config",
        "status",
        "started_at",
        "paused_at",
        "completed_at",
        "error_message",
        "created_at",
        "updated_at",
    ),
    "task_steps": (
        "id",
        "task_id",
        "tool_name",
        "step_order",
        "input_targets",
        "status",
        "pid",
        "pgid",
        "exit_code",
        "checkpoint_data",
        "started_at",
        "finished_at",
        "error_message",
    ),
    "findings": (
        "id",
        "task_id",
        "step_id",
        "project_id",
        "tool_name",
        "finding_type",
        "target",
        "title",
        "severity",
        "port",
        "status_code",
        "protocol",
        "url",
        "details",
        "raw_line",
        "dedup_key",
        "discovered_at",
    ),
}


async def _snapshot_domain_tables(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with session_factory() as session:
        for table, columns in _TABLE_COLUMNS.items():
            statement = text(f"SELECT {', '.join(columns)} FROM {table} ORDER BY id")
            rows = (await session.execute(statement)).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


@pytest.fixture()
def isolated_app(
    session_factory: async_sessionmaker[AsyncSession],
) -> Iterator[FastAPI]:
    application = create_app()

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
async def isolated_client(isolated_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=isolated_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def test_listing_projects_minimal_subdomain_fields_as_pending_review(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    discovered_at = datetime(2026, 12, 15, 10, 30, 45, tzinfo=UTC)
    finding_id = UUID("11111111-1111-1111-1111-111111111111")
    async with session_factory() as session:
        scope = await _create_scope(session, "Field mapping")
        _add_finding(
            session,
            scope,
            finding_id=finding_id,
            target="api.example.test",
            title="Stored title that is not the display name",
            discovered_at=discovered_at,
            severity=Severity.HIGH,
            details={"source": "fixture-source", "sources": ["a", "b"]},
        )
        await session.commit()

    response = await isolated_client.get(_url(scope.project_id))

    assert response.status_code == 200
    payload = cast("dict[str, Any]", response.json())
    assert set(payload) == {"project_id", "items", "total", "page", "page_size", "pages"}
    assert payload["project_id"] == str(scope.project_id)
    assert payload["total"] == 1
    assert payload["pages"] == 1
    assert payload["page"] == 1
    assert payload["page_size"] == DEFAULT_PAGE_SIZE
    items = payload["items"]
    assert isinstance(items, list)
    assert len(items) == 1
    item = items[0]
    assert isinstance(item, dict)
    assert set(item) == {"source_id", "display_name", "discovered_at", "status"}
    assert item["source_id"] == str(finding_id)
    assert item["display_name"] == "api.example.test"
    assert item["status"] == PENDING_REVIEW_STATUS == "Pending Review"
    for forbidden in ("approval", "approve", "action", "queue", "job"):
        assert forbidden not in response.text.lower()
    assert "Stored title that is not the display name" not in response.text
    assert "raw line for" not in response.text

    page = PendingReviewPage.model_validate(payload)
    assert page.project_id == scope.project_id
    assert page.items[0].source_id == finding_id
    assert page.items[0].display_name == "api.example.test"
    assert page.items[0].discovered_at == discovered_at
    assert page.items[0].status == "Pending Review"


async def test_listing_includes_only_subdomain_findings(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        scope = await _create_scope(session, "Type filter")
        oldest = _add_finding(
            session,
            scope,
            target="one.example.test",
            discovered_at=BASE_TIME,
        )
        newest = _add_finding(
            session,
            scope,
            target="imported.example.test",
            discovered_at=BASE_TIME + timedelta(minutes=1),
            finding_type=FindingType.SUBDOMAIN,
            tool_name=ToolName.NMAP,
        )
        _add_finding(
            session,
            scope,
            target="10.0.0.1",
            discovered_at=BASE_TIME + timedelta(minutes=2),
            finding_type=FindingType.PORT,
            tool_name=ToolName.NMAP,
        )
        _add_finding(
            session,
            scope,
            target="http://example.test/admin",
            discovered_at=BASE_TIME + timedelta(minutes=3),
            finding_type=FindingType.ENDPOINT,
            tool_name=ToolName.DIRSEARCH,
        )
        _add_finding(
            session,
            scope,
            target="http://example.test/",
            discovered_at=BASE_TIME + timedelta(minutes=4),
            finding_type=FindingType.VULNERABILITY,
            tool_name=ToolName.NUCLEI,
        )
        await session.commit()

    response = await isolated_client.get(
        _url(scope.project_id),
        params={"page_size": MAX_PAGE_SIZE},
    )
    assert response.status_code == 200
    page = PendingReviewPage.model_validate(response.json())
    assert page.total == 2
    assert page.pages == 1
    assert [item.source_id for item in page.items] == [newest, oldest]
    assert [item.display_name for item in page.items] == [
        "imported.example.test",
        "one.example.test",
    ]
    assert all(item.status == "Pending Review" for item in page.items)


async def test_listing_is_scoped_to_requested_project(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        first_scope = await _create_scope(session, "First project")
        second_scope = await _create_scope(session, "Second project")
        first_finding = _add_finding(
            session,
            first_scope,
            target="first.example.test",
            discovered_at=BASE_TIME,
        )
        second_finding = _add_finding(
            session,
            second_scope,
            target="second.example.test",
            discovered_at=BASE_TIME + timedelta(hours=1),
        )
        await session.commit()

    first_response = await isolated_client.get(_url(first_scope.project_id))
    second_response = await isolated_client.get(_url(second_scope.project_id))

    assert first_response.status_code == 200
    assert second_response.status_code == 200
    first_page = PendingReviewPage.model_validate(first_response.json())
    second_page = PendingReviewPage.model_validate(second_response.json())
    assert first_page.project_id == first_scope.project_id
    assert [item.source_id for item in first_page.items] == [first_finding]
    assert [item.display_name for item in first_page.items] == ["first.example.test"]
    assert first_page.total == 1
    assert second_page.project_id == second_scope.project_id
    assert [item.source_id for item in second_page.items] == [second_finding]
    assert [item.display_name for item in second_page.items] == ["second.example.test"]
    assert second_page.total == 1


async def test_pagination_orders_newest_first_with_id_tiebreak_and_page_bounds(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    ids = [UUID(int=value) for value in range(1, 6)]
    expected_order = [ids[3], ids[2], ids[1], ids[4], ids[0]]
    expected_targets = [
        "four.example.test",
        "three.example.test",
        "two.example.test",
        "five.example.test",
        "one.example.test",
    ]
    timestamps = {
        ids[0]: BASE_TIME,
        ids[1]: BASE_TIME + timedelta(seconds=1),
        ids[2]: BASE_TIME + timedelta(seconds=2),
        ids[3]: BASE_TIME + timedelta(seconds=2),
        ids[4]: BASE_TIME,
    }
    names = ["one", "two", "three", "four", "five"]
    async with session_factory() as session:
        scope = await _create_scope(session, "Ordering")
        for index, finding_id in enumerate(ids):
            _add_finding(
                session,
                scope,
                finding_id=finding_id,
                target=f"{names[index]}.example.test",
                discovered_at=timestamps[finding_id],
            )
        other_scope = await _create_scope(session, "Other project")
        _add_finding(
            session,
            other_scope,
            target="newer-other.example.test",
            discovered_at=BASE_TIME + timedelta(days=1),
        )
        _add_finding(
            session,
            scope,
            target="10.0.0.7",
            finding_type=FindingType.PORT,
            tool_name=ToolName.NMAP,
            discovered_at=BASE_TIME + timedelta(days=2),
        )
        await session.commit()

    page_one = await _get_page(isolated_client, scope.project_id, {"page": 1, "page_size": 2})
    page_one_repeat = await _get_page(
        isolated_client, scope.project_id, {"page": 1, "page_size": 2}
    )
    page_two = await _get_page(isolated_client, scope.project_id, {"page": 2, "page_size": 2})
    page_three = await _get_page(isolated_client, scope.project_id, {"page": 3, "page_size": 2})
    page_four = await _get_page(isolated_client, scope.project_id, {"page": 4, "page_size": 2})

    assert page_one == page_one_repeat
    assert (page_one.total, page_one.pages, page_one.page, page_one.page_size) == (5, 3, 1, 2)
    assert [item.source_id for item in page_one.items] == expected_order[:2]
    assert [item.display_name for item in page_one.items] == expected_targets[:2]
    assert (page_two.total, page_two.pages, page_two.page) == (5, 3, 2)
    assert [item.source_id for item in page_two.items] == expected_order[2:4]
    assert [item.display_name for item in page_two.items] == expected_targets[2:4]
    assert (page_three.total, page_three.pages, page_three.page) == (5, 3, 3)
    assert [item.source_id for item in page_three.items] == expected_order[4:]
    assert [item.display_name for item in page_three.items] == expected_targets[4:]
    assert page_four.items == []
    assert (page_four.total, page_four.pages, page_four.page) == (5, 3, 4)

    combined = [item.source_id for page in (page_one, page_two, page_three) for item in page.items]
    assert combined == expected_order
    assert len(set(combined)) == 5

    default_page = await _get_page(isolated_client, scope.project_id)
    assert (
        default_page.page,
        default_page.page_size,
        default_page.pages,
        default_page.total,
    ) == (1, DEFAULT_PAGE_SIZE, 1, 5)
    assert [item.source_id for item in default_page.items] == expected_order
    assert [item.display_name for item in default_page.items] == expected_targets

    max_page = await _get_page(isolated_client, scope.project_id, {"page_size": MAX_PAGE_SIZE})
    assert max_page.page_size == MAX_PAGE_SIZE
    assert [item.source_id for item in max_page.items] == expected_order

    huge_page = await _get_page(
        isolated_client,
        scope.project_id,
        {"page": 10**9, "page_size": MAX_PAGE_SIZE},
    )
    assert huge_page.items == []
    assert (huge_page.page, huge_page.total, huge_page.pages) == (10**9, 5, 1)


@pytest.mark.parametrize(
    ("page", "page_size"),
    [
        (0, DEFAULT_PAGE_SIZE),
        (-1, DEFAULT_PAGE_SIZE),
        (1, 0),
        (1, -1),
        (1, MAX_PAGE_SIZE + 1),
        (1, 10_000),
    ],
)
async def test_pagination_query_bounds_are_enforced(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    page: int,
    page_size: int,
) -> None:
    async with session_factory() as session:
        scope = await _create_scope(session, "Bounds")
        await session.commit()

    response = await isolated_client.get(
        _url(scope.project_id),
        params={"page": page, "page_size": page_size},
    )
    assert response.status_code == 422


async def test_project_scope_requires_uuid(isolated_client: httpx.AsyncClient) -> None:
    response = await isolated_client.get("/api/projects/not-a-uuid/pending-review")
    assert response.status_code == 422


async def test_empty_results_are_meaningful_and_unknown_project_is_not_found(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        empty_project = Project(
            id=uuid4(),
            name="Empty project",
            targets=["empty.example.test"],
            authorized_confirmed=True,
        )
        session.add(empty_project)
        non_subdomain_scope = await _create_scope(session, "Non-subdomain only")
        _add_finding(
            session,
            non_subdomain_scope,
            target="10.0.0.1",
            finding_type=FindingType.PORT,
            tool_name=ToolName.NMAP,
        )
        await session.commit()

    for project_id in (empty_project.id, non_subdomain_scope.project_id):
        response = await isolated_client.get(_url(project_id))
        assert response.status_code == 200
        payload = cast("dict[str, Any]", response.json())
        assert payload == {
            "project_id": str(project_id),
            "items": [],
            "total": 0,
            "page": 1,
            "page_size": DEFAULT_PAGE_SIZE,
            "pages": 0,
        }
        page = PendingReviewPage.model_validate(payload)
        assert page.items == []
        assert page.total == 0
        assert page.pages == 0

    missing_response = await isolated_client.get(_url(uuid4()))
    assert missing_response.status_code == 404
    assert missing_response.json() == {"detail": "Project not found"}


async def test_get_listing_does_not_mutate_stored_records(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        scope = await _create_scope(session, "Read only")
        _add_finding(
            session,
            scope,
            target="sub.example.test",
            discovered_at=BASE_TIME,
            severity=Severity.HIGH,
            details={"source": "fixture-source"},
        )
        _add_finding(
            session,
            scope,
            target="10.0.0.1",
            discovered_at=BASE_TIME + timedelta(seconds=1),
            finding_type=FindingType.PORT,
            tool_name=ToolName.NMAP,
        )
        await session.commit()

    before = await _snapshot_domain_tables(session_factory)
    first_response = await isolated_client.get(_url(scope.project_id))
    second_response = await isolated_client.get(_url(scope.project_id), params={"page_size": 1})
    after = await _snapshot_domain_tables(session_factory)

    assert first_response.status_code == 200
    assert second_response.status_code == 200
    assert after == before
    assert len(before["findings"]) == 2
    assert len(before["projects"]) == 1
    assert len(before["scan_tasks"]) == 1
    assert len(before["task_steps"]) == 1


async def test_mounted_listing_does_not_flush_pending_session_writes(
    isolated_app: FastAPI,
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
        scope = await _create_scope(session, "Pending write isolation")
        _add_finding(session, scope, target="stored.example.test")
        await session.commit()
        pending = Project()
        session.add(pending)

        async def dirty_session() -> AsyncIterator[AsyncSession]:
            yield session

        isolated_app.dependency_overrides[get_db] = dirty_session
        response = await isolated_client.get(_url(scope.project_id))
        assert response.status_code == 200
        assert response.json()["items"][0]["display_name"] == "stored.example.test"
        assert pending in session.new


def test_router_exposes_only_the_get_collection_route() -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert len(api_routes) == 1
    assert api_routes[0].path == PENDING_REVIEW_PATH
    assert api_routes[0].methods == {"GET"}


async def test_main_application_mounts_reporting_and_project_record_routes(
    isolated_app: FastAPI,
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    paths = cast("dict[str, dict[str, Any]]", isolated_app.openapi()["paths"])
    demo_task_post_paths = {
        "/api/projects/{project_id}/tasks",
        "/api/tasks/{task_id}/pause",
        "/api/tasks/{task_id}/stop",
        "/api/tasks/{task_id}/resume",
        "/api/tasks/{task_id}/restart",
    }
    assert set(paths) == {
        "/health",
        PENDING_REVIEW_PATH,
        "/api/dashboard/analytics",
        "/api/projects/{project_id}/analytics",
        "/api/tasks/{task_id}/analytics",
        "/api/projects/{project_id}/export",
        "/api/tasks/{task_id}/export",
        "/api/dashboard/charts/{chart_name}",
        "/api/projects/{project_id}/charts/{chart_name}",
        "/api/tasks/{task_id}/charts/{chart_name}",
        "/api/projects",
        "/api/projects/{project_id}",
        *demo_task_post_paths,
        "/",
        "/projects",
        "/projects/{project_id}",
        "/templates",
        "/tasks/{task_id}",
        "/partials/tasks/{task_id}/findings",
        "/partials/tasks/{task_id}/status",
        "/partials/tasks/{task_id}/charts",
        "/partials/tasks/{task_id}/stream",
    }
    assert all(
        set(methods) == {"get"}
        for path, methods in paths.items()
        if path not in {"/api/projects", "/api/projects/{project_id}"} | demo_task_post_paths
    )
    assert all(set(paths[path]) == {"post"} for path in demo_task_post_paths)
    assert set(paths["/api/projects"]) == {"get", "post"}
    assert set(paths["/api/projects/{project_id}"]) == {"get", "patch", "delete"}
    forbidden_keywords = ("process", "scanner")
    assert not any(keyword in path.lower() for path in paths for keyword in forbidden_keywords)

    health_response = await isolated_client.get("/health")
    assert health_response.status_code == 200
    assert health_response.json() == {"status": "ok"}

    async with session_factory() as session:
        scope = await _create_scope(session, "Mounted app")
        finding_id = _add_finding(
            session,
            scope,
            target="mounted.example.test",
            discovered_at=BASE_TIME,
        )
        await session.commit()

    url = _url(scope.project_id)
    response = await isolated_client.get(url)
    assert response.status_code == 200
    page = PendingReviewPage.model_validate(response.json())
    assert page.project_id == scope.project_id
    assert page.total == 1
    assert [item.source_id for item in page.items] == [finding_id]
    assert [item.display_name for item in page.items] == ["mounted.example.test"]
    assert [item.status for item in page.items] == [PENDING_REVIEW_STATUS]

    for method in ("POST", "PUT", "PATCH", "DELETE"):
        method_response = await isolated_client.request(method, url)
        assert method_response.status_code == 403


async def test_mutating_http_methods_are_rejected(
    isolated_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        scope = await _create_scope(session, "Method guard")
        finding_id = _add_finding(session, scope, target="method.example.test")
        await session.commit()

    url = _url(scope.project_id)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = await isolated_client.request(method, url)
        assert response.status_code == 403
    approve_response = await isolated_client.post(f"{url}/{finding_id}/approve")
    assert approve_response.status_code == 403
    item_action_response = await isolated_client.patch(f"{url}/{finding_id}")
    assert item_action_response.status_code == 403
