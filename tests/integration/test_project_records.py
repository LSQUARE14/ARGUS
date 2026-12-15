"""Guarded Docker integration coverage for standalone Project record CRUD."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator
from contextlib import suppress
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import get_db
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.project_records import router
from app.schemas.project import ProjectRead

pytestmark = pytest.mark.usefixtures("schema_at_head")

_PROJECTS_PATH = "/api/projects"
_PROJECT_READ_FIELDS = {
    "id",
    "name",
    "description",
    "targets",
    "authorized_confirmed",
    "created_at",
    "updated_at",
}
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


class _PausingDeleteSession:
    """Delegate to an AsyncSession while pausing just before ``delete``."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        delete_reached: asyncio.Event,
        allow_delete: asyncio.Event,
    ) -> None:
        self._session = session
        self._delete_reached = delete_reached
        self._allow_delete = allow_delete

    async def delete(self, instance: object) -> None:
        self._delete_reached.set()
        await self._allow_delete.wait()
        await self._session.delete(instance)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


@pytest.fixture()
def isolated_app(session_factory: async_sessionmaker[AsyncSession]) -> Iterator[FastAPI]:
    """Mount only the project records router with a recon_test-guarded session."""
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
async def records_client(isolated_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=isolated_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def _seed_project(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    name: str,
    description: str | None = None,
    targets: list[str] | None = None,
    authorized_confirmed: bool = False,
) -> ProjectRead:
    async with session_factory() as session:
        project = Project(
            id=uuid4(),
            name=name,
            description=description,
            targets=list(targets) if targets is not None else ["example.test"],
            authorized_confirmed=authorized_confirmed,
        )
        session.add(project)
        await session.flush()
        await session.refresh(project)
        await session.commit()
        return ProjectRead.model_validate(project)


def _task_model(project_id: UUID, *, status: TaskStatus = TaskStatus.PENDING) -> ScanTask:
    return ScanTask(
        project_id=project_id,
        name="Stored child task",
        targets=["child.example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config={},
        status=status,
    )


async def _seed_child_task(
    session_factory: async_sessionmaker[AsyncSession],
    project_id: UUID,
    *,
    status: TaskStatus = TaskStatus.PENDING,
) -> UUID:
    async with session_factory() as session:
        task = _task_model(project_id, status=status)
        session.add(task)
        await session.flush()
        task_id = task.id
        await session.commit()
        return task_id


async def _seed_foreign_finding(
    session_factory: async_sessionmaker[AsyncSession],
    project_id: UUID,
) -> UUID:
    """Create a finding whose project_id references ``project_id`` without its task."""
    owner = await _seed_project(session_factory, name="Finding owner")
    async with session_factory() as session:
        task = _task_model(owner.id, status=TaskStatus.PENDING)
        session.add(task)
        await session.flush()
        step = TaskStep(
            task_id=task.id,
            tool_name=ToolName.SUBFINDER,
            step_order=0,
            input_targets=["child.example.test"],
            status=TaskStatus.PENDING,
            checkpoint_data={},
        )
        session.add(step)
        await session.flush()
        finding = Finding(
            task_id=task.id,
            step_id=step.id,
            project_id=project_id,
            tool_name=ToolName.SUBFINDER,
            finding_type=FindingType.SUBDOMAIN,
            target="child.example.test",
            title="child.example.test",
            severity=Severity.INFO,
            details={},
            raw_line="child.example.test",
            dedup_key=uuid4().hex,
        )
        session.add(finding)
        await session.flush()
        finding_id = finding.id
        await session.commit()
        return finding_id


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


async def _wait_for_lock_wait(
    session_factory: async_sessionmaker[AsyncSession],
    query_fragment: str,
    *,
    wait_seconds: float = 5.0,
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait_seconds
    statement = text(
        """
        SELECT count(*)
        FROM pg_stat_activity
        WHERE datname = current_database()
          AND pid <> pg_backend_pid()
          AND state = 'active'
          AND wait_event_type = 'Lock'
          AND query LIKE :fragment
        """
    )
    while loop.time() < deadline:
        async with session_factory() as session:
            waiting = int(
                (await session.execute(statement, {"fragment": f"%{query_fragment}%"})).scalar_one()
            )
        if waiting:
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"Timed out waiting for a lock wait matching {query_fragment!r}")


def test_router_exposes_only_passive_project_crud_routes() -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert {(route.path, tuple(sorted(route.methods or ()))) for route in api_routes} == {
        (_PROJECTS_PATH, ("GET",)),
        (_PROJECTS_PATH, ("POST",)),
        (f"{_PROJECTS_PATH}/{{project_id}}", ("DELETE",)),
        (f"{_PROJECTS_PATH}/{{project_id}}", ("GET",)),
        (f"{_PROJECTS_PATH}/{{project_id}}", ("PATCH",)),
    }

    application = FastAPI()
    application.include_router(router)
    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])
    assert set(paths) == {_PROJECTS_PATH, f"{_PROJECTS_PATH}/{{project_id}}"}
    assert set(paths[_PROJECTS_PATH]) == {"get", "post"}
    assert set(paths[f"{_PROJECTS_PATH}/{{project_id}}"]) == {"get", "patch", "delete"}
    delete_operation = paths[f"{_PROJECTS_PATH}/{{project_id}}"]["delete"]
    delete_parameters = cast("list[dict[str, Any]]", delete_operation.get("parameters", []))
    assert [parameter["name"] for parameter in delete_parameters] == ["project_id", "force"]
    force_parameter = delete_parameters[1]
    assert force_parameter["in"] == "query"
    assert force_parameter["required"] is False
    assert not any(
        keyword in path.lower()
        for path in paths
        for keyword in ("task", "scanner", "template", "process")
    )


async def test_create_get_and_list_project_record_round_trip(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    empty_response = await records_client.get(_PROJECTS_PATH)
    assert empty_response.status_code == 200
    assert empty_response.json() == []

    payload = {
        "name": "Stored project",
        "description": "Stored description",
        "targets": ["example.test", "192.0.2.10"],
    }
    create_response = await records_client.post(_PROJECTS_PATH, json=payload)
    assert create_response.status_code == 201
    created_json = cast("dict[str, Any]", create_response.json())
    assert set(created_json) == _PROJECT_READ_FIELDS
    created = ProjectRead.model_validate(created_json)
    assert created.name == payload["name"]
    assert created.description == payload["description"]
    assert created.targets == payload["targets"]
    assert created.authorized_confirmed is False
    assert created.created_at.tzinfo is not None
    assert created.updated_at.tzinfo is not None

    get_response = await records_client.get(f"{_PROJECTS_PATH}/{created.id}")
    assert get_response.status_code == 200
    assert get_response.json() == created_json

    list_response = await records_client.get(_PROJECTS_PATH)
    assert list_response.status_code == 200
    assert list_response.json() == [created_json]

    async with session_factory() as session:
        stored = await session.get(Project, created.id)
        assert stored is not None
        assert stored.name == payload["name"]
        assert stored.description == payload["description"]
        assert stored.targets == payload["targets"]
        assert stored.authorized_confirmed is False

    minimal_payload = {"name": "Minimal project", "targets": []}
    minimal_response = await records_client.post(_PROJECTS_PATH, json=minimal_payload)
    assert minimal_response.status_code == 201
    minimal = ProjectRead.model_validate(minimal_response.json())
    assert minimal.description is None
    assert minimal.targets == []
    assert minimal.authorized_confirmed is False

    explicit_false_response = await records_client.post(
        _PROJECTS_PATH,
        json={
            "name": "Explicit false",
            "description": None,
            "targets": ["explicit.example.test"],
            "authorized_confirmed": False,
        },
    )
    assert explicit_false_response.status_code == 201
    assert explicit_false_response.json()["authorized_confirmed"] is False


async def test_list_projects_orders_by_name_then_id(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    rows = [
        (UUID(int=3), "beta", ["beta.example.test"]),
        (UUID(int=2), "alpha", ["alpha-two.example.test"]),
        (UUID(int=1), "alpha", ["alpha-one.example.test"]),
    ]
    async with session_factory() as session:
        for project_id, name, targets in rows:
            session.add(
                Project(
                    id=project_id,
                    name=name,
                    targets=targets,
                    authorized_confirmed=False,
                )
            )
        await session.commit()

    response = await records_client.get(_PROJECTS_PATH)
    assert response.status_code == 200
    projects = [ProjectRead.model_validate(item) for item in response.json()]
    assert [project.id for project in projects] == [rows[2][0], rows[1][0], rows[0][0]]
    assert [project.name for project in projects] == ["alpha", "alpha", "beta"]


async def test_create_rejects_authorization_and_invalid_payloads_without_mutation(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    before = await _snapshot_domain_tables(session_factory)

    authorization_response = await records_client.post(
        _PROJECTS_PATH,
        json={
            "name": "Attempted authorization",
            "description": "Must not be stored",
            "targets": ["example.test"],
            "authorized_confirmed": True,
        },
    )
    assert authorization_response.status_code == 422
    assert "authorized_confirmed" in authorization_response.text

    coerced_authorization_response = await records_client.post(
        _PROJECTS_PATH,
        json={
            "name": "Coerced authorization",
            "targets": ["example.test"],
            "authorized_confirmed": "true",
        },
    )
    assert coerced_authorization_response.status_code == 422

    invalid_payloads: list[tuple[dict[str, Any], str]] = [
        ({}, "missing fields"),
        ({"name": "Only name"}, "missing targets"),
        ({"targets": ["example.test"]}, "missing name"),
        ({"name": "", "targets": []}, "empty name"),
        ({"name": "x" * 201, "targets": []}, "long name"),
        ({"name": "Bad targets", "targets": "example.test"}, "targets not list"),
        ({"name": "Bad target item", "targets": [{"host": "example.test"}]}, "non-string target"),
        ({"name": "Unknown field", "targets": [], "unexpected": True}, "unknown field"),
        ({"name": "Null\x00name", "targets": []}, "null character in name"),
        ({"name": "Name", "description": "Null\x00description", "targets": []}, "null description"),
        ({"name": "Name", "targets": ["Null\x00target"]}, "null character in target"),
        (
            {"name": "Null authorization", "targets": [], "authorized_confirmed": None},
            "null authorization",
        ),
    ]
    for payload, label in invalid_payloads:
        response = await records_client.post(_PROJECTS_PATH, json=payload)
        assert response.status_code == 422, label

    malformed_response = await records_client.post(
        _PROJECTS_PATH,
        content=b"{",
        headers={"content-type": "application/json"},
    )
    assert malformed_response.status_code == 422

    after = await _snapshot_domain_tables(session_factory)
    assert after == before
    assert after["projects"] == []


async def test_targets_stay_inert_stored_text_without_child_records(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    inert_targets = [
        "--hostile-flag",
        "http://example.test/; touch /tmp/project-records-pwned",
        "$(id)",
        "  spaced target  ",
        "duplicate.example.test",
        "duplicate.example.test",
        "bücher.example.test",
        "",
    ]
    create_response = await records_client.post(
        _PROJECTS_PATH,
        json={"name": "Inert targets", "targets": inert_targets},
    )
    assert create_response.status_code == 201
    created = ProjectRead.model_validate(create_response.json())
    assert created.targets == inert_targets
    assert created.authorized_confirmed is False

    async with session_factory() as session:
        stored = await session.get(Project, created.id)
        assert stored is not None
        assert stored.targets == inert_targets
        assert await session.scalar(select(func.count(ScanTask.id))) == 0
        assert await session.scalar(select(func.count(TaskStep.id))) == 0
        assert await session.scalar(select(func.count(Finding.id))) == 0

    replacement_targets = ["second.example.test", "--version", "second.example.test"]
    patch_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{created.id}",
        json={"targets": replacement_targets},
    )
    assert patch_response.status_code == 200
    assert patch_response.json()["targets"] == replacement_targets

    async with session_factory() as session:
        stored = await session.get(Project, created.id)
        assert stored is not None
        assert stored.targets == replacement_targets
        assert await session.scalar(select(func.count(ScanTask.id))) == 0
        assert await session.scalar(select(func.count(TaskStep.id))) == 0
        assert await session.scalar(select(func.count(Finding.id))) == 0


async def test_patch_updates_mutable_fields_and_preserves_identity(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    create_response = await records_client.post(
        _PROJECTS_PATH,
        json={
            "name": "Original name",
            "description": "Original description",
            "targets": ["original.example.test"],
        },
    )
    assert create_response.status_code == 201
    original = ProjectRead.model_validate(create_response.json())

    rename_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{original.id}",
        json={"name": "Renamed project"},
    )
    assert rename_response.status_code == 200
    renamed = ProjectRead.model_validate(rename_response.json())
    assert renamed.name == "Renamed project"
    assert renamed.description == original.description
    assert renamed.targets == original.targets
    assert renamed.authorized_confirmed is False
    assert renamed.id == original.id
    assert renamed.created_at == original.created_at
    assert renamed.updated_at >= original.updated_at

    update_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{original.id}",
        json={
            "description": "Updated description",
            "targets": ["updated.example.test", "  192.0.2.20  "],
        },
    )
    assert update_response.status_code == 200
    updated = ProjectRead.model_validate(update_response.json())
    assert updated.name == "Renamed project"
    assert updated.description == "Updated description"
    assert updated.targets == ["updated.example.test", "  192.0.2.20  "]
    assert updated.authorized_confirmed is False
    assert updated.id == original.id
    assert updated.created_at == original.created_at

    clear_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{original.id}",
        json={"description": None},
    )
    assert clear_response.status_code == 200
    cleared = ProjectRead.model_validate(clear_response.json())
    assert cleared.name == "Renamed project"
    assert cleared.description is None
    assert cleared.targets == ["updated.example.test", "  192.0.2.20  "]
    assert cleared.authorized_confirmed is False

    empty_patch_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{original.id}",
        json={},
    )
    assert empty_patch_response.status_code == 200
    assert ProjectRead.model_validate(empty_patch_response.json()) == cleared

    async with session_factory() as session:
        stored = await session.get(Project, original.id)
        assert stored is not None
        assert stored.name == "Renamed project"
        assert stored.description is None
        assert stored.targets == ["updated.example.test", "  192.0.2.20  "]
        assert stored.authorized_confirmed is False


async def test_patch_preserves_stored_authorization_and_rejects_enabling_it(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    created_response = await records_client.post(
        _PROJECTS_PATH,
        json={"name": "Unauthorized", "targets": ["unauthorized.example.test"]},
    )
    assert created_response.status_code == 201
    unauthorized = ProjectRead.model_validate(created_response.json())

    false_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{unauthorized.id}",
        json={"authorized_confirmed": False},
    )
    assert false_response.status_code == 200
    assert false_response.json()["authorized_confirmed"] is False

    authorized = await _seed_project(
        session_factory,
        name="Stored authorized",
        description="Keep me",
        targets=["authorized.example.test"],
        authorized_confirmed=True,
    )
    preserve_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{authorized.id}",
        json={"name": "Edited while authorized", "authorized_confirmed": False},
    )
    assert preserve_response.status_code == 200
    preserved = ProjectRead.model_validate(preserve_response.json())
    assert preserved.name == "Edited while authorized"
    assert preserved.description == "Keep me"
    assert preserved.targets == authorized.targets
    assert preserved.authorized_confirmed is True

    async with session_factory() as session:
        stored = await session.get(Project, authorized.id)
        assert stored is not None
        assert stored.authorized_confirmed is True

    before_rejections = await _snapshot_domain_tables(session_factory)
    rejected_payloads = [
        {"authorized_confirmed": True},
        {"name": "Should not apply", "authorized_confirmed": True},
        {"description": "Should not apply", "authorized_confirmed": True},
        {"targets": ["should-not-apply.example.test"], "authorized_confirmed": True},
    ]
    for project_id in (unauthorized.id, authorized.id):
        for payload in rejected_payloads:
            response = await records_client.patch(
                f"{_PROJECTS_PATH}/{project_id}",
                json=payload,
            )
            assert response.status_code == 422
            assert "authorized_confirmed" in response.text
    after_rejections = await _snapshot_domain_tables(session_factory)
    assert after_rejections == before_rejections


async def test_patch_invalid_payloads_and_unknown_ids_leave_rows_unchanged(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(
        session_factory,
        name="Patch target",
        description="Stored description",
        targets=["patch.example.test"],
    )
    before = await _snapshot_domain_tables(session_factory)

    invalid_payloads: list[tuple[dict[str, Any], str]] = [
        ({"name": None}, "null name"),
        ({"name": ""}, "empty name"),
        ({"name": "x" * 201}, "long name"),
        ({"targets": None}, "null targets"),
        ({"targets": "not-a-list"}, "targets not list"),
        ({"targets": [{"nested": True}]}, "non-string target"),
        ({"description": ["not-a-string"]}, "invalid description"),
        ({"unexpected": "field"}, "unknown field"),
        ({"name": "Valid", "targets": None}, "mixed valid and invalid"),
        ({"name": "Null\x00name"}, "null character in name"),
        ({"name": "Must not change", "description": "Null\x00description"}, "null description"),
        ({"targets": ["Null\x00target"]}, "null character in target"),
    ]
    for payload, label in invalid_payloads:
        response = await records_client.patch(
            f"{_PROJECTS_PATH}/{project.id}",
            json=payload,
        )
        assert response.status_code == 422, label

    malformed_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{project.id}",
        content=b"{",
        headers={"content-type": "application/json"},
    )
    assert malformed_response.status_code == 422

    unknown_response = await records_client.patch(
        f"{_PROJECTS_PATH}/{uuid4()}",
        json={"name": "Missing project"},
    )
    assert unknown_response.status_code == 404
    assert unknown_response.json() == {"detail": "Project not found"}

    get_unknown_response = await records_client.get(f"{_PROJECTS_PATH}/{uuid4()}")
    assert get_unknown_response.status_code == 404
    assert get_unknown_response.json() == {"detail": "Project not found"}

    for method in ("GET", "PATCH", "DELETE"):
        invalid_id_response = await records_client.request(
            method,
            f"{_PROJECTS_PATH}/not-a-uuid",
            json={"name": "Ignored"} if method == "PATCH" else None,
        )
        assert invalid_id_response.status_code == 422

    after = await _snapshot_domain_tables(session_factory)
    assert after == before


async def test_delete_empty_project_returns_204_and_leaves_other_projects(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    empty_project = await _seed_project(
        session_factory,
        name="Empty project",
        targets=["empty.example.test"],
    )
    occupied_project = await _seed_project(
        session_factory,
        name="Occupied project",
        targets=["occupied.example.test"],
    )
    task_id = await _seed_child_task(session_factory, occupied_project.id)

    delete_response = await records_client.delete(f"{_PROJECTS_PATH}/{empty_project.id}")
    assert delete_response.status_code == 204
    assert delete_response.content == b""

    assert (await records_client.get(f"{_PROJECTS_PATH}/{empty_project.id}")).status_code == 404
    async with session_factory() as session:
        assert await session.get(Project, empty_project.id) is None
        assert await session.get(Project, occupied_project.id) is not None
        assert await session.get(ScanTask, task_id) is not None

    list_response = await records_client.get(_PROJECTS_PATH)
    assert list_response.status_code == 200
    assert [item["id"] for item in list_response.json()] == [str(occupied_project.id)]

    before_unknown = await _snapshot_domain_tables(session_factory)
    unknown_delete = await records_client.delete(f"{_PROJECTS_PATH}/{uuid4()}")
    assert unknown_delete.status_code == 404
    assert unknown_delete.json() == {"detail": "Project not found"}
    assert await _snapshot_domain_tables(session_factory) == before_unknown


async def test_delete_guards_active_child_task_and_rejects_force_without_runtime(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(
        session_factory,
        name="Project with active task",
        targets=["with-task.example.test"],
    )
    pending_task_id = await _seed_child_task(session_factory, project.id, status=TaskStatus.PENDING)
    await _seed_child_task(session_factory, project.id, status=TaskStatus.COMPLETED)
    before = await _snapshot_domain_tables(session_factory)

    protected_response = await records_client.delete(f"{_PROJECTS_PATH}/{project.id}")
    assert protected_response.status_code == 409
    assert protected_response.json() == {
        "detail": "Project has active work",
        "active_task_count": 1,
        "active_task_ids": [str(pending_task_id)],
    }
    assert await _snapshot_domain_tables(session_factory) == before

    force_response = await records_client.delete(
        f"{_PROJECTS_PATH}/{project.id}",
        params={"force": "true"},
    )
    assert force_response.status_code == 500
    assert force_response.json() == {
        "detail": "Cannot force delete active project without runtime",
    }
    assert await _snapshot_domain_tables(session_factory) == before

    get_response = await records_client.get(f"{_PROJECTS_PATH}/{project.id}")
    assert get_response.status_code == 200
    async with session_factory() as session:
        task_count = await session.scalar(
            select(func.count(ScanTask.id)).where(ScanTask.project_id == project.id)
        )
        assert task_count == 2


async def test_delete_cascades_project_with_external_finding_child(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(
        session_factory,
        name="Project referenced by finding",
        targets=["finding-child.example.test"],
    )
    finding_id = await _seed_foreign_finding(session_factory, project.id)

    response = await records_client.delete(f"{_PROJECTS_PATH}/{project.id}")
    assert response.status_code == 204
    assert response.content == b""

    async with session_factory() as session:
        assert await session.get(Project, project.id) is None
        assert await session.get(Finding, finding_id) is None
        owner = await session.scalar(select(Project).where(Project.name == "Finding owner"))
        assert owner is not None
        assert (
            await session.scalar(
                select(func.count(ScanTask.id)).where(ScanTask.project_id == owner.id)
            )
            == 1
        )


async def test_delete_cascades_terminal_task_and_finding_children(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(
        session_factory,
        name="Terminal children",
        targets=["terminal-child.example.test"],
    )
    async with session_factory() as session:
        task = _task_model(project.id, status=TaskStatus.COMPLETED)
        session.add(task)
        await session.flush()
        step = TaskStep(
            task_id=task.id,
            tool_name=ToolName.SUBFINDER,
            step_order=0,
            input_targets=["terminal-child.example.test"],
            status=TaskStatus.COMPLETED,
            checkpoint_data={},
        )
        session.add(step)
        await session.flush()
        finding = Finding(
            task_id=task.id,
            step_id=step.id,
            project_id=project.id,
            tool_name=ToolName.SUBFINDER,
            finding_type=FindingType.SUBDOMAIN,
            target="terminal.example.test",
            title="terminal.example.test",
            severity=Severity.INFO,
            details={},
            raw_line="terminal.example.test",
            dedup_key=uuid4().hex,
        )
        session.add(finding)
        await session.flush()
        task_id = task.id
        step_id = step.id
        finding_id = finding.id
        await session.commit()

    response = await records_client.delete(f"{_PROJECTS_PATH}/{project.id}")
    assert response.status_code == 204
    assert response.content == b""
    async with session_factory() as session:
        assert await session.get(Project, project.id) is None
        assert await session.get(ScanTask, task_id) is None
        assert await session.get(TaskStep, step_id) is None
        assert await session.get(Finding, finding_id) is None


async def test_delete_waits_for_in_flight_child_insert_then_rejects(
    records_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(
        session_factory,
        name="Concurrent child insert",
        targets=["race-child.example.test"],
    )
    response: httpx.Response | None = None
    async with session_factory() as child_session:
        pending_task = _task_model(project.id)
        child_session.add(pending_task)
        await child_session.flush()
        pending_task_id = pending_task.id
        delete_task = asyncio.create_task(records_client.delete(f"{_PROJECTS_PATH}/{project.id}"))
        try:
            await _wait_for_lock_wait(session_factory, "FOR UPDATE")
            assert not delete_task.done()
            await child_session.commit()
            response = await asyncio.wait_for(delete_task, timeout=5.0)
        finally:
            if not delete_task.done():
                delete_task.cancel()
                with suppress(asyncio.CancelledError):
                    await delete_task
            if child_session.in_transaction():
                await child_session.rollback()

    assert response is not None
    assert response.status_code == 409
    assert response.json() == {
        "detail": "Project has active work",
        "active_task_count": 1,
        "active_task_ids": [str(pending_task_id)],
    }
    async with session_factory() as session:
        assert await session.get(Project, project.id) is not None
        task_count = await session.scalar(
            select(func.count(ScanTask.id)).where(ScanTask.project_id == project.id)
        )
        assert task_count == 1


async def test_delete_lock_blocks_concurrent_child_insert_then_fk_rejects(
    isolated_app: FastAPI,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(
        session_factory,
        name="Delete wins race",
        targets=["race-delete.example.test"],
    )
    delete_reached = asyncio.Event()
    allow_delete = asyncio.Event()

    async def pausing_get_db() -> AsyncIterator[_PausingDeleteSession]:
        async with session_factory() as session:
            database = str((await session.execute(text("SELECT current_database()"))).scalar_one())
            assert database == "recon_test"
            yield _PausingDeleteSession(
                session,
                delete_reached=delete_reached,
                allow_delete=allow_delete,
            )

    isolated_app.dependency_overrides[get_db] = pausing_get_db
    transport = httpx.ASGITransport(app=isolated_app)
    delete_response: httpx.Response | None = None
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as pausing_client:
        delete_task = asyncio.create_task(pausing_client.delete(f"{_PROJECTS_PATH}/{project.id}"))
        flush_task: asyncio.Task[None] | None = None
        try:
            await asyncio.wait_for(delete_reached.wait(), timeout=5.0)
            async with session_factory() as insert_session:
                insert_session.add(_task_model(project.id))
                flush_task = asyncio.create_task(insert_session.flush())
                try:
                    await _wait_for_lock_wait(session_factory, "INSERT INTO scan_tasks")
                    assert not flush_task.done()
                    allow_delete.set()
                    delete_response = await asyncio.wait_for(delete_task, timeout=5.0)
                    with pytest.raises(IntegrityError):
                        await asyncio.wait_for(flush_task, timeout=5.0)
                finally:
                    allow_delete.set()
                    if flush_task is not None:
                        if not flush_task.done():
                            flush_task.cancel()
                        with suppress(asyncio.CancelledError, IntegrityError):
                            await flush_task
                    await insert_session.rollback()
        finally:
            allow_delete.set()
            if not delete_task.done():
                delete_task.cancel()
                with suppress(asyncio.CancelledError):
                    await delete_task

    assert delete_response is not None
    assert delete_response.status_code == 204
    assert delete_response.content == b""
    async with session_factory() as session:
        assert await session.get(Project, project.id) is None
        task_count = await session.scalar(
            select(func.count(ScanTask.id)).where(ScanTask.project_id == project.id)
        )
        assert task_count == 0
