"""Guarded integration checks for Project record production registration."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
import yaml  # type: ignore[import-untyped]
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.session import get_db
from app.main import create_app
from app.models.enums import ExecutionMode, TaskStatus
from app.models.project import Project
from app.models.task import ScanTask
from app.project_records import router as project_records_router

pytestmark = pytest.mark.usefixtures("schema_at_head")

_ROOT = Path(__file__).resolve().parents[2]
_COMPOSE_FILE = _ROOT / "docker-compose.yml"
_PROJECTS_PATH = "/api/projects"
_LOOPBACK_BASE_URL = "http://127.0.0.1:8000"
_LOOPBACK_ORIGIN = "http://127.0.0.1:8000"
_FRONTEND_WRITE_HEADERS = {
    "Origin": _LOOPBACK_ORIGIN,
    "Sec-Fetch-Site": "same-origin",
}
_PROJECT_READ_FIELDS = {
    "id",
    "name",
    "description",
    "targets",
    "authorized_confirmed",
    "created_at",
    "updated_at",
}
_HeaderInput = dict[str, str] | list[tuple[str, str]]

_HOST_REJECTION_CASES: list[tuple[str, _HeaderInput]] = [
    ("http://test", {}),
    ("http://evil.example:8000", {"Origin": "http://evil.example:8000"}),
    ("http://127.0.0.2:8000", {"Origin": "http://127.0.0.2:8000"}),
    ("http://0.0.0.0:8000", {"Origin": "http://0.0.0.0:8000"}),
    ("http://localhost.evil.example:8000", {"Origin": "http://localhost.evil.example:8000"}),
    ("http://[::2]:8000", {"Origin": "http://[::2]:8000"}),
    (_LOOPBACK_BASE_URL, {"Host": ""}),
    (_LOOPBACK_BASE_URL, {"Host": "localhost:abc", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "localhost:0", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "localhost:65536", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "localhost:", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "localhost:80:80", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "::1", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "[::1", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "[::1]extra", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "127.0.0.1:8000@evil.example", "Origin": _LOOPBACK_ORIGIN}),
    (_LOOPBACK_BASE_URL, {"Host": "local host", "Origin": _LOOPBACK_ORIGIN}),
    (
        _LOOPBACK_BASE_URL,
        [
            ("Host", "127.0.0.1:8000"),
            ("Host", "localhost:8000"),
            ("Origin", _LOOPBACK_ORIGIN),
        ],
    ),
    (
        _LOOPBACK_BASE_URL,
        {
            "Host": "evil.example:8000",
            "Origin": "http://evil.example:8000",
            "X-Forwarded-Host": "127.0.0.1:8000",
            "X-Forwarded-Proto": "http",
        },
    ),
]

_ORIGIN_REJECTION_CASES: list[tuple[str, _HeaderInput]] = [
    (_LOOPBACK_BASE_URL, {"Origin": "null"}),
    (_LOOPBACK_BASE_URL, {"Origin": "NULL"}),
    (_LOOPBACK_BASE_URL, {"Origin": ""}),
    (_LOOPBACK_BASE_URL, {"Origin": "not-an-origin"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://evil.example"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://evil.example:8000"}),
    (_LOOPBACK_BASE_URL, {"Origin": "https://127.0.0.1:8000"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:8001"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://localhost:8000"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://[::1]:8000"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://user@127.0.0.1:8000"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:8000/"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:8000/path"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:8000?query=1"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:8000#frag"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:abc"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:0"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:65536"}),
    (_LOOPBACK_BASE_URL, {"Origin": "ws://127.0.0.1:8000"}),
    (_LOOPBACK_BASE_URL, {"Origin": "http://127.0.0.1:8000, http://evil.example"}),
    (
        _LOOPBACK_BASE_URL,
        [("Origin", _LOOPBACK_ORIGIN), ("Origin", _LOOPBACK_ORIGIN)],
    ),
    (
        _LOOPBACK_BASE_URL,
        [("Origin", _LOOPBACK_ORIGIN), ("Origin", "http://evil.example")],
    ),
    (
        _LOOPBACK_BASE_URL,
        {
            "Origin": "https://127.0.0.1:8000",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "127.0.0.1:8000",
        },
    ),
]

_FETCH_SITE_REJECTION_CASES: list[tuple[str, _HeaderInput]] = [
    (_LOOPBACK_BASE_URL, {"Origin": _LOOPBACK_ORIGIN, "Sec-Fetch-Site": "cross-site"}),
    (_LOOPBACK_BASE_URL, {"Origin": _LOOPBACK_ORIGIN, "Sec-Fetch-Site": "same-site"}),
    (_LOOPBACK_BASE_URL, {"Origin": _LOOPBACK_ORIGIN, "Sec-Fetch-Site": "invalid"}),
    (_LOOPBACK_BASE_URL, {"Origin": _LOOPBACK_ORIGIN, "Sec-Fetch-Site": ""}),
    (_LOOPBACK_BASE_URL, {"Origin": _LOOPBACK_ORIGIN, "Sec-Fetch-Site": "Same-Origin"}),
    (
        _LOOPBACK_BASE_URL,
        [
            ("Origin", _LOOPBACK_ORIGIN),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Site", "cross-site"),
        ],
    ),
    (_LOOPBACK_BASE_URL, {"Sec-Fetch-Site": "cross-site"}),
    (_LOOPBACK_BASE_URL, {"Sec-Fetch-Site": "same-site"}),
]


def _project_payload(
    name: str,
    *,
    description: str | None = "Stored description",
    targets: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "targets": ["loopback.example.test"] if targets is None else targets,
    }


def _client(
    application: FastAPI,
    base_url: str = _LOOPBACK_BASE_URL,
) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=application)
    return httpx.AsyncClient(transport=transport, base_url=base_url)


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


@pytest.fixture()
def registered_app(
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> Iterator[FastAPI]:
    application = create_app()

    async def guarded_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_session_factory() as session:
            assert await session.scalar(text("SELECT current_database()")) == "recon_test"
            yield session

    application.dependency_overrides[get_db] = guarded_get_db
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


async def _snapshot_rows(
    session_factory: async_sessionmaker[AsyncSession],
) -> tuple[list[tuple[Any, ...]], dict[str, int]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
        project_rows = (
            await session.execute(
                text(
                    "SELECT id, name, description, targets, authorized_confirmed, "
                    "created_at, updated_at FROM projects ORDER BY id"
                )
            )
        ).all()
        counts: dict[str, int] = {}
        for table in ("scan_templates", "scan_tasks", "task_steps", "findings"):
            counts[table] = int((await session.scalar(text(f"SELECT count(*) FROM {table}"))) or 0)
        return [tuple(row) for row in project_rows], counts


async def _assert_rejected_write_attempts_leave_no_mutation(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    *,
    base_url: str,
    headers: _HeaderInput,
) -> None:
    async with _client(registered_app) as seed_client:
        seeded = await seed_client.post(
            _PROJECTS_PATH,
            json=_project_payload("Baseline project"),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert seeded.status_code == 201
        project_id = cast("dict[str, Any]", seeded.json())["id"]
        before = await _snapshot_rows(guarded_session_factory)

    async with _client(registered_app, base_url) as client:
        responses = [
            await client.post(
                _PROJECTS_PATH,
                json=_project_payload("Rejected create"),
                headers=headers,
            ),
            await client.patch(
                f"{_PROJECTS_PATH}/{project_id}",
                json={"name": "Rejected update", "description": "Rejected"},
                headers=headers,
            ),
            await client.delete(f"{_PROJECTS_PATH}/{project_id}", headers=headers),
        ]

    assert [response.status_code for response in responses] == [403, 403, 403]
    assert all(
        isinstance(cast("dict[str, Any]", response.json()).get("detail"), str)
        for response in responses
    )
    assert await _snapshot_rows(guarded_session_factory) == before


def test_create_app_registers_exact_project_record_method_inventory() -> None:
    application = create_app()
    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])

    expected_project_methods = {
        "/api/projects": {"get", "post"},
        "/api/projects/{project_id}": {"get", "patch", "delete"},
        "/api/projects/{project_id}/pending-review": {"get"},
        "/api/projects/{project_id}/analytics": {"get"},
        "/api/projects/{project_id}/export": {"get"},
        "/api/projects/{project_id}/charts/{chart_name}": {"get"},
        "/api/projects/{project_id}/tasks": {"get", "post"},
    }
    actual_project_methods = {
        path: set(operations)
        for path, operations in paths.items()
        if path == _PROJECTS_PATH or path.startswith(f"{_PROJECTS_PATH}/")
    }
    assert actual_project_methods == expected_project_methods
    assert {path for path, operations in paths.items() if set(operations) != {"get"}} == {
        _PROJECTS_PATH,
        f"{_PROJECTS_PATH}/{{project_id}}",
        f"{_PROJECTS_PATH}/{{project_id}}/tasks",
        "/api/tasks/{task_id}",
        "/api/tasks/{task_id}/pause",
        "/api/tasks/{task_id}/stop",
        "/api/tasks/{task_id}/resume",
        "/api/tasks/{task_id}/restart",
        "/api/templates",
        "/api/templates/{template_id}",
    }
    assert set(paths["/api/templates"]) == {"get", "post"}
    assert set(paths["/api/templates/{template_id}"]) == {"patch", "delete"}
    assert set(paths["/api/tasks/{task_id}"]) == {"get", "patch", "delete"}
    assert not any(
        keyword in path.lower()
        for path in paths
        for keyword in ("authorize", "authorization", "approve", "action")
    )

    project_routes = [
        route for route in project_records_router.routes if isinstance(route, APIRoute)
    ]
    assert {(route.path, tuple(sorted(route.methods or ()))) for route in project_routes} == {
        (_PROJECTS_PATH, ("GET",)),
        (_PROJECTS_PATH, ("POST",)),
        (f"{_PROJECTS_PATH}/{{project_id}}", ("DELETE",)),
        (f"{_PROJECTS_PATH}/{{project_id}}", ("GET",)),
        (f"{_PROJECTS_PATH}/{{project_id}}", ("PATCH",)),
    }
    delete_parameters = cast(
        "list[dict[str, Any]]",
        paths[f"{_PROJECTS_PATH}/{{project_id}}"]["delete"].get("parameters", []),
    )
    assert [parameter["name"] for parameter in delete_parameters] == ["project_id", "force"]
    project_record_methods = {
        path: methods
        for path, methods in actual_project_methods.items()
        if path != f"{_PROJECTS_PATH}/{{project_id}}/tasks"
    }
    assert not any(
        keyword in path.lower()
        for path in project_record_methods
        for keyword in (
            "task",
            "scanner",
            "template",
            "process",
            "approve",
            "authorize",
            "action",
            "pause",
            "resume",
            "restart",
            "scan",
            "run",
        )
    )
    assert actual_project_methods[f"{_PROJECTS_PATH}/{{project_id}}/tasks"] == {"get", "post"}


async def test_loopback_get_and_same_origin_writes_work_through_create_app(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _client(registered_app) as client:
        empty_list = await client.get(_PROJECTS_PATH)
        assert empty_list.status_code == 200
        assert empty_list.json() == []

        create_response = await client.post(
            _PROJECTS_PATH,
            json=_project_payload("Frontend project"),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert create_response.status_code == 201
        created = cast("dict[str, Any]", create_response.json())
        assert set(created) == _PROJECT_READ_FIELDS
        assert created["authorized_confirmed"] is False
        project_id = cast(str, created["id"])

        get_response = await client.get(f"{_PROJECTS_PATH}/{project_id}")
        assert get_response.status_code == 200
        assert get_response.json() == created

        patch_response = await client.patch(
            f"{_PROJECTS_PATH}/{project_id}",
            json={"name": "Updated by frontend", "targets": ["updated.example.test"]},
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert patch_response.status_code == 200
        patched = cast("dict[str, Any]", patch_response.json())
        assert patched["name"] == "Updated by frontend"
        assert patched["description"] == "Stored description"
        assert patched["targets"] == ["updated.example.test"]
        assert patched["authorized_confirmed"] is False

    async with _client(registered_app) as ordinary_client:
        origin_only = await ordinary_client.post(
            _PROJECTS_PATH,
            json=_project_payload("Origin only"),
            headers={"Origin": _LOOPBACK_ORIGIN},
        )
        assert origin_only.status_code == 201

        ordinary_create = await ordinary_client.post(
            _PROJECTS_PATH,
            json=_project_payload("Ordinary client"),
        )
        assert ordinary_create.status_code == 201
        ordinary_id = cast("dict[str, Any]", ordinary_create.json())["id"]

        delete_response = await ordinary_client.delete(f"{_PROJECTS_PATH}/{ordinary_id}")
        assert delete_response.status_code == 204
        assert delete_response.content == b""

        list_response = await ordinary_client.get(_PROJECTS_PATH)
        assert list_response.status_code == 200
        listed_ids = {item["id"] for item in cast("list[dict[str, Any]]", list_response.json())}
        assert listed_ids == {project_id, cast("dict[str, Any]", origin_only.json())["id"]}

    async with guarded_session_factory() as session:
        stored = await session.get(Project, UUID(project_id))
        assert stored is not None
        assert stored.name == "Updated by frontend"
        assert stored.authorized_confirmed is False
        assert await session.get(Project, UUID(cast(str, ordinary_id))) is None


@pytest.mark.parametrize(
    ("base_url", "origin"),
    [
        ("http://localhost:8000", "http://localhost:8000"),
        ("http://[::1]:8000", "http://[::1]:8000"),
        ("http://localhost", "http://localhost"),
        ("http://localhost", "http://localhost:80"),
        ("https://localhost", "https://localhost"),
        ("https://localhost", "https://localhost:443"),
        ("https://[::1]:8443", "https://[::1]:8443"),
    ],
)
async def test_loopback_host_and_exact_origin_variants_are_accepted(
    registered_app: FastAPI,
    base_url: str,
    origin: str,
) -> None:
    async with _client(registered_app, base_url) as client:
        response = await client.post(
            _PROJECTS_PATH,
            json=_project_payload(f"Accepted {base_url} {origin}"),
            headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
        )
        assert response.status_code == 201, response.text


@pytest.mark.parametrize("parent_mount", [False, True], ids=["root-path", "parent-mount"])
async def test_prefixed_routes_enforce_project_write_policy(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    parent_mount: bool,
) -> None:
    prefix = "/reports"
    if parent_mount:
        parent = FastAPI()
        parent.mount(prefix, registered_app)
        transport = httpx.ASGITransport(app=parent)
    else:
        transport = httpx.ASGITransport(app=registered_app, root_path=prefix)

    collection = f"{prefix}{_PROJECTS_PATH}"
    async with httpx.AsyncClient(transport=transport, base_url=_LOOPBACK_BASE_URL) as client:
        created = await client.post(
            collection,
            json=_project_payload("Project under prefix"),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert created.status_code == 201, created.text
        item = f"{collection}/{created.json()['id']}"
        before = await _snapshot_rows(guarded_session_factory)
        headers = {"Origin": "http://other.example", "Sec-Fetch-Site": "cross-site"}
        rejected = [
            await client.post(collection, json=_project_payload("Rejected"), headers=headers),
            await client.patch(item, json={"name": "Rejected"}, headers=headers),
            await client.delete(item, headers=headers),
        ]
        assert [response.status_code for response in rejected] == [403, 403, 403]
    assert await _snapshot_rows(guarded_session_factory) == before


async def test_get_routes_skip_write_origin_checks(
    registered_app: FastAPI,
) -> None:
    async with _client(registered_app) as loopback_client:
        created = await loopback_client.post(
            _PROJECTS_PATH,
            json=_project_payload("Readable project"),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert created.status_code == 201
        project_id = cast("dict[str, Any]", created.json())["id"]

    async with _client(registered_app, "http://test") as client:
        headers = {"Origin": "http://evil.example", "Sec-Fetch-Site": "cross-site"}
        list_response = await client.get(_PROJECTS_PATH, headers=headers)
        assert list_response.status_code == 200
        get_response = await client.get(f"{_PROJECTS_PATH}/{project_id}", headers=headers)
        assert get_response.status_code == 200
        assert get_response.json()["name"] == "Readable project"


async def test_forwarded_host_and_proto_headers_are_not_trusted(
    registered_app: FastAPI,
) -> None:
    async with _client(registered_app) as client:
        wrong_scheme = await client.post(
            _PROJECTS_PATH,
            json=_project_payload("Must not store scheme"),
            headers={
                "Origin": "https://127.0.0.1:8000",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "127.0.0.1:8000",
            },
        )
        assert wrong_scheme.status_code == 403

        spoofed_host = await client.post(
            _PROJECTS_PATH,
            json=_project_payload("Must not store host"),
            headers=[
                ("Host", "evil.example:8000"),
                ("Origin", "http://evil.example:8000"),
                ("X-Forwarded-Host", "127.0.0.1:8000"),
                ("X-Forwarded-Proto", "http"),
            ],
        )
        assert spoofed_host.status_code == 403

        ignored_forwarded = await client.post(
            _PROJECTS_PATH,
            json=_project_payload("Forwarded ignored"),
            headers={
                "Origin": _LOOPBACK_ORIGIN,
                "Sec-Fetch-Site": "same-origin",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "https",
                "Forwarded": "host=evil.example;proto=https",
            },
        )
        assert ignored_forwarded.status_code == 201


async def test_project_record_crud_handoff_semantics_unchanged(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _client(registered_app) as client:
        created_response = await client.post(
            _PROJECTS_PATH,
            json=_project_payload(
                "Handoff project",
                targets=["handoff.example.test", "192.0.2.10"],
            ),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert created_response.status_code == 201
        created = cast("dict[str, Any]", created_response.json())
        assert set(created) == _PROJECT_READ_FIELDS
        assert created["authorized_confirmed"] is False
        assert created["targets"] == ["handoff.example.test", "192.0.2.10"]
        project_id = cast(str, created["id"])

        before_rejections = await _snapshot_rows(guarded_session_factory)
        rejected_create = await client.post(
            _PROJECTS_PATH,
            json={
                "name": "Authorized create",
                "targets": [],
                "authorized_confirmed": True,
            },
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert rejected_create.status_code == 422
        rejected_patch = await client.patch(
            f"{_PROJECTS_PATH}/{project_id}",
            json={"authorized_confirmed": True},
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert rejected_patch.status_code == 422
        assert await _snapshot_rows(guarded_session_factory) == before_rejections

        async with guarded_session_factory() as session:
            authorized = Project(
                id=uuid4(),
                name="Stored authorized project",
                targets=["authorized.example.test"],
                authorized_confirmed=True,
            )
            session.add(authorized)
            await session.flush()
            authorized_id = authorized.id
            await session.commit()

        preserved = await client.patch(
            f"{_PROJECTS_PATH}/{authorized_id}",
            json={"description": "Still authorized"},
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert preserved.status_code == 200
        assert preserved.json()["authorized_confirmed"] is True

        async with guarded_session_factory() as session:
            task = ScanTask(
                id=uuid4(),
                project_id=UUID(project_id),
                name="Child task",
                targets=["handoff.example.test"],
                execution_mode=ExecutionMode.SEQUENTIAL,
                chain_discovered_assets=False,
                resolved_config={},
                status=TaskStatus.PENDING,
            )
            session.add(task)
            await session.flush()
            task_id = task.id
            await session.commit()

        before_delete = await _snapshot_rows(guarded_session_factory)
        protected = await client.delete(f"{_PROJECTS_PATH}/{project_id}")
        assert protected.status_code == 409
        assert protected.json() == {
            "detail": "Project has active work",
            "active_task_count": 1,
            "active_task_ids": [str(task_id)],
        }
        assert await _snapshot_rows(guarded_session_factory) == before_delete
        protected_force = await client.delete(
            f"{_PROJECTS_PATH}/{project_id}",
            params={"force": "true"},
        )
        assert protected_force.status_code == 204
        assert protected_force.content == b""
        assert (await client.get(f"{_PROJECTS_PATH}/{project_id}")).status_code == 404
        async with guarded_session_factory() as session:
            assert await session.get(ScanTask, task_id) is None

        empty_response = await client.post(
            _PROJECTS_PATH,
            json=_project_payload("Empty project"),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert empty_response.status_code == 201
        empty_id = cast("dict[str, Any]", empty_response.json())["id"]
        delete_response = await client.delete(f"{_PROJECTS_PATH}/{empty_id}")
        assert delete_response.status_code == 204
        assert delete_response.content == b""
        assert (await client.get(f"{_PROJECTS_PATH}/{empty_id}")).status_code == 404


async def test_prior_reporting_routes_remain_available_with_project_records(
    registered_app: FastAPI,
) -> None:
    async with _client(registered_app) as client:
        created = await client.post(
            _PROJECTS_PATH,
            json=_project_payload("Reporting sibling"),
            headers=_FRONTEND_WRITE_HEADERS,
        )
        assert created.status_code == 201
        project_id = cast("dict[str, Any]", created.json())["id"]

    async with _client(registered_app, "http://test") as reporting_client:
        health = await reporting_client.get("/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}

        dashboard = await reporting_client.get("/api/dashboard/analytics")
        assert dashboard.status_code == 200
        assert dashboard.json()["scope_type"] == "global"

        pending_review = await reporting_client.get(f"{_PROJECTS_PATH}/{project_id}/pending-review")
        assert pending_review.status_code == 200
        assert pending_review.json()["project_id"] == project_id
        assert pending_review.json()["items"] == []

        project_analytics = await reporting_client.get(f"{_PROJECTS_PATH}/{project_id}/analytics")
        assert project_analytics.status_code == 200
        assert project_analytics.json()["scope_id"] == project_id


def test_compose_app_port_binding_remains_loopback_only() -> None:
    compose = cast("dict[str, Any]", yaml.safe_load(_COMPOSE_FILE.read_text(encoding="utf-8")))
    ports = cast("list[Any]", compose["services"]["app"]["ports"])
    assert ports == ["127.0.0.1:8000:8000"]


@pytest.mark.parametrize(("base_url", "headers"), _HOST_REJECTION_CASES)
async def test_non_loopback_or_malformed_hosts_reject_writes_without_mutation(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    base_url: str,
    headers: _HeaderInput,
) -> None:
    await _assert_rejected_write_attempts_leave_no_mutation(
        registered_app,
        guarded_session_factory,
        base_url=base_url,
        headers=headers,
    )


@pytest.mark.parametrize(("base_url", "headers"), _ORIGIN_REJECTION_CASES)
async def test_invalid_mismatched_null_and_duplicate_origins_reject_writes_without_mutation(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    base_url: str,
    headers: _HeaderInput,
) -> None:
    await _assert_rejected_write_attempts_leave_no_mutation(
        registered_app,
        guarded_session_factory,
        base_url=base_url,
        headers=headers,
    )


@pytest.mark.parametrize(("base_url", "headers"), _FETCH_SITE_REJECTION_CASES)
async def test_unsafe_fetch_metadata_rejects_writes_without_mutation(
    registered_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    base_url: str,
    headers: _HeaderInput,
) -> None:
    await _assert_rejected_write_attempts_leave_no_mutation(
        registered_app,
        guarded_session_factory,
        base_url=base_url,
        headers=headers,
    )
