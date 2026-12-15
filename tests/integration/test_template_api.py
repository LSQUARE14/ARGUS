"""Guarded Docker integration coverage for stored template CRUD API."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.templates import router
from app.db.seed import seed_preset_templates
from app.db.session import get_db
from app.main import create_app
from app.models.enums import ExecutionMode, TaskStatus
from app.models.project import Project
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.template import TemplateRead

pytestmark = pytest.mark.usefixtures("schema_at_head")

_TEMPLATES_PATH = "/api/templates"
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")
_STANDARD_CONFIG = PRESET_CONFIGS["Standard"].model_dump(mode="json")
_LOOPBACK_BASE_URL = "http://127.0.0.1:8000"
_LOOPBACK_ORIGIN = "http://127.0.0.1:8000"
_WRITE_HEADERS = {
    "Origin": _LOOPBACK_ORIGIN,
    "Sec-Fetch-Site": "same-origin",
}


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


@pytest.fixture()
def isolated_app(
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> Iterator[FastAPI]:
    application = FastAPI()
    application.include_router(router)

    async def guarded_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_session_factory() as session:
            assert await session.scalar(text("SELECT current_database()")) == "recon_test"
            yield session

    application.dependency_overrides[get_db] = guarded_get_db
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


@pytest.fixture()
async def template_client(isolated_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=isolated_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


def _client(application: FastAPI, base_url: str = _LOOPBACK_BASE_URL) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=application)
    return httpx.AsyncClient(transport=transport, base_url=base_url)


async def _template_snapshot(
    session_factory: async_sessionmaker[AsyncSession],
) -> list[tuple[Any, ...]]:
    async with session_factory() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT id, name, is_preset, tool_configs, created_at, updated_at "
                    "FROM scan_templates ORDER BY id"
                )
            )
        ).all()
        return [tuple(row) for row in rows]


async def _seed_template(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    template_id: UUID,
    name: str,
    config: dict[str, Any] | None = None,
    is_preset: bool = False,
) -> None:
    stored_config = _QUICK_CONFIG if config is None else config
    async with session_factory() as session:
        session.add(
            ScanTemplate(
                id=template_id,
                name=name,
                is_preset=is_preset,
                tool_configs=stored_config,
            )
        )
        await session.commit()


def test_template_router_exposes_expected_routes() -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert {(route.path, tuple(sorted(route.methods or ()))) for route in api_routes} == {
        (_TEMPLATES_PATH, ("GET",)),
        (_TEMPLATES_PATH, ("POST",)),
        (f"{_TEMPLATES_PATH}/{{template_id}}", ("DELETE",)),
        (f"{_TEMPLATES_PATH}/{{template_id}}", ("PATCH",)),
    }
    application = FastAPI()
    application.include_router(router)
    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])
    assert set(paths) == {_TEMPLATES_PATH, f"{_TEMPLATES_PATH}/{{template_id}}"}
    assert set(paths[_TEMPLATES_PATH]) == {"get", "post"}
    assert set(paths[f"{_TEMPLATES_PATH}/{{template_id}}"]) == {"patch", "delete"}


async def test_template_crud_validation_duplicates_and_delete_retention(
    template_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    empty = await template_client.get(_TEMPLATES_PATH)
    assert empty.status_code == 200
    assert empty.json() == []

    create = await template_client.post(
        _TEMPLATES_PATH,
        json={"name": "Custom B", "tool_configs": _STANDARD_CONFIG},
    )
    assert create.status_code == 201, create.text
    created_json = cast("dict[str, Any]", create.json())
    assert set(created_json) == {
        "id",
        "name",
        "is_preset",
        "tool_configs",
        "created_at",
        "updated_at",
    }
    created = TemplateRead.model_validate(created_json)
    assert created.name == "Custom B"
    assert created.is_preset is False
    assert created.tool_configs.model_dump(mode="json") == _STANDARD_CONFIG
    created_id = created.id

    async with guarded_session_factory() as session:
        await seed_preset_templates(session)

    ordered = await template_client.get(_TEMPLATES_PATH)
    assert ordered.status_code == 200
    listed = [TemplateRead.model_validate(item) for item in ordered.json()]
    assert [item.name for item in listed] == ["Custom B", "Deep", "Quick", "Standard"]
    assert [item.is_preset for item in listed] == [False, True, True, True]

    before_invalid = await _template_snapshot(guarded_session_factory)
    duplicate = await template_client.post(
        _TEMPLATES_PATH,
        json={"name": "Quick", "tool_configs": _QUICK_CONFIG},
    )
    assert duplicate.status_code == 409
    assert duplicate.json() == {"detail": "Template name already exists"}
    assert await _template_snapshot(guarded_session_factory) == before_invalid

    bad_config = PRESET_CONFIGS["Quick"].model_dump(mode="json")
    bad_config["nmap"]["nmap_top_ports"] = 80
    bad_config["nmap"]["port_range"] = "80"
    invalid_posts: list[tuple[dict[str, Any], str]] = [
        ({}, "missing fields"),
        ({"name": "Only name"}, "missing tool configs"),
        ({"tool_configs": _QUICK_CONFIG}, "missing name"),
        ({"name": "", "tool_configs": _QUICK_CONFIG}, "empty name"),
        ({"name": "x" * 121, "tool_configs": _QUICK_CONFIG}, "long name"),
        ({"name": None, "tool_configs": _QUICK_CONFIG}, "null name"),
        ({"name": "Null\x00name", "tool_configs": _QUICK_CONFIG}, "nul name"),
        ({"name": "Null configs", "tool_configs": None}, "null configs"),
        (
            {"name": "Unknown preset flag", "tool_configs": _QUICK_CONFIG, "is_preset": True},
            "unknown is_preset",
        ),
        (
            {"name": "Unknown field", "tool_configs": _QUICK_CONFIG, "unexpected": 1},
            "unknown field",
        ),
        ({"name": "Bad config", "tool_configs": bad_config}, "invalid nested config"),
        ({"name": "Missing tool", "tool_configs": {"nmap": _QUICK_CONFIG["nmap"]}}, "missing tool"),
    ]
    for payload, label in invalid_posts:
        response = await template_client.post(_TEMPLATES_PATH, json=payload)
        assert response.status_code == 422, (label, response.text)
    malformed = await template_client.post(
        _TEMPLATES_PATH,
        content=b"{",
        headers={"content-type": "application/json"},
    )
    assert malformed.status_code == 422
    assert await _template_snapshot(guarded_session_factory) == before_invalid

    empty_patch = await template_client.patch(
        f"{_TEMPLATES_PATH}/{created_id}",
        json={},
    )
    assert empty_patch.status_code == 200
    assert TemplateRead.model_validate(empty_patch.json()) == created

    rename = await template_client.patch(
        f"{_TEMPLATES_PATH}/{created_id}",
        json={"name": "Renamed custom"},
    )
    assert rename.status_code == 200
    renamed = TemplateRead.model_validate(rename.json())
    assert renamed.id == created_id
    assert renamed.name == "Renamed custom"
    assert renamed.is_preset is False
    assert renamed.tool_configs.model_dump(mode="json") == _STANDARD_CONFIG
    assert renamed.created_at == created.created_at

    reconfig = await template_client.patch(
        f"{_TEMPLATES_PATH}/{created_id}",
        json={"tool_configs": _QUICK_CONFIG},
    )
    assert reconfig.status_code == 200
    reconfigured = TemplateRead.model_validate(reconfig.json())
    assert reconfigured.name == "Renamed custom"
    assert reconfigured.tool_configs.model_dump(mode="json") == _QUICK_CONFIG

    quick_id = next(item.id for item in listed if item.name == "Quick")
    preset_edit = await template_client.patch(
        f"{_TEMPLATES_PATH}/{quick_id}",
        json={"name": "Quick Edited", "tool_configs": _STANDARD_CONFIG},
    )
    assert preset_edit.status_code == 200
    edited_preset = TemplateRead.model_validate(preset_edit.json())
    assert edited_preset.name == "Quick Edited"
    assert edited_preset.is_preset is True
    assert edited_preset.tool_configs.model_dump(mode="json") == _STANDARD_CONFIG

    before_patch_invalid = await _template_snapshot(guarded_session_factory)
    patch_target = created_id
    patch_invalid_payloads: list[tuple[dict[str, Any], str]] = [
        ({"name": None}, "null name"),
        ({"tool_configs": None}, "null tool configs"),
        ({"name": ""}, "empty name"),
        ({"name": "x" * 121}, "long name"),
        ({"name": "Null\x00name"}, "nul name"),
        ({"name": "Unknown", "unexpected": True}, "unknown field"),
        ({"is_preset": True}, "is_preset not mutable"),
        ({"tool_configs": bad_config}, "invalid tool config"),
    ]
    for payload, label in patch_invalid_payloads:
        response = await template_client.patch(
            f"{_TEMPLATES_PATH}/{patch_target}",
            json=payload,
        )
        assert response.status_code == 422, (label, response.text)

    duplicate_patch = await template_client.patch(
        f"{_TEMPLATES_PATH}/{patch_target}",
        json={"name": "Quick Edited"},
    )
    assert duplicate_patch.status_code == 409
    assert duplicate_patch.json() == {"detail": "Template name already exists"}
    assert await _template_snapshot(guarded_session_factory) == before_patch_invalid

    unknown_patch = await template_client.patch(
        f"{_TEMPLATES_PATH}/{uuid4()}",
        json={"name": "Missing"},
    )
    assert unknown_patch.status_code == 404
    assert unknown_patch.json() == {"detail": "Template not found"}
    invalid_id = await template_client.patch(
        f"{_TEMPLATES_PATH}/not-a-uuid",
        json={"name": "Ignored"},
    )
    assert invalid_id.status_code == 422

    # Delete a custom template still referenced by a task: FK clears template_id
    # while the task's name and frozen resolved_config remain intact.
    retained_id = uuid4()
    await _seed_template(
        guarded_session_factory,
        template_id=retained_id,
        name="Retained template",
        config=_STANDARD_CONFIG,
    )
    project_id = uuid4()
    task_id = uuid4()
    async with guarded_session_factory() as session:
        session.add(
            Project(
                id=project_id,
                name="FK retention project",
                targets=["retention.example.test"],
                authorized_confirmed=False,
            )
        )
        await session.flush()
        session.add(
            ScanTask(
                id=task_id,
                project_id=project_id,
                template_id=retained_id,
                name="Frozen task",
                targets=["retention.example.test"],
                execution_mode=ExecutionMode.SEQUENTIAL,
                chain_discovered_assets=False,
                resolved_config=_STANDARD_CONFIG,
                status=TaskStatus.COMPLETED,
            )
        )
        await session.commit()

    deleted = await template_client.delete(f"{_TEMPLATES_PATH}/{retained_id}")
    assert deleted.status_code == 204
    assert deleted.content == b""
    async with guarded_session_factory() as session:
        assert await session.get(ScanTemplate, retained_id) is None
        task = await session.get(ScanTask, task_id)
        assert task is not None
        assert task.template_id is None
        assert task.name == "Frozen task"
        assert task.resolved_config == _STANDARD_CONFIG
        assert (
            await session.scalar(
                select(func.count(ScanTemplate.id)).where(ScanTemplate.id == retained_id)
            )
            == 0
        )

    preset_delete = await template_client.delete(f"{_TEMPLATES_PATH}/{quick_id}")
    assert preset_delete.status_code == 204
    assert preset_delete.content == b""
    async with guarded_session_factory() as session:
        assert await session.get(ScanTemplate, quick_id) is None

    unknown_delete = await template_client.delete(f"{_TEMPLATES_PATH}/{uuid4()}")
    assert unknown_delete.status_code == 404
    assert unknown_delete.json() == {"detail": "Template not found"}
    invalid_delete = await template_client.delete(f"{_TEMPLATES_PATH}/not-a-uuid")
    assert invalid_delete.status_code == 422


async def test_concurrent_duplicate_template_create_is_race_safe(
    template_client: httpx.AsyncClient,
) -> None:
    payload = {"name": "Concurrent duplicate", "tool_configs": _QUICK_CONFIG}
    responses = await asyncio.gather(
        template_client.post(_TEMPLATES_PATH, json=payload),
        template_client.post(_TEMPLATES_PATH, json=payload),
    )
    statuses = sorted(response.status_code for response in responses)
    assert statuses == [201, 409]
    conflict = next(response for response in responses if response.status_code == 409)
    assert conflict.json() == {"detail": "Template name already exists"}
    listed = await template_client.get(_TEMPLATES_PATH)
    assert listed.status_code == 200
    assert [item["name"] for item in listed.json()] == ["Concurrent duplicate"]


async def test_template_writes_enforce_loopback_write_guard(
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    application = create_app()
    try:
        async with _client(application) as loopback_client:
            created = await loopback_client.post(
                _TEMPLATES_PATH,
                json={"name": "Guarded template", "tool_configs": _QUICK_CONFIG},
                headers=_WRITE_HEADERS,
            )
            assert created.status_code == 201, created.text
            template_id = cast(str, created.json()["id"])

        before = await _template_snapshot(guarded_session_factory)
        async with _client(application, "http://evil.example:8000") as evil_client:
            rejected = [
                await evil_client.post(
                    _TEMPLATES_PATH,
                    json={"name": "Rejected template", "tool_configs": _QUICK_CONFIG},
                    headers=_WRITE_HEADERS,
                ),
                await evil_client.patch(
                    f"{_TEMPLATES_PATH}/{template_id}",
                    json={"name": "Rejected rename"},
                    headers=_WRITE_HEADERS,
                ),
                await evil_client.delete(
                    f"{_TEMPLATES_PATH}/{template_id}",
                    headers=_WRITE_HEADERS,
                ),
            ]
        assert [response.status_code for response in rejected] == [403, 403, 403]
        assert all("loopback Host" in response.json()["detail"] for response in rejected)
        assert await _template_snapshot(guarded_session_factory) == before

        async with _client(application, "http://test") as read_client:
            listed = await read_client.get(_TEMPLATES_PATH)
            assert listed.status_code == 200
            assert [item["name"] for item in listed.json()] == ["Guarded template"]
    finally:
        application.dependency_overrides.clear()
