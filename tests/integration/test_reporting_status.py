"""Guarded PostgreSQL and ASGI contract checks for the task status partial."""

from __future__ import annotations

import hashlib
import re
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from jinja2 import DictLoader, Environment
from pydantic import ValidationError
from sqlalchemy import event, func, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.types import Message, Scope

from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.db.session import get_db
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.orchestrator.state_machine import TaskStateMachine
from app.reporting_status import get_templates, router
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import StepRead, TaskRead
from app.schemas.ui import TaskControlsViewModel

STATUS_PATH = "/partials/tasks/{task_id}/status"
BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

_TEMPLATE_SOURCES: dict[str, str] = {
    "partials/task_controls.html": (
        '<section data-partial="task-controls"'
        ' data-task-id="{{ task.id }}"'
        ' data-task-status="{{ task.status.value }}"'
        " data-can-export=\"{{ 'true' if can_export else 'false' }}\""
        " data-allowed-actions=\"{{ allowed_actions | join(',') }}\">"
        "<h1>{{ task.name }}</h1>"
        '<p class="task-status">{{ task.status.value }}</p>'
        '<p class="export-eligible">{{ "Eligible" if can_export else "Ineligible" }}</p>'
        '<ol class="steps">'
        "{% for step in steps %}"
        '<li data-step-id="{{ step.id }}"'
        ' data-step-order="{{ step.step_order }}"'
        ' data-tool="{{ step.tool_name.value }}"'
        ' data-step-status="{{ step.status.value }}"'
        " data-step-allowed-actions=\"{{ step.allowed_actions | join(',') }}\">"
        "{{ step.step_order }}|{{ step.tool_name.value }}|{{ step.status.value }}"
        "</li>"
        "{% else %}"
        '<li class="empty-steps">No steps recorded.</li>'
        "{% endfor %}"
        "</ol>"
        "</section>"
    ),
}

_UI_ROOTS = (Path("app/templates"), Path("app/static"))


@dataclass(frozen=True)
class _TemplateCall:
    """Record one template render requested by the status partial handler."""

    name: str
    context: dict[str, Any]
    request: Request


class _RecordingTemplates:
    """Test-only wrapper recording exact template names and flattened contexts."""

    def __init__(self, env: Environment) -> None:
        self.env = env
        self._templates = Jinja2Templates(env=env)
        self.calls: list[_TemplateCall] = []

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
        return self._templates.TemplateResponse(
            request=request,
            name=name,
            context=context,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )


async def _assert_recon_test(session: AsyncSession) -> None:
    database = await session.scalar(text("SELECT current_database()"))
    assert database == "recon_test"


@asynccontextmanager
async def _guarded_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        await _assert_recon_test(session)
        yield session


@asynccontextmanager
async def _client(application: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


def _ui_paths() -> set[Path]:
    paths: set[Path] = set()
    for root in _UI_ROOTS:
        if root.exists():
            paths.update(root.rglob("*"))
    return paths


def _stored_tool_config(marker: str | None = None) -> dict[str, Any]:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    if marker is not None:
        config.dirsearch.headers = {"X-Status-Marker": marker}
    return config.model_dump(mode="json")


async def _create_project(
    session: AsyncSession,
    name: str,
    *,
    project_id: UUID | None = None,
) -> UUID:
    project = Project(
        id=project_id or uuid4(),
        name=name,
        targets=["example.test"],
        authorized_confirmed=True,
        created_at=BASE_TIME,
        updated_at=BASE_TIME,
    )
    session.add(project)
    await session.flush()
    return project.id


async def _create_task(
    session: AsyncSession,
    project_id: UUID,
    *,
    name: str = "Stored status task",
    task_status: TaskStatus = TaskStatus.PENDING,
    resolved_config: dict[str, Any] | None = None,
    created_at: datetime = BASE_TIME,
    updated_at: datetime = BASE_TIME,
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
    error_message: str | None = None,
) -> ScanTask:
    task = ScanTask(
        id=uuid4(),
        project_id=project_id,
        template_id=None,
        name=name,
        targets=["example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=_stored_tool_config() if resolved_config is None else resolved_config,
        status=task_status,
        started_at=started_at,
        paused_at=None,
        completed_at=completed_at,
        error_message=error_message,
        created_at=created_at,
        updated_at=updated_at,
    )
    session.add(task)
    await session.flush()
    return task


async def _create_step(
    session: AsyncSession,
    task_id: UUID,
    *,
    step_id: UUID | None = None,
    step_order: int = 0,
    tool_name: ToolName = ToolName.NMAP,
    step_status: TaskStatus = TaskStatus.PENDING,
    input_targets: list[str] | None = None,
    pid: int | None = None,
    pgid: int | None = None,
    checkpoint_data: dict[str, Any] | None = None,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    exit_code: int | None = None,
    error_message: str | None = None,
) -> TaskStep:
    step = TaskStep(
        id=step_id or uuid4(),
        task_id=task_id,
        tool_name=tool_name,
        step_order=step_order,
        input_targets=["example.test"] if input_targets is None else input_targets,
        status=step_status,
        pid=pid,
        pgid=pgid,
        checkpoint_data={} if checkpoint_data is None else checkpoint_data,
        started_at=started_at,
        finished_at=finished_at,
        exit_code=exit_code,
        error_message=error_message,
    )
    session.add(step)
    await session.flush()
    return step


async def _add_finding(
    session: AsyncSession,
    *,
    project_id: UUID,
    task_id: UUID,
    step_id: UUID,
    label: str,
    discovered_at: datetime = BASE_TIME,
) -> Finding:
    finding = Finding(
        id=uuid4(),
        task_id=task_id,
        step_id=step_id,
        project_id=project_id,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="example.test",
        title=f"Finding {label}",
        severity=Severity.INFO,
        port=None,
        protocol=None,
        url=None,
        status_code=None,
        details={"label": label},
        raw_line=f"raw {label}",
        dedup_key=hashlib.sha256(label.encode()).hexdigest(),
        discovered_at=discovered_at,
    )
    session.add(finding)
    await session.flush()
    return finding


async def _snapshot_domain_tables(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with _guarded_session(session_factory) as session:
        for table in ("projects", "scan_templates", "scan_tasks", "task_steps", "findings"):
            rows = (await session.execute(text(f"SELECT * FROM {table} ORDER BY id"))).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


def _checked_out_connections(engine: AsyncEngine) -> int:
    return cast(int, cast(Any, engine.pool).checkedout())


def _http_scope(path: str) -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"testserver")],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }


@pytest.fixture()
def recording_templates() -> _RecordingTemplates:
    """Build an autoescaping in-memory template environment for tests only."""
    environment = Environment(loader=DictLoader(_TEMPLATE_SOURCES), autoescape=True)
    return _RecordingTemplates(environment)


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Prove the test session factory connects to the isolated recon_test database."""
    async with session_factory() as session:
        await _assert_recon_test(session)
    yield session_factory


@pytest.fixture()
async def status_app(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> AsyncIterator[FastAPI]:
    """Mount only the status partial router with guarded DB and test templates."""
    application = FastAPI()
    application.include_router(router)

    async def override_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_session_factory() as session:
            yield session

    def override_get_templates() -> _RecordingTemplates:
        return recording_templates

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[get_templates] = override_get_templates
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


@pytest.fixture()
async def status_client(status_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with _client(status_app) as client:
        yield client


def test_router_registers_only_status_get_route_and_default_templates_are_inert() -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert len(api_routes) == 1
    route = api_routes[0]
    assert route.path == STATUS_PATH
    assert route.methods == {"GET"}

    before = _ui_paths()
    templates = get_templates()
    assert isinstance(templates, Jinja2Templates)
    assert _ui_paths() == before


def test_mounted_openapi_exposes_only_the_status_get_route(status_app: FastAPI) -> None:
    schema = status_app.openapi()
    paths = cast("dict[str, dict[str, Any]]", schema["paths"])
    assert set(paths) == {STATUS_PATH}
    assert set(paths[STATUS_PATH]) == {"get"}
    parameters = cast("list[dict[str, Any]]", paths[STATUS_PATH]["get"]["parameters"])
    by_name = {parameter["name"]: parameter for parameter in parameters}
    assert set(by_name) == {"task_id"}
    assert by_name["task_id"]["in"] == "path"
    assert by_name["task_id"]["required"] is True


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"])
async def test_status_route_rejects_non_get_methods(
    status_client: httpx.AsyncClient,
    recording_templates: _RecordingTemplates,
    method: str,
) -> None:
    response = await status_client.request(method, f"/partials/tasks/{uuid4()}/status")
    assert response.status_code == 405
    assert recording_templates.calls == []


async def test_status_partial_renders_stored_task_and_ordered_step_statuses(
    status_app: FastAPI,
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    config_marker = "CONFIG-LEAK-MARKER"
    checkpoint_marker = "CHECKPOINT-LEAK-MARKER"
    stored_config = _stored_tool_config(config_marker)
    expected_statuses = {
        0: TaskStatus.FAILED,
        1: TaskStatus.PAUSED,
        2: TaskStatus.COMPLETED,
        3: TaskStatus.PENDING,
        4: TaskStatus.RUNNING,
        5: TaskStatus.PAUSING,
        6: TaskStatus.STOPPED,
    }
    expected_tools = {
        0: ToolName.SUBFINDER,
        1: ToolName.NMAP,
        2: ToolName.DIRSEARCH,
        3: ToolName.NUCLEI,
        4: ToolName.NMAP,
        5: ToolName.SUBFINDER,
        6: ToolName.DIRSEARCH,
    }
    created_at = BASE_TIME
    updated_at = BASE_TIME + timedelta(seconds=5)
    started_at = BASE_TIME + timedelta(seconds=1)
    finished_at = BASE_TIME + timedelta(seconds=4)

    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Status project")
        task = await _create_task(
            session,
            project_id,
            name="Stored status task",
            task_status=TaskStatus.RUNNING,
            resolved_config=stored_config,
            created_at=created_at,
            updated_at=updated_at,
            started_at=started_at,
            error_message="Task error detail",
        )
        step_ids: dict[int, UUID] = {}
        for step_order in (5, 2, 6, 0, 4, 1, 3):
            step = await _create_step(
                session,
                task.id,
                step_order=step_order,
                tool_name=expected_tools[step_order],
                step_status=expected_statuses[step_order],
                input_targets=[f"target-{step_order}.example.test"],
                pid=910_000_000 + step_order,
                pgid=920_000_000 + step_order,
                checkpoint_data={"marker": f"{checkpoint_marker}-{step_order}"},
                started_at=started_at if step_order % 2 == 0 else None,
                finished_at=finished_at if step_order < 3 else None,
                exit_code=0 if step_order == 2 else None,
                error_message=f"step error {step_order}" if step_order == 0 else None,
            )
            step_ids[step_order] = step.id
        await _add_finding(
            session,
            project_id=project_id,
            task_id=task.id,
            step_id=step_ids[0],
            label="first",
        )
        await _add_finding(
            session,
            project_id=project_id,
            task_id=task.id,
            step_id=step_ids[1],
            label="second",
        )
        await session.commit()
        task_id = task.id

    response = await status_client.get(f"/partials/tasks/{task_id}/status")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    assert call.name == "partials/task_controls.html"
    assert set(call.context) == {"task", "steps", "allowed_actions", "can_export", "request"}
    request = call.context["request"]
    assert isinstance(request, Request)
    assert request.url.path == f"/partials/tasks/{task_id}/status"

    raw_task = call.context["task"]
    assert isinstance(raw_task, TaskRead)
    task_read = raw_task
    assert task_read.id == task_id
    assert task_read.project_id == project_id
    assert task_read.template_id is None
    assert task_read.name == "Stored status task"
    assert task_read.targets == ["example.test"]
    assert task_read.execution_mode is ExecutionMode.SEQUENTIAL
    assert task_read.chain_discovered_assets is False
    assert task_read.resolved_config.model_dump(mode="json") == stored_config
    assert task_read.status is TaskStatus.RUNNING
    assert task_read.started_at == started_at
    assert task_read.paused_at is None
    assert task_read.completed_at is None
    assert task_read.error_message == "Task error detail"
    assert task_read.created_at == created_at
    assert task_read.updated_at == updated_at
    assert task_read.findings_count == 2
    assert call.context["allowed_actions"] == ["pause", "stop"]
    assert call.context["can_export"] is False

    raw_steps = call.context["steps"]
    assert isinstance(raw_steps, list)
    assert len(raw_steps) == 7
    assert all(isinstance(step, StepRead) for step in raw_steps)
    steps = cast(list[StepRead], raw_steps)
    assert [step.step_order for step in steps] == [0, 1, 2, 3, 4, 5, 6]
    assert [step.id for step in steps] == [step_ids[order] for order in range(7)]
    step_actions_by_status = {
        TaskStatus.FAILED: ["restart"],
        TaskStatus.PAUSED: ["resume", "stop"],
        TaskStatus.COMPLETED: ["restart"],
        TaskStatus.PENDING: [],
        TaskStatus.RUNNING: ["pause", "stop"],
        TaskStatus.PAUSING: ["stop"],
        TaskStatus.STOPPED: ["resume", "restart"],
    }
    for step_read in steps:
        order = step_read.step_order
        assert step_read.task_id == task_id
        assert step_read.tool_name is expected_tools[order]
        assert step_read.status is expected_statuses[order]
        assert step_read.input_targets == [f"target-{order}.example.test"]
        assert step_read.pid == 910_000_000 + order
        assert step_read.pgid == 920_000_000 + order
        assert step_read.checkpoint_data == {"marker": f"{checkpoint_marker}-{order}"}
        assert step_read.allowed_actions == step_actions_by_status[expected_statuses[order]]

    step_zero = steps[0]
    assert step_zero.started_at == started_at
    assert step_zero.finished_at == finished_at
    assert step_zero.exit_code is None
    assert step_zero.error_message == "step error 0"
    step_two = steps[2]
    assert step_two.exit_code == 0
    assert step_two.finished_at == finished_at
    step_four = steps[4]
    assert step_four.started_at == started_at
    assert step_four.finished_at is None

    assert f'data-task-id="{task_id}"' in response.text
    assert 'data-task-status="Running"' in response.text
    assert 'data-can-export="false"' in response.text
    assert '<p class="export-eligible">Ineligible</p>' in response.text
    assert re.findall(r'data-step-order="(\d+)"', response.text) == [str(i) for i in range(7)]
    assert re.findall(r'data-step-status="([^"]+)"', response.text) == [
        expected_statuses[order].value for order in range(7)
    ]
    assert 'data-allowed-actions="pause,stop"' in response.text
    assert re.findall(r'data-step-allowed-actions="([^"]*)"', response.text) == [
        ",".join(step_actions_by_status[expected_statuses[order]]) for order in range(7)
    ]
    assert config_marker not in response.text
    assert checkpoint_marker not in response.text
    assert "step error 0" not in response.text
    for order in range(7):
        assert str(910_000_000 + order) not in response.text
        assert str(920_000_000 + order) not in response.text


async def test_status_count_uses_executed_findings_and_displays_every_step(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Executed findings")
        other_project_id = await _create_project(session, "Other project")
        task = await _create_task(session, project_id, task_status=TaskStatus.COMPLETED)
        other_task = await _create_task(session, project_id)
        other_step = await _create_step(session, other_task.id, started_at=BASE_TIME)
        started = await _create_step(session, task.id, step_order=1, started_at=BASE_TIME)
        pgid_only = await _create_step(session, task.id, step_order=2, pgid=42)
        pid_only = await _create_step(session, task.id, step_order=3, pid=43)
        exit_only = await _create_step(session, task.id, step_order=4, exit_code=0)
        never_launched = await _create_step(
            session,
            task.id,
            step_order=0,
            step_status=TaskStatus.STOPPED,
            finished_at=BASE_TIME,
            checkpoint_data={"synthetic": True},
            pid=0,
            pgid=-1,
        )
        displayed_steps = [never_launched, started, pgid_only, pid_only, exit_only]
        for step in displayed_steps:
            await _add_finding(
                session,
                project_id=project_id,
                task_id=task.id,
                step_id=step.id,
                label=f"step-{step.step_order}",
            )
        for finding_project, finding_task, finding_step, label in (
            (other_project_id, task.id, started.id, "wrong-project"),
            (project_id, task.id, other_step.id, "wrong-step"),
            (project_id, other_task.id, started.id, "wrong-task"),
        ):
            await _add_finding(
                session,
                project_id=finding_project,
                task_id=finding_task,
                step_id=finding_step,
                label=label,
            )
        await session.commit()
        raw_count = await session.scalar(
            select(func.count(Finding.id)).where(Finding.task_id == task.id)
        )
        assert raw_count == 7

    response = await status_client.get(STATUS_PATH.format(task_id=task.id))
    assert response.status_code == 200
    context = recording_templates.calls[0].context
    assert context["task"].findings_count == 4
    assert context["can_export"] is True
    assert context["allowed_actions"] == ["restart"]
    assert [step.id for step in context["steps"]] == [step.id for step in displayed_steps]
    assert [step.allowed_actions for step in context["steps"]] == [
        ["resume", "restart"],
        [],
        [],
        [],
        [],
    ]


async def test_status_partial_orders_equal_step_order_by_id(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    low_id = UUID("00000000-0000-0000-0000-000000000001")
    high_id = UUID("00000000-0000-0000-0000-000000000002")
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Tie order project")
        task = await _create_task(session, project_id, task_status=TaskStatus.RUNNING)
        await _create_step(
            session,
            task.id,
            step_id=high_id,
            step_order=1,
            tool_name=ToolName.NUCLEI,
            step_status=TaskStatus.PENDING,
        )
        await _create_step(
            session,
            task.id,
            step_id=low_id,
            step_order=1,
            tool_name=ToolName.NMAP,
            step_status=TaskStatus.COMPLETED,
        )
        await session.commit()
        task_id = task.id

    response = await status_client.get(f"/partials/tasks/{task_id}/status")

    assert response.status_code == 200
    call = recording_templates.calls[0]
    steps = cast(list[StepRead], call.context["steps"])
    assert [step.id for step in steps] == [low_id, high_id]
    assert [step.tool_name for step in steps] == [ToolName.NMAP, ToolName.NUCLEI]
    assert [step.status for step in steps] == [TaskStatus.COMPLETED, TaskStatus.PENDING]


async def test_status_partial_renders_meaningful_empty_steps_state(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Empty steps project")
        task = await _create_task(
            session,
            project_id,
            name="Empty steps task",
            task_status=TaskStatus.COMPLETED,
        )
        await session.commit()
        task_id = task.id

    response = await status_client.get(f"/partials/tasks/{task_id}/status")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    raw_task = call.context["task"]
    assert isinstance(raw_task, TaskRead)
    assert raw_task.status is TaskStatus.COMPLETED
    assert raw_task.findings_count == 0
    assert call.context["steps"] == []
    assert call.context["allowed_actions"] == ["restart"]
    assert call.context["can_export"] is True
    assert "No steps recorded." in response.text
    assert 'data-can-export="true"' in response.text
    assert '<p class="export-eligible">Eligible</p>' in response.text


@pytest.mark.parametrize("task_status", list(TaskStatus))
async def test_terminal_eligibility_matrix_matches_accepted_export_statuses(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    task_status: TaskStatus,
) -> None:
    assert frozenset({TaskStatus.COMPLETED, TaskStatus.STOPPED, TaskStatus.FAILED}) == (
        TERMINAL_EXPORT_STATUSES
    )
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, f"Eligibility {task_status.value}")
        task = await _create_task(
            session,
            project_id,
            name="Eligibility task",
            task_status=task_status,
        )
        await session.commit()
        task_id = task.id

    response = await status_client.get(f"/partials/tasks/{task_id}/status")

    assert response.status_code == 200
    expected = task_status in TERMINAL_EXPORT_STATUSES
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    raw_task = call.context["task"]
    assert isinstance(raw_task, TaskRead)
    assert raw_task.status is task_status
    assert call.context["can_export"] is expected
    assert call.context["allowed_actions"] == TaskStateMachine.allowed_actions(task_status, ())
    assert f'data-can-export="{"true" if expected else "false"}"' in response.text
    label = "Eligible" if expected else "Ineligible"
    assert f'<p class="export-eligible">{label}</p>' in response.text


async def test_can_export_uses_stored_task_status_not_step_states(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Authority project")
        terminal_task = await _create_task(
            session,
            project_id,
            name="Completed with pending step",
            task_status=TaskStatus.COMPLETED,
        )
        await _create_step(
            session,
            terminal_task.id,
            step_order=0,
            step_status=TaskStatus.PENDING,
        )
        active_task = await _create_task(
            session,
            project_id,
            name="Running with completed step",
            task_status=TaskStatus.RUNNING,
        )
        await _create_step(
            session,
            active_task.id,
            step_order=0,
            step_status=TaskStatus.COMPLETED,
        )
        await session.commit()
        terminal_task_id = terminal_task.id
        active_task_id = active_task.id

    terminal_response = await status_client.get(f"/partials/tasks/{terminal_task_id}/status")
    active_response = await status_client.get(f"/partials/tasks/{active_task_id}/status")

    assert terminal_response.status_code == 200
    assert active_response.status_code == 200
    assert len(recording_templates.calls) == 2
    assert recording_templates.calls[0].context["can_export"] is True
    assert recording_templates.calls[1].context["can_export"] is False


async def test_can_export_tracks_committed_task_status_updates(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Status tracking project")
        task = await _create_task(session, project_id, task_status=TaskStatus.PENDING)
        await session.commit()
        task_id = task.id

    initial_response = await status_client.get(f"/partials/tasks/{task_id}/status")
    assert initial_response.status_code == 200
    assert 'data-can-export="false"' in initial_response.text
    expected_flags: list[bool] = [False]
    for new_status in (
        TaskStatus.COMPLETED,
        TaskStatus.FAILED,
        TaskStatus.RUNNING,
        TaskStatus.STOPPED,
    ):
        async with _guarded_session(guarded_session_factory) as session:
            stored_task = await session.get(ScanTask, task_id)
            assert stored_task is not None
            stored_task.status = new_status
            await session.commit()
        response = await status_client.get(f"/partials/tasks/{task_id}/status")
        assert response.status_code == 200
        expected = new_status in TERMINAL_EXPORT_STATUSES
        expected_flags.append(expected)
        flag_text = "true" if expected else "false"
        assert f'data-can-export="{flag_text}"' in response.text

    recorded_flags = [call.context["can_export"] for call in recording_templates.calls]
    assert recorded_flags == expected_flags


async def test_missing_malformed_and_wrong_scope_requests_return_errors_without_render(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Scope project")
        task = await _create_task(session, project_id)
        await session.commit()
        existing_task_id = task.id
    before = await _snapshot_domain_tables(session_factory)

    for missing_id in (uuid4(), project_id, UUID(int=existing_task_id.int ^ 1)):
        response = await status_client.get(f"/partials/tasks/{missing_id}/status")
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/json")
        assert response.json() == {"detail": "Task not found"}

    for malformed in ("not-a-uuid", "123", "00000000-0000-0000-0000-00000000000g"):
        response = await status_client.get(f"/partials/tasks/{malformed}/status")
        assert response.status_code == 422
        payload = cast("dict[str, Any]", response.json())
        assert "detail" in payload

    for path in ("/partials/tasks/status", "/partials/tasks//status"):
        response = await status_client.get(path)
        assert response.status_code == 404

    assert recording_templates.calls == []
    assert await _snapshot_domain_tables(session_factory) == before


async def test_context_and_public_view_model_require_authoritative_can_export(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Typed context project")
        task = await _create_task(session, project_id, task_status=TaskStatus.COMPLETED)
        await _create_step(
            session,
            task.id,
            step_order=0,
            step_status=TaskStatus.COMPLETED,
        )
        await session.commit()
        task_id = task.id

    response = await status_client.get(f"/partials/tasks/{task_id}/status")
    assert response.status_code == 200
    call = recording_templates.calls[0]
    raw_task = call.context["task"]
    raw_steps = call.context["steps"]
    assert isinstance(raw_task, TaskRead)
    assert isinstance(raw_steps, list)
    assert all(isinstance(step, StepRead) for step in raw_steps)
    assert isinstance(call.context["allowed_actions"], list)
    assert call.context["allowed_actions"] == ["restart"]
    assert isinstance(call.context["can_export"], bool)

    assert set(TaskControlsViewModel.model_fields) == {
        "task",
        "steps",
        "allowed_actions",
        "can_export",
    }
    parsed_context = TaskControlsViewModel.model_validate(
        {
            "task": raw_task,
            "steps": raw_steps,
            "allowed_actions": call.context["allowed_actions"],
            "can_export": call.context["can_export"],
        }
    )
    assert parsed_context.can_export is True
    assert parsed_context.allowed_actions == ["restart"]
    with pytest.raises(ValidationError, match="can_export"):
        TaskControlsViewModel.model_validate(
            {"task": raw_task, "steps": raw_steps, "allowed_actions": []}
        )
    view_model = TaskControlsViewModel(
        task=raw_task,
        steps=cast(list[StepRead], raw_steps),
        allowed_actions=["restart"],
        can_export=True,
    )
    assert view_model.can_export is True
    assert view_model.allowed_actions == ["restart"]
    ineligible = TaskControlsViewModel(
        task=raw_task,
        steps=cast(list[StepRead], raw_steps),
        allowed_actions=["restart"],
        can_export=False,
    )
    assert ineligible.can_export is False


async def test_status_partial_escapes_text_and_omits_runtime_fields_and_actions(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    config_marker = "CONFIG-LEAK-MARKER"
    checkpoint_marker = "CHECKPOINT-LEAK-MARKER"
    stored_config = _stored_tool_config(config_marker)
    task_name = '<script>alert("task")</script>'

    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Escaping project")
        task = await _create_task(
            session,
            project_id,
            name=task_name,
            task_status=TaskStatus.PAUSED,
            resolved_config=stored_config,
        )
        step = await _create_step(
            session,
            task.id,
            step_order=0,
            tool_name=ToolName.DIRSEARCH,
            step_status=TaskStatus.PAUSED,
            input_targets=["input-leak.example.test"],
            pid=987_654_321,
            pgid=123_456_789,
            checkpoint_data={"secret": checkpoint_marker},
            error_message="ERROR-LEAK-MARKER",
        )
        await session.commit()
        task_id = task.id
        step_id = step.id

    response = await status_client.get(f"/partials/tasks/{task_id}/status")

    assert response.status_code == 200
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    raw_task = call.context["task"]
    assert isinstance(raw_task, TaskRead)
    assert raw_task.name == task_name
    assert raw_task.resolved_config.model_dump(mode="json") == stored_config
    raw_steps = cast(list[StepRead], call.context["steps"])
    assert len(raw_steps) == 1
    assert raw_steps[0].id == step_id
    assert raw_steps[0].input_targets == ["input-leak.example.test"]
    assert raw_steps[0].pid == 987_654_321
    assert raw_steps[0].pgid == 123_456_789
    assert raw_steps[0].checkpoint_data == {"secret": checkpoint_marker}
    assert raw_steps[0].error_message == "ERROR-LEAK-MARKER"
    assert raw_steps[0].allowed_actions == ["resume", "stop"]

    assert task_name not in response.text
    assert "&lt;script&gt;alert(" in response.text
    for forbidden in (
        config_marker,
        checkpoint_marker,
        "ERROR-LEAK-MARKER",
        "input-leak.example.test",
        "987654321",
        "123456789",
        "pid",
        "pgid",
        "<form",
        "<button",
        "<a ",
        "hx-post",
        "hx-put",
        "hx-patch",
        "hx-delete",
        "fetch(",
        "XMLHttpRequest",
        "EventSource",
        "action=",
        "http://",
        "https://",
        "/api/",
        "/pause",
        "/stop",
        "/resume",
        "/restart",
    ):
        assert forbidden not in response.text
    assert 'data-allowed-actions="resume,stop"' in response.text
    assert 'data-step-allowed-actions="resume,stop"' in response.text


async def test_status_partial_disables_autoflush_and_never_mutates_stored_rows(
    session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(session_factory) as session:
        project_id = await _create_project(session, "Read-only project")
        task = await _create_task(
            session,
            project_id,
            name="Read-only task",
            task_status=TaskStatus.PAUSED,
        )
        step = await _create_step(
            session,
            task.id,
            step_order=0,
            step_status=TaskStatus.PAUSED,
        )
        await _add_finding(
            session,
            project_id=project_id,
            task_id=task.id,
            step_id=step.id,
            label="read-only",
        )
        await session.commit()
        task_id = task.id
    before = await _snapshot_domain_tables(session_factory)

    application = FastAPI()
    application.include_router(router)
    async with _guarded_session(session_factory) as dirty_session:
        pending = Project()
        dirty_session.add(pending)
        assert pending in dirty_session.new
        assert len(dirty_session.dirty) == 0

        async def dirty_get_db() -> AsyncIterator[AsyncSession]:
            yield dirty_session

        def override_get_templates() -> _RecordingTemplates:
            return recording_templates

        application.dependency_overrides[get_db] = dirty_get_db
        application.dependency_overrides[get_templates] = override_get_templates
        try:
            async with _client(application) as client:
                success = await client.get(f"/partials/tasks/{task_id}/status")
                missing = await client.get(f"/partials/tasks/{uuid4()}/status")
                malformed = await client.get("/partials/tasks/not-a-uuid/status")
                assert success.status_code == 200
                assert missing.status_code == 404
                assert malformed.status_code == 422
                assert pending in dirty_session.new
                assert len(dirty_session.new) == 1
                assert len(dirty_session.dirty) == 0
                assert await _snapshot_domain_tables(session_factory) == before
        finally:
            application.dependency_overrides.clear()

    assert await _snapshot_domain_tables(session_factory) == before


async def test_status_partial_reads_task_steps_and_count_in_one_statement(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    test_engine: AsyncEngine,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "Single statement project")
        task = await _create_task(
            session,
            project_id,
            name="Single statement task",
            task_status=TaskStatus.RUNNING,
        )
        step_one = await _create_step(
            session,
            task.id,
            step_order=1,
            tool_name=ToolName.DIRSEARCH,
            step_status=TaskStatus.RUNNING,
        )
        step_two = await _create_step(
            session,
            task.id,
            step_order=0,
            tool_name=ToolName.NMAP,
            step_status=TaskStatus.COMPLETED,
            started_at=BASE_TIME,
        )
        await _add_finding(
            session,
            project_id=project_id,
            task_id=task.id,
            step_id=step_two.id,
            label="single-statement",
        )
        await session.commit()
        task_id = task.id

    statements: list[str] = []

    def capture_statement(
        conn: Any,
        cursor: Any,
        statement: str,
        parameters: Any,
        context: Any,
        executemany: bool,
    ) -> None:
        statements.append(statement)

    event.listen(test_engine.sync_engine, "before_cursor_execute", capture_statement)
    try:
        response = await status_client.get(f"/partials/tasks/{task_id}/status")
    finally:
        event.remove(test_engine.sync_engine, "before_cursor_execute", capture_statement)

    assert response.status_code == 200
    assert len(statements) == 1
    statement = statements[0].lower()
    assert "scan_tasks" in statement
    assert "left outer join" in statement
    assert "task_steps" in statement
    assert "findings" in statement
    call = recording_templates.calls[0]
    raw_task = call.context["task"]
    assert isinstance(raw_task, TaskRead)
    assert raw_task.findings_count == 1
    steps = cast(list[StepRead], call.context["steps"])
    assert [step.id for step in steps] == [step_two.id, step_one.id]


async def test_status_partial_releases_db_connection_before_response_transport(
    session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
    test_engine: AsyncEngine,
) -> None:
    async with _guarded_session(session_factory) as session:
        project_id = await _create_project(session, "Release project")
        task = await _create_task(
            session,
            project_id,
            name="Release task",
            task_status=TaskStatus.COMPLETED,
        )
        await _create_step(
            session,
            task.id,
            step_order=0,
            tool_name=ToolName.NMAP,
            step_status=TaskStatus.COMPLETED,
        )
        await session.commit()
        task_id = task.id

    engine = create_async_engine(test_engine.url, pool_size=1, max_overflow=0)
    pooled_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with engine.connect() as connection:
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
        assert _checked_out_connections(engine) == 0

        application = FastAPI()
        application.include_router(router)

        async def pooled_get_db() -> AsyncIterator[AsyncSession]:
            async with pooled_factory() as session:
                yield session

        def override_get_templates() -> _RecordingTemplates:
            return recording_templates

        application.dependency_overrides[get_db] = pooled_get_db
        application.dependency_overrides[get_templates] = override_get_templates

        query_checked_out: list[int] = []
        statements: list[str] = []

        def record_query(
            conn: Any,
            cursor: Any,
            statement: str,
            parameters: Any,
            context: Any,
            executemany: bool,
        ) -> None:
            statements.append(statement)
            query_checked_out.append(_checked_out_connections(engine))

        messages: list[Message] = []
        checked_out_during_send: list[int] = []

        async def receive() -> Message:
            raise AssertionError("ASGI 2.4 response must not wait for receive")

        async def send(message: Message) -> None:
            checked_out_during_send.append(_checked_out_connections(engine))
            messages.append(message)

        event.listen(engine.sync_engine, "before_cursor_execute", record_query)
        try:
            await application(
                _http_scope(f"/partials/tasks/{task_id}/status"),
                receive,
                send,
            )
        finally:
            event.remove(engine.sync_engine, "before_cursor_execute", record_query)
            application.dependency_overrides.clear()

        assert messages[0]["type"] == "http.response.start"
        assert messages[0]["status"] == 200
        body = b"".join(
            cast("bytes", message.get("body", b""))
            for message in messages
            if message["type"] == "http.response.body"
        ).decode()
        assert f'data-task-id="{task_id}"' in body
        assert 'data-task-status="Completed"' in body
        assert "No steps recorded." not in body
        assert statements
        assert max(query_checked_out) == 1
        assert checked_out_during_send
        assert all(count == 0 for count in checked_out_during_send)
        assert _checked_out_connections(engine) == 0
    finally:
        await engine.dispose()


async def test_status_partial_does_not_create_ui_owned_files(
    status_client: httpx.AsyncClient,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        project_id = await _create_project(session, "UI isolation project")
        task = await _create_task(session, project_id, task_status=TaskStatus.PENDING)
        await session.commit()
        task_id = task.id

    before = _ui_paths()
    response = await status_client.get(f"/partials/tasks/{task_id}/status")

    assert response.status_code == 200
    assert _ui_paths() == before
    assert len(recording_templates.calls) == 1
