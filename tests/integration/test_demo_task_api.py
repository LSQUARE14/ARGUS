"""End-to-end smoke checks for the demo task creation and control API."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.seed import seed_preset_templates
from app.main import create_app
from app.models.enums import TaskStatus, ToolName
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.orchestrator.process_manager import ProcessManager
from app.runtime import build_runtime
from app.scanners.base import BaseScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig

pytestmark = pytest.mark.usefixtures("schema_at_head")

_TARGET = "demo-path.example.invalid"
_LOOPBACK_BASE_URL = "http://127.0.0.1:8000"
_LOOPBACK_ORIGIN = "http://127.0.0.1:8000"
_WRITE_HEADERS = {
    "Origin": _LOOPBACK_ORIGIN,
    "Sec-Fetch-Site": "same-origin",
}
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")
_CANONICAL_TOOLS = (
    ToolName.SUBFINDER,
    ToolName.NMAP,
    ToolName.DIRSEARCH,
    ToolName.NUCLEI,
)

_CHILD_SCRIPT = r"""
import sys
import time
from pathlib import Path

marker = Path(sys.argv[1])
marker.write_text("started", encoding="utf-8")
while True:
    time.sleep(0.05)
"""


class _SleeperScanner(BaseScanner):
    def __init__(self, marker: Path) -> None:
        super().__init__()
        self.tool_name = ToolName.SUBFINDER.value
        self._marker = marker

    def validate_options(self, config: ToolExecutionConfig) -> None:
        del config

    def normalize_targets(self, targets: list[str]) -> list[str]:
        return list(targets)

    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        del targets, config, target_file
        return [sys.executable, "-I", "-c", _CHILD_SCRIPT, str(self._marker)]

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        del line, step_id
        return []


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


def _client(application: FastAPI, base_url: str = _LOOPBACK_BASE_URL) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=application)
    return httpx.AsyncClient(transport=transport, base_url=base_url)


async def _seed_quick_template(
    session_factory: async_sessionmaker[AsyncSession],
) -> UUID:
    async with session_factory() as session:
        await seed_preset_templates(session)
        template_id = await session.scalar(
            select(ScanTemplate.id).where(ScanTemplate.name == "Quick")
        )
    assert template_id is not None
    return template_id


async def _wait_until(
    predicate: Callable[[], Awaitable[bool]],
    *,
    description: str,
    max_wait_seconds: float = 5.0,
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max_wait_seconds
    while loop.time() < deadline:
        if await predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"timed out waiting for {description}")


async def _task_status(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
) -> TaskStatus | None:
    async with session_factory() as session:
        return await session.scalar(select(ScanTask.status).where(ScanTask.id == task_id))


async def _task_count(session_factory: async_sessionmaker[AsyncSession]) -> int:
    async with session_factory() as session:
        return int((await session.scalar(select(func.count(ScanTask.id)))) or 0)


async def _task_steps(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
) -> list[TaskStep]:
    async with session_factory() as session:
        rows = (
            await session.execute(
                select(TaskStep)
                .where(TaskStep.task_id == task_id)
                .order_by(TaskStep.step_order, TaskStep.id)
            )
        ).scalars()
        return list(rows.all())


async def _first_step_running(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
) -> bool:
    async with session_factory() as session:
        step = (
            await session.execute(
                select(TaskStep)
                .where(TaskStep.task_id == task_id)
                .order_by(TaskStep.step_order, TaskStep.id)
                .limit(1)
            )
        ).scalar_one_or_none()
        return step is not None and step.status is TaskStatus.RUNNING and step.pid is not None


async def _task_is(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
    status: TaskStatus,
) -> bool:
    return await _task_status(session_factory, task_id) is status


async def _task_snapshot(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
) -> tuple[Any, ...]:
    async with session_factory() as session:
        task = await session.get(ScanTask, task_id)
        assert task is not None
        steps = (
            await session.execute(
                select(TaskStep)
                .where(TaskStep.task_id == task_id)
                .order_by(TaskStep.step_order, TaskStep.id)
            )
        ).scalars()
        step_snapshot = tuple(
            (
                step.id,
                step.tool_name,
                step.step_order,
                step.status,
                step.pid,
                step.pgid,
                list(step.input_targets),
            )
            for step in steps.all()
        )
        return (
            task.status,
            task.name,
            list(task.targets),
            task.project_id,
            task.template_id,
            task.resolved_config,
            task.error_message,
            step_snapshot,
        )


async def test_demo_task_api_create_controls_restart_and_write_guard(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    marker = tmp_path / "child-started"
    scanner = _SleeperScanner(marker)
    runtime = build_runtime(
        session_factory=guarded_session_factory,
        charts_dir=tmp_path / "charts",
        scanner_resolver=lambda _tool: scanner,
        process_manager=ProcessManager(stop_grace_seconds=0.25),
        chart_throttle_seconds=0.05,
        chart_finding_threshold=1,
        batch_commit_ms=20,
        reader_drain_seconds=1.0,
        queue_capacity=128,
    )
    application = create_app(runtime_factory=lambda: runtime)
    template_id = await _seed_quick_template(guarded_session_factory)
    try:
        async with _client(application) as client:
            project_response = await client.post(
                "/api/projects",
                json={"name": "Demo path project", "targets": [_TARGET]},
                headers=_WRITE_HEADERS,
            )
            assert project_response.status_code == 201, project_response.text
            project = cast("dict[str, Any]", project_response.json())
            assert project["authorized_confirmed"] is False
            project_id = cast(str, project["id"])

            create_response = await client.post(
                f"/api/projects/{project_id}/tasks",
                json={
                    "name": "Demo path task",
                    "template_id": str(template_id),
                    "targets": [_TARGET],
                    "execution_mode": "sequential",
                    "chain_discovered_assets": False,
                },
                headers=_WRITE_HEADERS,
            )
            assert create_response.status_code == 201, create_response.text
            created = cast("dict[str, Any]", create_response.json())
            assert created["project_id"] == project_id
            assert created["template_id"] == str(template_id)
            assert created["name"] == "Demo path task"
            assert created["targets"] == [_TARGET]
            assert created["execution_mode"] == "sequential"
            assert created["chain_discovered_assets"] is False
            assert created["status"] == "Running"
            assert created["resolved_config"] == _QUICK_CONFIG
            assert created["findings_count"] == 0
            task_id = UUID(cast(str, created["id"]))
            task_id_text = cast(str, created["id"])

            steps = await _task_steps(guarded_session_factory, task_id)
            assert [step.tool_name for step in steps] == list(_CANONICAL_TOOLS)
            assert [step.step_order for step in steps] == [0, 1, 2, 3]
            assert all(step.input_targets == [_TARGET] for step in steps)
            async with guarded_session_factory() as session:
                stored_task = await session.get(ScanTask, task_id)
                assert stored_task is not None
                assert stored_task.resolved_config == _QUICK_CONFIG

            await _wait_until(
                lambda: asyncio.to_thread(marker.exists),
                description="child process start",
            )
            await _wait_until(
                lambda: _first_step_running(guarded_session_factory, task_id),
                description="first task step running",
            )

            async with _client(application, "http://evil.example") as evil_client:
                rejected_pause = await evil_client.post(
                    f"/api/tasks/{task_id_text}/pause",
                    headers={
                        "Origin": "http://evil.example",
                        "Sec-Fetch-Site": "same-origin",
                    },
                )
                assert rejected_pause.status_code == 403
                assert isinstance(rejected_pause.json()["detail"], str)
                assert await _task_status(guarded_session_factory, task_id) is TaskStatus.RUNNING

                task_count_before = await _task_count(guarded_session_factory)
                rejected_create = await evil_client.post(
                    f"/api/projects/{project_id}/tasks",
                    json={
                        "name": "Rejected task",
                        "template_id": str(template_id),
                        "targets": [_TARGET],
                    },
                    headers={
                        "Origin": "http://evil.example",
                        "Sec-Fetch-Site": "same-origin",
                    },
                )
                assert rejected_create.status_code == 403
                assert await _task_count(guarded_session_factory) == task_count_before

                project_get = await evil_client.get(f"/api/projects/{project_id}")
                assert project_get.status_code == 200
                assert project_get.json()["id"] == project_id
                analytics_get = await evil_client.get("/api/dashboard/analytics")
                assert analytics_get.status_code == 200
                assert analytics_get.json()["scope_type"] == "global"

            mismatched_origin = await client.post(
                f"/api/tasks/{task_id_text}/pause",
                headers={"Origin": "http://evil.example", "Sec-Fetch-Site": "cross-site"},
            )
            assert mismatched_origin.status_code == 403
            assert await _task_status(guarded_session_factory, task_id) is TaskStatus.RUNNING
            assert await _first_step_running(guarded_session_factory, task_id)

            pause_response = await client.post(
                f"/api/tasks/{task_id_text}/pause", headers=_WRITE_HEADERS
            )
            assert pause_response.status_code == 200, pause_response.text
            paused = cast("dict[str, Any]", pause_response.json())
            assert paused["id"] == task_id_text
            assert paused["status"] == "Paused"
            assert await _task_status(guarded_session_factory, task_id) is TaskStatus.PAUSED
            paused_steps = await _task_steps(guarded_session_factory, task_id)
            assert paused_steps[0].status is TaskStatus.PAUSED
            assert paused_steps[0].pid is not None

            resume_response = await client.post(
                f"/api/tasks/{task_id_text}/resume", headers=_WRITE_HEADERS
            )
            assert resume_response.status_code == 200, resume_response.text
            resumed = cast("dict[str, Any]", resume_response.json())
            assert resumed["status"] == "Running"
            assert await _task_status(guarded_session_factory, task_id) is TaskStatus.RUNNING
            resumed_steps = await _task_steps(guarded_session_factory, task_id)
            assert resumed_steps[0].status is TaskStatus.RUNNING

            stop_response = await client.post(
                f"/api/tasks/{task_id_text}/stop", headers=_WRITE_HEADERS
            )
            assert stop_response.status_code == 200, stop_response.text
            stopped = cast("dict[str, Any]", stop_response.json())
            assert stopped["status"] == "Stopped"
            await _wait_until(
                lambda: _task_is(guarded_session_factory, task_id, TaskStatus.STOPPED),
                description="task stopped",
            )
            stopped_steps = await _task_steps(guarded_session_factory, task_id)
            assert stopped_steps[0].status is TaskStatus.STOPPED
            assert stopped_steps[0].pid is None

            invalid_pause = await client.post(
                f"/api/tasks/{task_id_text}/pause", headers=_WRITE_HEADERS
            )
            assert invalid_pause.status_code == 409

            unknown_task = uuid4()
            for action in ("pause", "stop", "resume", "restart"):
                response = await client.post(
                    f"/api/tasks/{unknown_task}/{action}", headers=_WRITE_HEADERS
                )
                assert response.status_code == 404, (action, response.status_code)
                assert response.json() == {"detail": "Task not found"}

            old_snapshot = await _task_snapshot(guarded_session_factory, task_id)
            restart_response = await client.post(
                f"/api/tasks/{task_id_text}/restart", headers=_WRITE_HEADERS
            )
            assert restart_response.status_code == 201, restart_response.text
            restarted = cast("dict[str, Any]", restart_response.json())
            new_task_id = UUID(cast(str, restarted["id"]))
            assert new_task_id != task_id
            assert restarted["status"] == "Running"
            assert restarted["project_id"] == project_id
            assert restarted["template_id"] == str(template_id)
            assert restarted["targets"] == [_TARGET]
            assert restarted["resolved_config"] == _QUICK_CONFIG
            assert await _task_snapshot(guarded_session_factory, task_id) == old_snapshot
            new_steps = await _task_steps(guarded_session_factory, new_task_id)
            assert [step.tool_name for step in new_steps] == list(_CANONICAL_TOOLS)
            assert [step.step_order for step in new_steps] == [0, 1, 2, 3]
            await _wait_until(
                lambda: _first_step_running(guarded_session_factory, new_task_id),
                description="restarted task step running",
            )

            stop_new = await client.post(f"/api/tasks/{new_task_id}/stop", headers=_WRITE_HEADERS)
            assert stop_new.status_code == 200, stop_new.text
            assert stop_new.json()["status"] == "Stopped"
            await _wait_until(
                lambda: _task_is(guarded_session_factory, new_task_id, TaskStatus.STOPPED),
                description="restarted task stopped",
            )
    finally:
        try:
            await runtime.runner.stop_all()
        finally:
            try:
                await runtime.chart_coordinator.close()
            finally:
                runtime.task_feed.close()
                runtime.event_bus.close()
