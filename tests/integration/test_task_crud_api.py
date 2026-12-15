"""Guarded Docker integration coverage for task CRUD/delete and project D1 delete."""

from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import suppress
from datetime import UTC, datetime, timedelta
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
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.orchestrator.process_manager import ProcessManager
from app.orchestrator.runner import RunnerOperationResult, RunnerOutcome
from app.runtime import AppRuntime, build_runtime
from app.scanners.base import BaseScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig

pytestmark = pytest.mark.usefixtures("schema_at_head")

_TARGET = "crud-path.example.invalid"
_LOOPBACK_BASE_URL = "http://127.0.0.1:8000"
_LOOPBACK_ORIGIN = "http://127.0.0.1:8000"
_WRITE_HEADERS = {
    "Origin": _LOOPBACK_ORIGIN,
    "Sec-Fetch-Site": "same-origin",
}
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")
_STANDARD_CONFIG = PRESET_CONFIGS["Standard"].model_dump(mode="json")
_DEEP_CONFIG = PRESET_CONFIGS["Deep"].model_dump(mode="json")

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


def _make_runtime(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    marker_name: str = "child-started",
) -> tuple[AppRuntime, Path]:
    marker = tmp_path / marker_name
    scanner = _SleeperScanner(marker)
    runtime = build_runtime(
        session_factory=session_factory,
        charts_dir=tmp_path / "charts",
        scanner_resolver=lambda _tool: scanner,
        process_manager=ProcessManager(stop_grace_seconds=0.25),
        chart_throttle_seconds=0.05,
        chart_finding_threshold=1,
        batch_commit_ms=20,
        reader_drain_seconds=1.0,
        queue_capacity=128,
    )
    return runtime, marker


async def _close_runtime(runtime: AppRuntime) -> None:
    try:
        await runtime.runner.stop_all()
    finally:
        try:
            await runtime.chart_coordinator.close()
        finally:
            runtime.task_feed.close()
            runtime.event_bus.close()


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


async def _seed_template(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    name: str,
    config: dict[str, Any],
) -> UUID:
    template_id = uuid4()
    async with session_factory() as session:
        session.add(
            ScanTemplate(
                id=template_id,
                name=name,
                is_preset=False,
                tool_configs=config,
            )
        )
        await session.commit()
    return template_id


async def _seed_project(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    name: str = "CRUD project",
) -> UUID:
    project_id = uuid4()
    async with session_factory() as session:
        session.add(
            Project(
                id=project_id,
                name=name,
                targets=[_TARGET],
                authorized_confirmed=False,
            )
        )
        await session.commit()
    return project_id


async def _seed_task(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    project_id: UUID,
    template_id: UUID | None,
    name: str,
    status: TaskStatus = TaskStatus.PENDING,
    config: dict[str, Any] = _QUICK_CONFIG,
    task_id: UUID | None = None,
    created_at: datetime | None = None,
    step_count: int = 0,
    finding_count: int = 0,
) -> tuple[UUID, list[UUID], list[UUID]]:
    assigned_id = task_id if task_id is not None else uuid4()
    step_ids: list[UUID] = []
    finding_ids: list[UUID] = []
    async with session_factory() as session:
        task = ScanTask(
            id=assigned_id,
            project_id=project_id,
            template_id=template_id,
            name=name,
            targets=[_TARGET],
            execution_mode=ExecutionMode.SEQUENTIAL,
            chain_discovered_assets=False,
            resolved_config=config,
            status=status,
        )
        if created_at is not None:
            task.created_at = created_at
            task.updated_at = created_at
        session.add(task)
        await session.flush()
        for order in range(step_count):
            step = TaskStep(
                task_id=assigned_id,
                tool_name=ToolName.SUBFINDER,
                step_order=order,
                input_targets=[_TARGET],
                status=status,
                checkpoint_data={},
            )
            session.add(step)
            await session.flush()
            step_ids.append(step.id)
            for index in range(finding_count if order == 0 else 0):
                finding = Finding(
                    task_id=assigned_id,
                    step_id=step.id,
                    project_id=project_id,
                    tool_name=ToolName.SUBFINDER,
                    finding_type=FindingType.SUBDOMAIN,
                    target=f"finding-{index}.example.test",
                    title=f"finding-{index}.example.test",
                    severity=Severity.INFO,
                    details={},
                    raw_line=f"finding-{index}.example.test",
                    dedup_key=uuid4().hex,
                )
                session.add(finding)
                await session.flush()
                finding_ids.append(finding.id)
        await session.commit()
    return assigned_id, step_ids, finding_ids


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
    steps = await _task_steps(session_factory, task_id)
    return bool(steps) and steps[0].status is TaskStatus.RUNNING and steps[0].pid is not None


async def _seed_task_cache(runtime: AppRuntime, task_id: UUID) -> Path:
    directory = runtime.chart_renderer.charts_dir / "task" / str(task_id) / "dark"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "port_distribution.png"
    path.write_bytes(b"cache")
    return directory.parent


def _pid_gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


async def _create_running_task(
    client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    project_id: str,
    template_id: str,
    marker: Path,
    *,
    name: str = "Running CRUD task",
) -> tuple[UUID, str]:
    created = await client.post(
        f"/api/projects/{project_id}/tasks",
        json={
            "name": name,
            "template_id": template_id,
            "targets": [_TARGET],
            "execution_mode": "sequential",
            "chain_discovered_assets": False,
        },
        headers=_WRITE_HEADERS,
    )
    assert created.status_code == 201, created.text
    body = cast("dict[str, Any]", created.json())
    task_id = UUID(cast(str, body["id"]))
    await _wait_until(
        lambda: asyncio.to_thread(marker.exists),
        description="sleeper child process start",
    )
    await _wait_until(
        lambda: _first_step_running(session_factory, task_id),
        description="first task step running",
    )
    return task_id, cast(str, body["id"])


async def test_task_list_get_edit_validation_and_write_guard(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, _marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    standard_template_id = await _seed_template(
        guarded_session_factory, name="Standard Custom", config=_STANDARD_CONFIG
    )
    disabled = ToolExecutionConfig.model_validate(_QUICK_CONFIG).model_dump(mode="json")
    for tool_name in ("subfinder", "nmap", "dirsearch", "nuclei"):
        disabled[tool_name]["enabled"] = False
    disabled_template_id = await _seed_template(
        guarded_session_factory, name="Disabled Custom", config=disabled
    )
    try:
        async with _client(application) as client:
            project_response = await client.post(
                "/api/projects",
                json={"name": "CRUD project", "targets": [_TARGET]},
                headers=_WRITE_HEADERS,
            )
            assert project_response.status_code == 201, project_response.text
            project_id = cast(str, project_response.json()["id"])

            base_time = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
            low_id, low_steps, _ = await _seed_task(
                guarded_session_factory,
                project_id=UUID(project_id),
                template_id=quick_template_id,
                name="Low task",
                status=TaskStatus.PENDING,
                task_id=UUID(int=1),
                created_at=base_time,
                step_count=1,
            )
            high_id, high_steps, high_findings = await _seed_task(
                guarded_session_factory,
                project_id=UUID(project_id),
                template_id=quick_template_id,
                name="High task",
                status=TaskStatus.COMPLETED,
                task_id=UUID(int=2),
                created_at=base_time,
                step_count=1,
                finding_count=2,
            )
            later_id, _later_steps, _ = await _seed_task(
                guarded_session_factory,
                project_id=UUID(project_id),
                template_id=quick_template_id,
                name="Later task",
                status=TaskStatus.RUNNING,
                task_id=UUID(int=3),
                created_at=base_time + timedelta(minutes=1),
                step_count=1,
            )

            listed = await client.get(f"/api/projects/{project_id}/tasks")
            assert listed.status_code == 200
            items = cast("list[dict[str, Any]]", listed.json())
            assert [item["id"] for item in items] == [
                str(later_id),
                str(high_id),
                str(low_id),
            ]
            by_id = {item["id"]: item for item in items}
            assert by_id[str(high_id)]["findings_count"] == 2
            assert by_id[str(low_id)]["findings_count"] == 0
            assert set(by_id[str(high_id)]) == {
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
                "findings_count",
            }

            unknown_project = await client.get(f"/api/projects/{uuid4()}/tasks")
            assert unknown_project.status_code == 404
            assert unknown_project.json() == {"detail": "Project not found"}

            detail = await client.get(f"/api/tasks/{high_id}")
            assert detail.status_code == 200
            detail_json = cast("dict[str, Any]", detail.json())
            assert detail_json["findings_count"] == 2
            assert detail_json["name"] == "High task"
            assert detail_json["resolved_config"] == _QUICK_CONFIG
            unknown_task = await client.get(f"/api/tasks/{uuid4()}")
            assert unknown_task.status_code == 404
            assert unknown_task.json() == {"detail": "Task not found"}
            invalid_task_id = await client.get("/api/tasks/not-a-uuid")
            assert invalid_task_id.status_code == 422

            # Active status blocks editing, including Running without a live process.
            running_edit = await client.patch(
                f"/api/tasks/{later_id}",
                json={"name": "Must not edit running"},
                headers=_WRITE_HEADERS,
            )
            assert running_edit.status_code == 409
            assert running_edit.json() == {"detail": "Active tasks cannot be edited"}

            empty_patch = await client.patch(
                f"/api/tasks/{low_id}",
                json={},
                headers=_WRITE_HEADERS,
            )
            assert empty_patch.status_code == 200
            assert empty_patch.json()["name"] == "Low task"

            steps_before = await _task_steps(guarded_session_factory, low_id)
            edit = await client.patch(
                f"/api/tasks/{low_id}",
                json={
                    "name": "Edited pending task",
                    "targets": ["edited.example.test"],
                    "execution_mode": "parallel",
                    "chain_discovered_assets": True,
                },
                headers=_WRITE_HEADERS,
            )
            assert edit.status_code == 200, edit.text
            edited = cast("dict[str, Any]", edit.json())
            assert edited["name"] == "Edited pending task"
            assert edited["targets"] == ["edited.example.test"]
            assert edited["execution_mode"] == "parallel"
            assert edited["chain_discovered_assets"] is True
            assert edited["resolved_config"] == _QUICK_CONFIG
            steps_after = await _task_steps(guarded_session_factory, low_id)
            assert [(step.id, step.status, step.input_targets) for step in steps_after] == [
                (step.id, step.status, step.input_targets) for step in steps_before
            ]
            assert [step.input_targets for step in steps_after] == [[_TARGET]]

            template_edit = await client.patch(
                f"/api/tasks/{low_id}",
                json={"template_id": str(standard_template_id)},
                headers=_WRITE_HEADERS,
            )
            assert template_edit.status_code == 200, template_edit.text
            retemplate = cast("dict[str, Any]", template_edit.json())
            assert retemplate["template_id"] == str(standard_template_id)
            assert retemplate["resolved_config"] == _STANDARD_CONFIG
            assert retemplate["name"] == "Edited pending task"
            assert len(await _task_steps(guarded_session_factory, low_id)) == len(low_steps)

            completed_edit = await client.patch(
                f"/api/tasks/{high_id}",
                json={"name": "Edited completed task"},
                headers=_WRITE_HEADERS,
            )
            assert completed_edit.status_code == 200
            edited_completed = cast("dict[str, Any]", completed_edit.json())
            assert edited_completed["name"] == "Edited completed task"
            assert edited_completed["findings_count"] == 2
            assert len(await _task_steps(guarded_session_factory, high_id)) == len(high_steps)
            assert len(high_findings) == 2

            async def task_snapshot(task_id: UUID) -> tuple[Any, ...]:
                async with guarded_session_factory() as session:
                    task = await session.get(ScanTask, task_id)
                    assert task is not None
                    return (
                        task.name,
                        list(task.targets),
                        task.template_id,
                        task.resolved_config,
                        task.execution_mode,
                        task.chain_discovered_assets,
                    )

            low_snapshot_before_invalid = await task_snapshot(low_id)
            invalid_patch_payloads: list[tuple[dict[str, Any], str]] = [
                ({"name": None}, "null name"),
                ({"name": ""}, "empty name"),
                ({"name": "x" * 201}, "long name"),
                ({"name": "Null\x00name"}, "nul name"),
                ({"template_id": None}, "null template"),
                ({"targets": None}, "null targets"),
                ({"targets": []}, "empty targets"),
                ({"targets": ["Null\x00target"]}, "nul target"),
                ({"execution_mode": None}, "null execution mode"),
                ({"chain_discovered_assets": None}, "null chain flag"),
                ({"unexpected": True}, "unknown field"),
            ]
            for payload, label in invalid_patch_payloads:
                response = await client.patch(
                    f"/api/tasks/{low_id}",
                    json=payload,
                    headers=_WRITE_HEADERS,
                )
                assert response.status_code == 422, (label, response.text)
            malformed = await client.patch(
                f"/api/tasks/{low_id}",
                content=b"{",
                headers={"content-type": "application/json", **_WRITE_HEADERS},
            )
            assert malformed.status_code == 422
            assert await task_snapshot(low_id) == low_snapshot_before_invalid

            unknown_template = await client.patch(
                f"/api/tasks/{low_id}",
                json={"template_id": str(uuid4())},
                headers=_WRITE_HEADERS,
            )
            assert unknown_template.status_code == 404
            assert unknown_template.json() == {"detail": "Template not found"}
            disabled_template = await client.patch(
                f"/api/tasks/{low_id}",
                json={"template_id": str(disabled_template_id)},
                headers=_WRITE_HEADERS,
            )
            assert disabled_template.status_code == 422
            assert disabled_template.json() == {"detail": "configuration has no enabled tools"}
            unknown_task_patch = await client.patch(
                f"/api/tasks/{uuid4()}",
                json={"name": "Missing"},
                headers=_WRITE_HEADERS,
            )
            assert unknown_task_patch.status_code == 404
            assert unknown_task_patch.json() == {"detail": "Task not found"}
            assert await task_snapshot(low_id) == low_snapshot_before_invalid

            before_rejected_writes = await task_snapshot(low_id)
            async with _client(application, "http://evil.example:8000") as evil_client:
                rejected_patch = await evil_client.patch(
                    f"/api/tasks/{low_id}",
                    json={"name": "Cross origin"},
                    headers=_WRITE_HEADERS,
                )
                rejected_delete = await evil_client.delete(
                    f"/api/tasks/{low_id}",
                    headers=_WRITE_HEADERS,
                )
                get_allowed = await evil_client.get(f"/api/tasks/{low_id}")
            assert rejected_patch.status_code == 403
            assert rejected_delete.status_code == 403
            assert get_allowed.status_code == 200
            assert await task_snapshot(low_id) == before_rejected_writes
    finally:
        await _close_runtime(runtime)


async def test_task_delete_non_active_pending_and_running_semantics(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    try:
        async with _client(application) as client:
            project_id = await _seed_project(guarded_session_factory, name="Task delete project")

            completed_id, completed_steps, completed_findings = await _seed_task(
                guarded_session_factory,
                project_id=project_id,
                template_id=quick_template_id,
                name="Completed task",
                status=TaskStatus.COMPLETED,
                step_count=1,
                finding_count=1,
            )
            completed_cache = await _seed_task_cache(runtime, completed_id)
            project_revision_before = runtime.chart_revisions.current_revision(
                "project", project_id
            )
            global_revision_before = runtime.chart_revisions.current_revision("global", None)

            deleted = await client.delete(
                f"/api/tasks/{completed_id}",
                headers=_WRITE_HEADERS,
            )
            assert deleted.status_code == 204
            assert deleted.content == b""
            async with guarded_session_factory() as session:
                assert await session.get(ScanTask, completed_id) is None
                assert await session.get(TaskStep, completed_steps[0]) is None
                assert await session.get(Finding, completed_findings[0]) is None
                assert await session.get(Project, project_id) is not None
                assert await session.get(ScanTemplate, quick_template_id) is not None
            assert not completed_cache.exists()
            assert (
                runtime.chart_revisions.current_revision("project", project_id)
                > project_revision_before
            )
            assert runtime.chart_revisions.current_revision("global", None) > global_revision_before
            repeated = await client.delete(
                f"/api/tasks/{completed_id}",
                headers=_WRITE_HEADERS,
            )
            assert repeated.status_code == 404
            assert repeated.json() == {"detail": "Task not found"}

            pending_id, pending_steps, _ = await _seed_task(
                guarded_session_factory,
                project_id=project_id,
                template_id=quick_template_id,
                name="Pending task",
                status=TaskStatus.PENDING,
                step_count=1,
            )
            active_guard = await client.delete(
                f"/api/tasks/{pending_id}",
                headers=_WRITE_HEADERS,
            )
            assert active_guard.status_code == 409
            assert active_guard.json() == {
                "detail": "Task has active work",
                "task_id": str(pending_id),
                "task_status": "Pending",
                "active_task_count": 1,
                "active_task_ids": [str(pending_id)],
            }
            async with guarded_session_factory() as session:
                assert await session.get(ScanTask, pending_id) is not None
            pending_force = await client.delete(
                f"/api/tasks/{pending_id}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert pending_force.status_code == 204
            assert pending_force.content == b""
            async with guarded_session_factory() as session:
                assert await session.get(ScanTask, pending_id) is None
                assert await session.get(TaskStep, pending_steps[0]) is None

            unknown_force = await client.delete(
                f"/api/tasks/{uuid4()}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert unknown_force.status_code == 404
            assert unknown_force.json() == {"detail": "Task not found"}

            project_response = await client.post(
                "/api/projects",
                json={"name": "Running delete project", "targets": [_TARGET]},
                headers=_WRITE_HEADERS,
            )
            assert project_response.status_code == 201
            running_project_id = cast(str, project_response.json()["id"])
            running_id, running_id_text = await _create_running_task(
                client,
                guarded_session_factory,
                running_project_id,
                str(quick_template_id),
                marker,
            )
            registered_before = runtime.runner.process_manager.registered_step_ids()
            assert registered_before
            running_steps = await _task_steps(guarded_session_factory, running_id)
            running_pid = running_steps[0].pid
            assert running_pid is not None
            running_cache = await _seed_task_cache(runtime, running_id)
            running_project_revision = runtime.chart_revisions.current_revision(
                "project", UUID(running_project_id)
            )
            running_global_revision = runtime.chart_revisions.current_revision("global", None)

            active_delete = await client.delete(
                f"/api/tasks/{running_id_text}",
                headers=_WRITE_HEADERS,
            )
            assert active_delete.status_code == 409
            assert active_delete.json() == {
                "detail": "Task has active work",
                "task_id": running_id_text,
                "task_status": "Running",
                "active_task_count": 1,
                "active_task_ids": [running_id_text],
            }
            assert runtime.runner.process_manager.registered_step_ids()
            assert await _first_step_running(guarded_session_factory, running_id)

            forced = await client.delete(
                f"/api/tasks/{running_id_text}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert forced.status_code == 204, forced.text
            assert forced.content == b""
            async with guarded_session_factory() as session:
                assert await session.get(ScanTask, running_id) is None
                assert (
                    await session.scalar(
                        select(func.count(TaskStep.id)).where(TaskStep.task_id == running_id)
                    )
                    == 0
                )
                assert await session.get(Project, UUID(running_project_id)) is not None
            assert runtime.runner.process_manager.registered_step_ids() == ()
            assert not running_cache.exists()
            await _wait_until(
                lambda: asyncio.to_thread(_pid_gone, running_pid),
                description="sleeper process exit",
            )
            assert (
                runtime.chart_revisions.current_revision("project", UUID(running_project_id))
                > running_project_revision
            )
            assert (
                runtime.chart_revisions.current_revision("global", None) > running_global_revision
            )
            await asyncio.sleep(0.1)
            async with guarded_session_factory() as session:
                assert await session.get(ScanTask, running_id) is None
                assert (
                    await session.scalar(
                        select(func.count(Finding.id)).where(Finding.task_id == running_id)
                    )
                    == 0
                )
            repeated_running = await client.delete(
                f"/api/tasks/{running_id_text}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert repeated_running.status_code == 404
    finally:
        await _close_runtime(runtime)


async def test_project_delete_active_guard_force_stop_cascade_and_terminal_cascade(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    try:
        async with _client(application) as client:
            project_response = await client.post(
                "/api/projects",
                json={"name": "Active force project", "targets": [_TARGET]},
                headers=_WRITE_HEADERS,
            )
            assert project_response.status_code == 201
            project_id_text = cast(str, project_response.json()["id"])
            project_id = UUID(project_id_text)

            running_id, _running_id_text = await _create_running_task(
                client,
                guarded_session_factory,
                project_id_text,
                str(quick_template_id),
                marker,
            )
            running_steps = await _task_steps(guarded_session_factory, running_id)
            running_pid = running_steps[0].pid
            assert running_pid is not None
            pending_id, _pending_steps, _ = await _seed_task(
                guarded_session_factory,
                project_id=project_id,
                template_id=quick_template_id,
                name="Pending child",
                status=TaskStatus.PENDING,
                step_count=1,
            )
            completed_id, completed_steps, completed_findings = await _seed_task(
                guarded_session_factory,
                project_id=project_id,
                template_id=quick_template_id,
                name="Completed child",
                status=TaskStatus.COMPLETED,
                step_count=1,
                finding_count=1,
            )
            running_cache = await _seed_task_cache(runtime, running_id)
            project_cache = runtime.chart_renderer.charts_dir / "project" / project_id_text
            (project_cache / "dark").mkdir(parents=True, exist_ok=True)
            (project_cache / "dark" / "port_distribution.png").write_bytes(b"cache")

            global_revision_before = runtime.chart_revisions.current_revision("global", None)
            expected_active_ids = sorted([str(running_id), str(pending_id)])
            guard = await client.delete(
                f"/api/projects/{project_id_text}",
                headers=_WRITE_HEADERS,
            )
            assert guard.status_code == 409
            assert guard.json() == {
                "detail": "Project has active work",
                "active_task_count": 2,
                "active_task_ids": expected_active_ids,
            }
            async with guarded_session_factory() as session:
                assert await session.get(Project, project_id) is not None
                assert await session.get(ScanTask, running_id) is not None
                assert await session.get(ScanTask, pending_id) is not None
                assert await session.get(ScanTask, completed_id) is not None
            assert runtime.runner.process_manager.registered_step_ids()
            assert await _first_step_running(guarded_session_factory, running_id)

            forced = await client.delete(
                f"/api/projects/{project_id_text}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert forced.status_code == 204, forced.text
            assert forced.content == b""
            async with guarded_session_factory() as session:
                assert await session.get(Project, project_id) is None
                assert await session.get(ScanTask, running_id) is None
                assert await session.get(ScanTask, pending_id) is None
                assert await session.get(ScanTask, completed_id) is None
                assert await session.get(TaskStep, completed_steps[0]) is None
                assert await session.get(Finding, completed_findings[0]) is None
                assert await session.get(ScanTemplate, quick_template_id) is not None
            assert runtime.runner.process_manager.registered_step_ids() == ()
            await _wait_until(
                lambda: asyncio.to_thread(_pid_gone, running_pid),
                description="forced project child process exit",
            )
            assert not running_cache.exists()
            assert not project_cache.exists()
            assert runtime.chart_revisions.current_revision("global", None) > global_revision_before
            await asyncio.sleep(0.1)
            async with guarded_session_factory() as session:
                assert (
                    await session.scalar(
                        select(func.count(ScanTask.id)).where(ScanTask.project_id == project_id)
                    )
                    == 0
                )
                assert (
                    await session.scalar(
                        select(func.count(Finding.id)).where(Finding.project_id == project_id)
                    )
                    == 0
                )
            repeated = await client.delete(
                f"/api/projects/{project_id_text}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert repeated.status_code == 404
            assert repeated.json() == {"detail": "Project not found"}

            # Default delete cascades terminal children and findings with no active work.
            terminal_project = await _seed_project(guarded_session_factory, name="Terminal project")
            terminal_task, terminal_steps, terminal_findings = await _seed_task(
                guarded_session_factory,
                project_id=terminal_project,
                template_id=quick_template_id,
                name="Terminal task",
                status=TaskStatus.COMPLETED,
                step_count=1,
                finding_count=1,
            )
            global_before = runtime.chart_revisions.current_revision("global", None)
            terminal_delete = await client.delete(
                f"/api/projects/{terminal_project}",
                headers=_WRITE_HEADERS,
            )
            assert terminal_delete.status_code == 204
            assert terminal_delete.content == b""
            async with guarded_session_factory() as session:
                assert await session.get(Project, terminal_project) is None
                assert await session.get(ScanTask, terminal_task) is None
                assert await session.get(TaskStep, terminal_steps[0]) is None
                assert await session.get(Finding, terminal_findings[0]) is None
            assert runtime.chart_revisions.current_revision("global", None) > global_before
    finally:
        await _close_runtime(runtime)


async def test_force_delete_stop_failure_aborts_without_deletion(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    original_stop_task = runtime.runner.stop_task
    try:
        async with _client(application) as client:
            project_response = await client.post(
                "/api/projects",
                json={"name": "Failure project", "targets": [_TARGET]},
                headers=_WRITE_HEADERS,
            )
            assert project_response.status_code == 201
            project_id_text = cast(str, project_response.json()["id"])
            project_id = UUID(project_id_text)
            running_id, running_id_text = await _create_running_task(
                client,
                guarded_session_factory,
                project_id_text,
                str(quick_template_id),
                marker,
            )

            async def failing_stop(task_id: UUID) -> RunnerOperationResult:
                return RunnerOperationResult(
                    task_id=task_id,
                    outcome=RunnerOutcome.STOP_INCOMPLETE,
                    task_status=TaskStatus.RUNNING,
                    detail="stop incomplete for test",
                )

            runtime.runner.stop_task = failing_stop  # type: ignore[method-assign]
            task_force = await client.delete(
                f"/api/tasks/{running_id_text}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert task_force.status_code == 500
            assert task_force.json() == {"detail": "stop incomplete for test"}
            project_force = await client.delete(
                f"/api/projects/{project_id_text}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert project_force.status_code == 500
            assert project_force.json() == {"detail": "stop incomplete for test"}
            async with guarded_session_factory() as session:
                assert await session.get(Project, project_id) is not None
                assert await session.get(ScanTask, running_id) is not None
            assert runtime.runner.process_manager.registered_step_ids()
            assert await _first_step_running(guarded_session_factory, running_id)
    finally:
        runtime.runner.stop_task = original_stop_task  # type: ignore[method-assign]
        await _close_runtime(runtime)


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


class _PausingSession:
    def __init__(
        self,
        session: AsyncSession,
        *,
        paused: asyncio.Event,
        release: asyncio.Event,
    ) -> None:
        self._session = session
        self._paused = paused
        self._release = release

    async def get(self, entity: Any, ident: Any, *args: Any, **kwargs: Any) -> Any:
        row = await self._session.get(entity, ident, *args, **kwargs)
        current = asyncio.current_task()
        if (
            entity is ScanTask
            and current is not None
            and current.get_name() == "force-delete"
            and not self._paused.is_set()
        ):
            self._paused.set()
            await self._release.wait()
        return row

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


class _PausingSessionContext:
    def __init__(
        self,
        context: Any,
        *,
        paused: asyncio.Event,
        release: asyncio.Event,
    ) -> None:
        self._context = context
        self._paused = paused
        self._release = release

    async def __aenter__(self) -> _PausingSession:
        session = cast("AsyncSession", await self._context.__aenter__())
        return _PausingSession(session, paused=self._paused, release=self._release)

    async def __aexit__(self, *args: Any) -> Any:
        return await self._context.__aexit__(*args)


class _PausingSessionFactory:
    def __init__(self, inner: async_sessionmaker[AsyncSession]) -> None:
        self._inner = inner
        self.paused = asyncio.Event()
        self.release = asyncio.Event()

    def __call__(self, *args: Any, **kwargs: Any) -> _PausingSessionContext:
        return _PausingSessionContext(
            self._inner(*args, **kwargs),
            paused=self.paused,
            release=self.release,
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


async def test_task_create_and_edit_survive_concurrent_template_delete(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, _marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    project_id = await _seed_project(guarded_session_factory, name="Template race project")
    existing_task_id, _existing_steps, _ = await _seed_task(
        guarded_session_factory,
        project_id=project_id,
        template_id=quick_template_id,
        name="Template race existing task",
        status=TaskStatus.COMPLETED,
    )
    try:
        async with _client(application) as client:
            create_template_id = await _seed_template(
                guarded_session_factory,
                name="Race create template",
                config=_QUICK_CONFIG,
            )
            create_response: httpx.Response | None = None
            async with guarded_session_factory() as delete_session:
                await delete_session.execute(
                    text("DELETE FROM scan_templates WHERE id = :id"),
                    {"id": create_template_id},
                )
                create_request = asyncio.create_task(
                    client.post(
                        f"/api/projects/{project_id}/tasks",
                        json={
                            "name": "Race created task",
                            "template_id": str(create_template_id),
                            "targets": [_TARGET],
                        },
                        headers=_WRITE_HEADERS,
                    )
                )
                try:
                    await _wait_for_lock_wait(guarded_session_factory, "FOR UPDATE")
                    assert not create_request.done()
                    await delete_session.commit()
                    create_response = await asyncio.wait_for(create_request, timeout=5.0)
                finally:
                    if not create_request.done():
                        create_request.cancel()
                        with suppress(asyncio.CancelledError):
                            await create_request
                    if delete_session.in_transaction():
                        await delete_session.rollback()
            assert create_response is not None
            assert create_response.status_code == 404, create_response.text
            assert create_response.json() == {"detail": "Template not found"}
            async with guarded_session_factory() as session:
                assert await session.get(ScanTemplate, create_template_id) is None
                assert (
                    await session.scalar(
                        select(func.count(ScanTask.id)).where(ScanTask.project_id == project_id)
                    )
                    == 1
                )

            edit_template_id = await _seed_template(
                guarded_session_factory,
                name="Race edit template",
                config=_STANDARD_CONFIG,
            )
            edit_response: httpx.Response | None = None
            async with guarded_session_factory() as delete_session:
                await delete_session.execute(
                    text("DELETE FROM scan_templates WHERE id = :id"),
                    {"id": edit_template_id},
                )
                edit_request = asyncio.create_task(
                    client.patch(
                        f"/api/tasks/{existing_task_id}",
                        json={"template_id": str(edit_template_id)},
                        headers=_WRITE_HEADERS,
                    )
                )
                try:
                    await _wait_for_lock_wait(guarded_session_factory, "FOR UPDATE")
                    assert not edit_request.done()
                    await delete_session.commit()
                    edit_response = await asyncio.wait_for(edit_request, timeout=5.0)
                finally:
                    if not edit_request.done():
                        edit_request.cancel()
                        with suppress(asyncio.CancelledError):
                            await edit_request
                    if delete_session.in_transaction():
                        await delete_session.rollback()
            assert edit_response is not None
            assert edit_response.status_code == 404, edit_response.text
            assert edit_response.json() == {"detail": "Template not found"}
            async with guarded_session_factory() as session:
                task = await session.get(ScanTask, existing_task_id)
                assert task is not None
                assert task.template_id == quick_template_id
                assert task.resolved_config == _QUICK_CONFIG
    finally:
        await _close_runtime(runtime)


async def test_force_delete_stops_running_task_and_terminates_child(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    project_id = await _seed_project(guarded_session_factory, name="Force stop race project")
    task_id, _steps, _ = await _seed_task(
        guarded_session_factory,
        project_id=project_id,
        template_id=quick_template_id,
        name="Force stop race task",
        status=TaskStatus.PENDING,
    )
    stop_calls = 0
    original_stop_task = runtime.runner.stop_task

    async def counting_stop(task_id_arg: UUID) -> RunnerOperationResult:
        nonlocal stop_calls
        stop_calls += 1
        return await original_stop_task(task_id_arg)

    runtime.runner.stop_task = counting_stop  # type: ignore[method-assign]
    try:
        launched = await runtime.runner.launch_task(task_id)
        assert launched.outcome is RunnerOutcome.OK
        await _wait_until(
            lambda: asyncio.to_thread(marker.exists),
            description="race child start",
        )
        await _wait_until(
            lambda: _first_step_running(guarded_session_factory, task_id),
            description="race step running",
        )
        running_steps = await _task_steps(guarded_session_factory, task_id)
        pid = running_steps[0].pid
        assert pid is not None
        async with _client(application) as client:
            async with asyncio.timeout(5):
                forced = await client.delete(
                    f"/api/tasks/{task_id}",
                    params={"force": "true"},
                    headers=_WRITE_HEADERS,
                )
        assert forced.status_code == 204, forced.text
        assert stop_calls == 1
        assert runtime.runner.process_manager.registered_step_ids() == ()
        await _wait_until(lambda: asyncio.to_thread(_pid_gone, pid), description="child exit")
    finally:
        runtime.runner.stop_task = original_stop_task  # type: ignore[method-assign]
        await _close_runtime(runtime)


async def test_force_delete_races_concurrent_launch_without_hanging(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    pausing_factory = _PausingSessionFactory(guarded_session_factory)
    runtime, _marker = _make_runtime(
        cast("async_sessionmaker[AsyncSession]", cast(Any, pausing_factory)),
        tmp_path,
    )
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    project_id = await _seed_project(guarded_session_factory, name="Force launch race project")
    task_id, _steps, _ = await _seed_task(
        guarded_session_factory,
        project_id=project_id,
        template_id=quick_template_id,
        name="Force launch race task",
        status=TaskStatus.PENDING,
    )
    stop_calls = 0
    original_stop_task = runtime.runner.stop_task

    async def counting_stop(task_id_arg: UUID) -> RunnerOperationResult:
        nonlocal stop_calls
        stop_calls += 1
        return await original_stop_task(task_id_arg)

    runtime.runner.stop_task = counting_stop  # type: ignore[method-assign]
    try:
        async with _client(application) as client:
            delete_request = asyncio.create_task(
                client.delete(
                    f"/api/tasks/{task_id}",
                    params={"force": "true"},
                    headers=_WRITE_HEADERS,
                ),
                name="force-delete",
            )
            launch_task: asyncio.Task[RunnerOperationResult] | None = None
            try:
                await asyncio.wait_for(pausing_factory.paused.wait(), timeout=5.0)
                launch_task = asyncio.create_task(runtime.runner.launch_task(task_id))
                await asyncio.sleep(0.15)
                pausing_factory.release.set()
                async with asyncio.timeout(10):
                    forced = await delete_request
                    launch_result = await launch_task
            finally:
                pausing_factory.release.set()
                if launch_task is not None and not launch_task.done():
                    launch_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await launch_task
                if not delete_request.done():
                    delete_request.cancel()
                    with suppress(asyncio.CancelledError):
                        await delete_request
        assert forced.status_code == 204, forced.text
        assert launch_result.outcome in {RunnerOutcome.OK, RunnerOutcome.NOT_FOUND}
        if launch_result.outcome is RunnerOutcome.OK:
            assert stop_calls >= 1
        assert runtime.runner.process_manager.registered_step_ids() == ()
        assert task_id not in set(runtime.runner.active_task_ids())
        async with guarded_session_factory() as session:
            assert await session.get(ScanTask, task_id) is None
    finally:
        runtime.runner.stop_task = original_stop_task  # type: ignore[method-assign]
        await _close_runtime(runtime)


async def test_force_delete_races_concurrent_resume_without_hanging(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    pausing_factory = _PausingSessionFactory(guarded_session_factory)
    runtime, marker = _make_runtime(
        cast("async_sessionmaker[AsyncSession]", cast(Any, pausing_factory)),
        tmp_path,
    )
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    project_id = await _seed_project(guarded_session_factory, name="Force resume race project")
    task_id, _steps, _ = await _seed_task(
        guarded_session_factory,
        project_id=project_id,
        template_id=quick_template_id,
        name="Force resume race task",
        status=TaskStatus.PENDING,
    )
    try:
        launched = await runtime.runner.launch_task(task_id)
        assert launched.outcome is RunnerOutcome.OK
        await _wait_until(
            lambda: asyncio.to_thread(marker.exists),
            description="resume race child start",
        )
        stopped = await runtime.runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.OK
        async with _client(application) as client:
            delete_request = asyncio.create_task(
                client.delete(
                    f"/api/tasks/{task_id}",
                    params={"force": "true"},
                    headers=_WRITE_HEADERS,
                ),
                name="force-delete",
            )
            resume_request: asyncio.Task[RunnerOperationResult] | None = None
            try:
                await asyncio.wait_for(pausing_factory.paused.wait(), timeout=5.0)
                resume_request = asyncio.create_task(runtime.runner.resume_task(task_id))
                await asyncio.sleep(0.15)
                pausing_factory.release.set()
                async with asyncio.timeout(10):
                    forced = await delete_request
                    resumed = await resume_request
            finally:
                pausing_factory.release.set()
                if resume_request is not None and not resume_request.done():
                    resume_request.cancel()
                    with suppress(asyncio.CancelledError):
                        await resume_request
                if not delete_request.done():
                    delete_request.cancel()
                    with suppress(asyncio.CancelledError):
                        await delete_request
        assert forced.status_code == 204, forced.text
        assert resumed.outcome in {RunnerOutcome.OK, RunnerOutcome.NOT_FOUND}
        assert runtime.runner.process_manager.registered_step_ids() == ()
        assert task_id not in set(runtime.runner.active_task_ids())
        async with guarded_session_factory() as session:
            assert await session.get(ScanTask, task_id) is None
    finally:
        await _close_runtime(runtime)


async def test_force_delete_refuses_unresolved_terminal_publication_error(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    runtime, _marker = _make_runtime(guarded_session_factory, tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    quick_template_id = await _seed_quick_template(guarded_session_factory)
    stopped_project = await _seed_project(
        guarded_session_factory,
        name="Publication stopped project",
    )
    stopped_task_id, stopped_steps, _ = await _seed_task(
        guarded_session_factory,
        project_id=stopped_project,
        template_id=quick_template_id,
        name="Stopped publication task",
        status=TaskStatus.STOPPED,
        step_count=1,
    )
    stopped_error = "terminal publication failed: stopped sink"
    runtime.runner._record_task_publication_error(stopped_task_id, stopped_error)
    failed_project = await _seed_project(
        guarded_session_factory,
        name="Publication failed project",
    )
    failed_task_id, failed_steps, _ = await _seed_task(
        guarded_session_factory,
        project_id=failed_project,
        template_id=quick_template_id,
        name="Failed publication task",
        status=TaskStatus.FAILED,
        step_count=1,
    )
    failed_error = "terminal publication failed: failed sink"
    runtime.runner._record_task_publication_error(failed_task_id, failed_error)
    try:
        async with _client(application) as client:
            task_force = await client.delete(
                f"/api/tasks/{stopped_task_id}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert task_force.status_code == 500
            assert task_force.json() == {"detail": stopped_error}
            project_force = await client.delete(
                f"/api/projects/{failed_project}",
                params={"force": "true"},
                headers=_WRITE_HEADERS,
            )
            assert project_force.status_code == 500
            assert project_force.json() == {"detail": failed_error}
        async with guarded_session_factory() as session:
            assert await session.get(Project, stopped_project) is not None
            assert await session.get(ScanTask, stopped_task_id) is not None
            assert await session.get(TaskStep, stopped_steps[0]) is not None
            assert await session.get(Project, failed_project) is not None
            assert await session.get(ScanTask, failed_task_id) is not None
            assert await session.get(TaskStep, failed_steps[0]) is not None
    finally:
        runtime.runner._task_publication_errors.pop(stopped_task_id, None)
        runtime.runner._task_publication_errors.pop(failed_task_id, None)
        await _close_runtime(runtime)
