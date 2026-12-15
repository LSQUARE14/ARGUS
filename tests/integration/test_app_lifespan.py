"""Integration coverage for row 2.10 application lifespan and runtime startup/shutdown."""

from __future__ import annotations

import asyncio
import io
import json
import os
import signal
import sys
from collections.abc import AsyncIterator
from contextlib import redirect_stderr, suppress
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
import yaml
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.charts import ChartPublication, ChartRenderer, ScopeType
from app.db import session as db_session
from app.main import create_app
from app.models.enums import (
    ChartName,
    ExecutionMode,
    FindingType,
    Severity,
    TaskStatus,
    ToolName,
)
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.orchestrator.process_manager import ProcessManager
from app.reporting_task_stream import TaskStreamOverflowError
from app.runtime import AppRuntime, build_runtime
from app.scanners.base import BaseScanner
from app.schemas.analytics import ChartsUpdatedEvent, TaskStatusEvent
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS

pytestmark = pytest.mark.usefixtures("schema_at_head")

_ROOT = Path(__file__).resolve().parents[2]
_UI_ROOTS = (_ROOT / "app" / "templates", _ROOT / "app" / "static")
_COMPOSE_FILE = _ROOT / "docker-compose.yml"
_TARGET = "lifespan-wiring.example.invalid"

_EXPECTED_PATHS = {
    "/health",
    "/api/projects",
    "/api/projects/{project_id}",
    "/api/projects/{project_id}/pending-review",
    "/api/dashboard/analytics",
    "/api/projects/{project_id}/analytics",
    "/api/tasks/{task_id}/analytics",
    "/api/projects/{project_id}/export",
    "/api/tasks/{task_id}/export",
    "/api/dashboard/charts/{chart_name}",
    "/api/projects/{project_id}/charts/{chart_name}",
    "/api/tasks/{task_id}/charts/{chart_name}",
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

_CHILD_SCRIPT = r"""
import os
import signal
import sys
import time
from pathlib import Path


def emit(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


mode = sys.argv[1]
if mode == "term_finding":
    marker = Path(sys.argv[2])
    line = sys.argv[3]
    def handle(signum, frame):
        del signum, frame
        emit(line)
        (marker.parent / "terminated").write_text("1", encoding="utf-8")
        os._exit(0)
    signal.signal(signal.SIGTERM, handle)
    marker.write_text(str(os.getpid()), encoding="utf-8")
    while True:
        time.sleep(0.05)
else:
    raise SystemExit(2)
"""


def _ui_paths() -> set[Path]:
    paths: set[Path] = set()
    for root in _UI_ROOTS:
        if root.exists():
            paths.update(root.rglob("*"))
    return paths


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


def _parse_structured_logs(stream: io.StringIO) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in stream.getvalue().splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _finding_line(port: int, title: str) -> str:
    return f"PORT|{_TARGET}|{port}|{title}|high"


class _TestScanner(BaseScanner):
    def __init__(self, command: list[str]) -> None:
        super().__init__()
        self.tool_name = ToolName.NMAP.value
        self._command = command

    def validate_options(self, config: Any) -> None:
        del config

    def normalize_targets(self, targets: list[str]) -> list[str]:
        return list(targets)

    def build_command(
        self,
        targets: list[str],
        config: Any,
        target_file: Path | None = None,
    ) -> list[str]:
        del targets, config, target_file
        return list(self._command)

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        parts = line.split("|")
        if parts[0] != "PORT" or len(parts) < 5:
            return []
        host, port_text, title, severity_text = parts[1:5]
        port = int(port_text)
        return [
            FindingCreate(
                step_id=UUID(step_id),
                tool_name=ToolName.NMAP,
                finding_type=FindingType.PORT,
                target=host,
                title=title,
                severity=Severity(severity_text),
                port=port,
                protocol="tcp",
                details={},
                raw_line=line,
                dedup_key=BaseScanner.compute_dedup_key(
                    ToolName.NMAP.value, FindingType.PORT.value, host, f"{port}/tcp"
                ),
            )
        ]


class _RecordingRenderer(ChartRenderer):
    def __init__(self, charts_dir: Path, order: list[str]) -> None:
        super().__init__(charts_dir)
        self._order = order

    async def render_scope(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Any,
        *,
        revision: int,
        generation: int | None = None,
        final: bool = False,
    ) -> ChartPublication:
        publication = await super().render_scope(
            scope_type,
            scope_id,
            findings,
            revision=revision,
            generation=generation,
            final=final,
        )
        if publication.published:
            self._order.append(f"render:{scope_type}:{'final' if final else 'live'}")
        return publication


async def _create_task(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    task_status: TaskStatus = TaskStatus.PENDING,
    step_status: TaskStatus = TaskStatus.PENDING,
    pid: int | None = None,
    pgid: int | None = None,
    paused_at: Any = None,
    name: str = "lifespan task",
) -> tuple[UUID, UUID, UUID]:
    async with session_factory() as session:
        project = Project(
            id=uuid4(),
            name=f"{name} project",
            targets=[_TARGET],
            authorized_confirmed=True,
        )
        session.add(project)
        await session.flush()
        task = ScanTask(
            id=uuid4(),
            project_id=project.id,
            name=name,
            targets=[_TARGET],
            execution_mode=ExecutionMode.SEQUENTIAL,
            chain_discovered_assets=False,
            resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            status=task_status,
            paused_at=paused_at,
        )
        session.add(task)
        await session.flush()
        step = TaskStep(
            id=uuid4(),
            task_id=task.id,
            tool_name=ToolName.NMAP,
            step_order=0,
            input_targets=[_TARGET],
            status=step_status,
            pid=pid,
            pgid=pgid,
            checkpoint_data={},
        )
        session.add(step)
        await session.flush()
        await session.commit()
        return project.id, task.id, step.id


async def _wait_path(path: Path) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 15.0
    while loop.time() < deadline:
        if await asyncio.to_thread(path.exists):
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"timed out waiting for {path}")


async def _wait_running_process(
    session_factory: async_sessionmaker[AsyncSession],
    step_id: UUID,
) -> tuple[int, int]:
    async with asyncio.timeout(15.0):
        while True:
            async with session_factory() as session:
                step = await session.get(TaskStep, step_id)
                assert step is not None
                if step.status is TaskStatus.RUNNING and step.pid and step.pgid:
                    return step.pid, step.pgid
            await asyncio.sleep(0.02)


def test_routes_register_all_pages_partials_api_and_health(tmp_path: Path) -> None:
    before_ui = _ui_paths()
    application = create_app(
        runtime_factory=lambda: build_runtime(
            session_factory=db_session.async_session_maker,
            charts_dir=tmp_path / "charts",
        )
    )
    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])
    assert set(paths) >= _EXPECTED_PATHS
    assert set(paths["/api/projects"]) == {"get", "post"}
    assert set(paths["/api/projects/{project_id}"]) == {"get", "patch", "delete"}
    assert set(paths["/health"]) == {"get"}
    assert set(paths["/partials/tasks/{task_id}/stream"]) == {"get"}

    async def check_health() -> httpx.Response:
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            return await client.get("/health")

    response = asyncio.run(check_health())
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert _ui_paths() == before_ui


async def test_startup_seeds_presets_idempotently_and_preserves_operator_edits(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    before_ui = _ui_paths()
    charts_dir = tmp_path / "charts"
    runtimes: list[AppRuntime] = []

    def make_runtime() -> AppRuntime:
        runtime = build_runtime(
            session_factory=guarded_session_factory,
            charts_dir=charts_dir,
        )
        runtimes.append(runtime)
        return runtime

    first_app = create_app(runtime_factory=make_runtime)
    async with first_app.router.lifespan_context(first_app):
        pass
    async with guarded_session_factory() as session:
        presets = (
            await session.scalars(select(ScanTemplate).where(ScanTemplate.is_preset.is_(True)))
        ).all()
        assert {template.name for template in presets} == set(PRESET_CONFIGS)
        assert len(presets) == len(PRESET_CONFIGS)
        edited = presets[0]
        edited.tool_configs = {}
        session.add(
            ScanTemplate(
                id=uuid4(),
                name="Operator custom template",
                is_preset=False,
                tool_configs=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            )
        )
        await session.commit()
        edited_id = edited.id
        count_before = len(presets)

    second_app = create_app(runtime_factory=make_runtime)
    async with second_app.router.lifespan_context(second_app):
        pass
    async with guarded_session_factory() as session:
        rows = (await session.scalars(select(ScanTemplate))).all()
        assert len(rows) == count_before + 1
        presets = [template for template in rows if template.is_preset]
        assert len(presets) == len(PRESET_CONFIGS)
        edited = await session.get(ScanTemplate, edited_id)
        assert edited is not None
        assert edited.tool_configs == {}
        custom = next(t for t in rows if t.name == "Operator custom template")
        assert custom.is_preset is False
    assert all(runtime.chart_coordinator.closed for runtime in runtimes)
    assert _ui_paths() == before_ui


async def test_startup_reconciles_orphaned_running_and_pausing_tasks(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    before_ui = _ui_paths()
    project_id, running_id, running_step_id = await _create_task(
        guarded_session_factory,
        task_status=TaskStatus.RUNNING,
        step_status=TaskStatus.RUNNING,
        pid=11111,
        pgid=11111,
        name="orphan running",
    )
    pausing_id, pausing_step_id = await _orphan_extra_task(guarded_session_factory, project_id)
    _, completed_id, completed_step_id = await _create_task(
        guarded_session_factory,
        task_status=TaskStatus.COMPLETED,
        step_status=TaskStatus.COMPLETED,
        pid=33333,
        pgid=33333,
        name="completed task",
    )
    runtime = build_runtime(
        session_factory=guarded_session_factory,
        charts_dir=tmp_path / "charts",
    )
    application = create_app(runtime_factory=lambda: runtime)
    stream = io.StringIO()
    with redirect_stderr(stream):
        async with application.router.lifespan_context(application):
            pass

    async with guarded_session_factory() as session:
        for task_id, step_id in (
            (running_id, running_step_id),
            (pausing_id, pausing_step_id),
        ):
            task = await session.get(ScanTask, task_id)
            step = await session.get(TaskStep, step_id)
            assert task is not None and step is not None
            assert task.status is TaskStatus.PAUSED
            assert task.paused_at is not None
            assert step.status is TaskStatus.PAUSED
            assert step.pid is None and step.pgid is None
        completed = await session.get(ScanTask, completed_id)
        completed_step = await session.get(TaskStep, completed_step_id)
        assert completed is not None and completed.status is TaskStatus.COMPLETED
        assert completed_step is not None and completed_step.pid == 33333
        assert completed_step.pgid == 33333

    records = _parse_structured_logs(stream)
    startup = next(record for record in records if record.get("event") == "application.startup")
    assert startup["task_id"] is None
    assert startup["step_id"] is None
    assert startup["reconciled_count"] == 2
    assert set(startup["reconciled_task_ids"]) == {str(running_id), str(pausing_id)}
    assert _ui_paths() == before_ui


async def _orphan_extra_task(
    session_factory: async_sessionmaker[AsyncSession], project_id: UUID
) -> tuple[UUID, UUID]:
    async with session_factory() as session:
        task = ScanTask(
            id=uuid4(),
            project_id=project_id,
            name="orphan pausing",
            targets=[_TARGET],
            execution_mode=ExecutionMode.SEQUENTIAL,
            chain_discovered_assets=False,
            resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            status=TaskStatus.PAUSING,
        )
        session.add(task)
        await session.flush()
        step = TaskStep(
            id=uuid4(),
            task_id=task.id,
            tool_name=ToolName.NMAP,
            step_order=0,
            input_targets=[_TARGET],
            status=TaskStatus.PAUSING,
            pid=22222,
            pgid=22222,
            checkpoint_data={},
        )
        session.add(step)
        await session.commit()
        return task.id, step.id


def test_compose_app_port_publishes_only_to_loopback() -> None:
    compose = cast("dict[str, Any]", yaml.safe_load(_COMPOSE_FILE.read_text(encoding="utf-8")))
    ports = cast("list[Any]", compose["services"]["app"]["ports"])
    assert len(ports) == 1
    binding = ports[0]
    if isinstance(binding, str):
        parts = binding.split(":")
        assert len(parts) == 3
        host_ip, host_port, container_port = parts
    else:
        mapping = cast("dict[str, Any]", binding)
        host_ip = mapping.get("host_ip")
        host_port = str(mapping.get("published"))
        container_port = str(mapping.get("target"))
    assert host_ip == "127.0.0.1"
    assert (host_port, container_port) == ("8000", "8000")


async def test_shutdown_stops_active_task_finalizes_and_drains_charts(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    before_ui = _ui_paths()
    project_id, task_id, step_id = await _create_task(
        guarded_session_factory,
        name="active shutdown task",
    )
    marker = tmp_path / "markers" / "child-started"
    marker.parent.mkdir()
    child_command = [
        sys.executable,
        "-I",
        "-c",
        _CHILD_SCRIPT,
        "term_finding",
        str(marker),
        _finding_line(443, "Stopped finding"),
    ]
    scanner = _TestScanner(child_command)
    order: list[str] = []
    renderer = _RecordingRenderer(tmp_path / "charts", order)
    runtime = build_runtime(
        session_factory=guarded_session_factory,
        chart_renderer=renderer,
        scanner_resolver=lambda _tool: scanner,
        process_manager=ProcessManager(stop_grace_seconds=0.5),
        chart_throttle_seconds=60.0,
        chart_finding_threshold=100,
        reader_drain_seconds=3.0,
        batch_commit_ms=20,
    )
    original_stop_all = runtime.runner.stop_all

    async def record_stop_all() -> Any:
        order.append("stop_all.start")
        results = await original_stop_all()
        order.append("stop_all.end")
        return results

    original_close = runtime.chart_coordinator.close

    async def record_close() -> None:
        order.append("coordinator.close.start")
        await asyncio.sleep(0.05)
        await original_close()
        order.append("coordinator.close.end")

    original_feed_close = runtime.task_feed.close

    def record_feed_close() -> None:
        order.append("feed.close")
        original_feed_close()

    original_bus_close = runtime.event_bus.close

    def record_bus_close() -> None:
        order.append("event_bus.close")
        original_bus_close()

    runtime.runner.stop_all = record_stop_all
    runtime.chart_coordinator.close = record_close
    runtime.task_feed.close = record_feed_close
    runtime.event_bus.close = record_bus_close
    application = create_app(runtime_factory=lambda: runtime)
    stream = io.StringIO()
    captured_events: list[Any] = []
    consumer_task: asyncio.Task[None] | None = None
    pid: int | None = None
    pgid: int | None = None
    try:
        with redirect_stderr(stream):
            lifespan = application.router.lifespan_context(application)
            await lifespan.__aenter__()
            connection_cm = runtime.task_feed.open(task_id)
            connection = await connection_cm.__aenter__()
            assert connection is not None
            snapshot = connection.snapshot
            assert snapshot.task_id == task_id
            assert snapshot.task.status is TaskStatus.PENDING

            async def consume() -> None:
                collected: list[Any] = []
                with suppress(TaskStreamOverflowError):
                    async for delta in connection:
                        collected.append(delta)  # noqa: PERF401 - incremental drain before close
                captured_events.extend(collected)

            consumer_task = asyncio.create_task(consume())
            launch = await runtime.runner.launch_task(task_id)
            assert launch.accepted
            await _wait_path(marker)
            pid, pgid = await _wait_running_process(guarded_session_factory, step_id)
            assert os.kill(pid, 0) is None
            await lifespan.__aexit__(None, None, None)
            await asyncio.wait_for(consumer_task, timeout=5.0)
            await connection_cm.__aexit__(None, None, None)
    finally:
        if pid is not None and pgid is not None:
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(pgid, signal.SIGKILL)
        if consumer_task is not None and not consumer_task.done():
            consumer_task.cancel()
            await asyncio.gather(consumer_task, return_exceptions=True)

    async with guarded_session_factory() as session:
        task = await session.get(ScanTask, task_id)
        step = await session.get(TaskStep, step_id)
        assert task is not None and step is not None
        assert task.status is TaskStatus.STOPPED
        assert task.completed_at is not None
        assert step.status is TaskStatus.STOPPED
        assert step.pid is None and step.pgid is None
        finding = await session.scalar(select(Finding).where(Finding.task_id == task_id))
        assert finding is not None
        assert finding.title == "Stopped finding"
        assert "operator_intent" not in (step.checkpoint_data or {})

    assert pid is not None and pgid is not None
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    with pytest.raises(ProcessLookupError):
        os.killpg(pgid, 0)

    assert runtime.chart_coordinator.closed is True
    assert runtime.task_feed._tasks == {}
    assert runtime.event_bus.subscriber_count() == 0
    assert order.index("stop_all.start") < order.index("stop_all.end")
    assert order.index("stop_all.end") < order.index("coordinator.close.start")
    assert order.index("coordinator.close.start") < order.index("coordinator.close.end")
    assert order.index("coordinator.close.end") < order.index("feed.close")
    assert order.index("coordinator.close.end") < order.index("event_bus.close")
    assert order.index("render:task:final") < order.index("coordinator.close.start")
    assert order.index("render:project:final") < order.index("coordinator.close.start")
    assert order.index("coordinator.close.start") < order.index("render:global:live")
    assert order.index("render:global:live") < order.index("coordinator.close.end")

    task_chart = renderer.chart_path("task", task_id, "dark", ChartName.PORT_DISTRIBUTION)
    project_chart = renderer.chart_path("project", project_id, "dark", ChartName.PORT_DISTRIBUTION)
    global_chart = renderer.chart_path("global", None, "dark", ChartName.PORT_DISTRIBUTION)
    assert task_chart.is_file()
    assert project_chart.is_file()
    assert global_chart.is_file()

    status_events = [event for event in captured_events if isinstance(event, TaskStatusEvent)]
    assert any(event.status is TaskStatus.STOPPED for event in status_events)
    chart_events = [event for event in captured_events if isinstance(event, ChartsUpdatedEvent)]
    assert chart_events
    final_chart_event = next(
        event
        for event in chart_events
        if all(
            renderer.chart_path("task", task_id, artifact.theme, artifact.chart).stat().st_mtime_ns
            == artifact.file_version
            for artifact in event.chart_artifacts
        )
    )
    assert final_chart_event.scope_id == task_id
    assert final_chart_event.artifact_input_revision == (final_chart_event.current_data_revision)

    records = _parse_structured_logs(stream)
    startup = next(record for record in records if record.get("event") == "application.startup")
    shutdown = next(record for record in records if record.get("event") == "application.shutdown")
    assert startup["task_id"] is None and startup["step_id"] is None
    assert shutdown["task_id"] is None and shutdown["step_id"] is None
    assert shutdown["stopped_task_count"] == 1
    assert shutdown["shutdown_failed"] is False
    assert _ui_paths() == before_ui
