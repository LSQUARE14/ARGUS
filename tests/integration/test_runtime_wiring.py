"""Integration evidence for row 2.7 runtime sink wiring and snapshot ordering."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import aclosing
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import Field, TypeAdapter
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import Message, Scope

from app.analytics.charts import ChartRenderer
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
from app.orchestrator.events import EventBus
from app.orchestrator.runner import RunnerOutcome, TaskRunnerError
from app.reporting_task_live import StoredTaskSnapshotLoader
from app.reporting_task_stream import TaskStreamDelta
from app.runtime import AppRuntime, build_runtime
from app.scanners.base import BaseScanner
from app.schemas.analytics import (
    ChartsUpdatedEvent,
    NewFindingEvent,
    StepStatusEvent,
    TaskSnapshotEvent,
    TaskStatusEvent,
)
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS

pytestmark = pytest.mark.usefixtures("schema_at_head")

_TARGET = "runtime-wiring.example.invalid"
_DELTA = TypeAdapter(Annotated[TaskStreamDelta, Field(discriminator="event")])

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
if mode == "lines":
    for line in sys.argv[2:]:
        emit(line)
elif mode == "phased":
    root = Path(sys.argv[2])
    for index, line in enumerate(sys.argv[3:]):
        emit(line)
        (root / f"emitted-{index}").write_text("1", encoding="utf-8")
        deadline = time.monotonic() + 20.0
        while not (root / f"release-{index}").exists():
            if time.monotonic() > deadline:
                sys.exit(4)
            time.sleep(0.01)
elif mode == "term":
    started = Path(sys.argv[2])
    line = sys.argv[3]
    def handle(signum, frame):
        del signum, frame
        emit(line)
        (started.parent / "terminated").write_text("1", encoding="utf-8")
        os._exit(0)
    signal.signal(signal.SIGTERM, handle)
    started.write_text("1", encoding="utf-8")
    while True:
        time.sleep(0.05)
elif mode == "wait_release":
    root = Path(sys.argv[2])
    for line in sys.argv[3:]:
        emit(line)
    (root / "emitted").write_text("1", encoding="utf-8")
    deadline = time.monotonic() + 20.0
    while not (root / "release").exists():
        if time.monotonic() > deadline:
            sys.exit(4)
        time.sleep(0.01)
else:
    raise SystemExit(2)
"""


def _child(*args: str) -> list[str]:
    return [sys.executable, "-I", "-c", _CHILD_SCRIPT, *args]


def _parse_line(line: str, step_id: str) -> list[FindingCreate]:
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
                ToolName.NMAP.value,
                FindingType.PORT.value,
                host,
                f"{port}/tcp",
            ),
        )
    ]


class _FailingEventBus(EventBus):
    def publish(self, task_id: UUID, event: object) -> int:
        if isinstance(event, NewFindingEvent):
            raise RuntimeError("event bus unavailable")
        return super().publish(task_id, event)


class _TestScanner(BaseScanner):
    def __init__(self, tool_name: ToolName, builder: Callable[[], list[str]]) -> None:
        super().__init__()
        self.tool_name = tool_name.value
        self._builder = builder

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
        return self._builder()

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        return _parse_line(line, step_id)


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


async def _create_task_in_project(
    session_factory: async_sessionmaker[AsyncSession],
    project_id: UUID,
    name: str,
) -> UUID:
    async with session_factory() as session:
        task = ScanTask(
            id=uuid4(),
            project_id=project_id,
            name=name,
            targets=[_TARGET],
            execution_mode=ExecutionMode.SEQUENTIAL,
            chain_discovered_assets=False,
            resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            status=TaskStatus.PENDING,
        )
        session.add(task)
        await session.flush()
        session.add(
            TaskStep(
                id=uuid4(),
                task_id=task.id,
                tool_name=ToolName.NMAP,
                step_order=0,
                input_targets=[_TARGET],
                status=TaskStatus.PENDING,
                checkpoint_data={},
            )
        )
        await session.commit()
        return task.id


async def _create_scope(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    tool_name: ToolName = ToolName.NMAP,
    name: str = "runtime task",
) -> _Scope:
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
            status=TaskStatus.PENDING,
        )
        session.add(task)
        await session.flush()
        step = TaskStep(
            id=uuid4(),
            task_id=task.id,
            tool_name=tool_name,
            step_order=0,
            input_targets=[_TARGET],
            status=TaskStatus.PENDING,
            checkpoint_data={},
        )
        session.add(step)
        await session.flush()
        await session.commit()
        return _Scope(project_id=project.id, task_id=task.id, step_id=step.id)


def _runtime(
    session_factory: async_sessionmaker[AsyncSession],
    charts_dir: Path,
    builder: Callable[[], list[str]],
    *,
    snapshot_loader: Callable[[UUID, int], Any] | None = None,
    event_bus: EventBus | None = None,
) -> AppRuntime:
    scanner = _TestScanner(ToolName.NMAP, builder)
    return build_runtime(
        session_factory=session_factory,
        charts_dir=charts_dir,
        scanner_resolver=lambda _tool: scanner,
        snapshot_loader=snapshot_loader,
        event_bus=event_bus,
        chart_throttle_seconds=0.05,
        chart_finding_threshold=1,
        batch_commit_ms=20,
        reader_drain_seconds=5.0,
        queue_capacity=128,
    )


async def _wait_path(path: Path) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 15.0
    while loop.time() < deadline:
        if await asyncio.to_thread(path.exists):
            return
        await asyncio.sleep(0.01)
    raise AssertionError(f"timed out waiting for {path}")


async def _wait_feed_idle(runtime: AppRuntime) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 5.0
    while loop.time() < deadline:
        if not runtime.task_feed._tasks:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("task feed did not release idle subscriptions")


async def _wait_stream_frames(stream: _AsgiStream, count: int) -> list[bytes]:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 15.0
    while loop.time() < deadline:
        frames = stream.frames()
        if len(frames) >= count:
            return frames
        await asyncio.sleep(0.01)
    raise AssertionError("timed out waiting for SSE frames")


async def _next_delta(iterator: AsyncIterator[TaskStreamDelta]) -> TaskStreamDelta:
    async with asyncio.timeout(20.0):
        return await anext(iterator)


async def _db_task_status(
    session_factory: async_sessionmaker[AsyncSession], task_id: UUID
) -> TaskStatus:
    async with session_factory() as session:
        status = await session.scalar(select(ScanTask.status).where(ScanTask.id == task_id))
    assert status is not None
    return status


async def _db_step_status(
    session_factory: async_sessionmaker[AsyncSession], step_id: UUID
) -> TaskStatus:
    async with session_factory() as session:
        status = await session.scalar(select(TaskStep.status).where(TaskStep.id == step_id))
    assert status is not None
    return status


async def _db_finding_title(
    session_factory: async_sessionmaker[AsyncSession], finding_id: UUID
) -> str | None:
    async with session_factory() as session:
        return await session.scalar(select(Finding.title).where(Finding.id == finding_id))


def _artifact_versions_match_disk(
    renderer: ChartRenderer,
    task_id: UUID,
    event: ChartsUpdatedEvent,
) -> bool:
    if not event.chart_artifacts:
        return False
    for artifact in event.chart_artifacts:
        path = renderer.chart_path("task", task_id, artifact.theme, artifact.chart)
        if not path.is_file() or path.stat().st_mtime_ns != artifact.file_version:
            return False
    return True


async def _assert_event_matches_committed_database(
    event: TaskStreamDelta,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    if isinstance(event, NewFindingEvent):
        assert await _db_finding_title(session_factory, event.finding.id) == event.finding.title
    elif isinstance(event, TaskStatusEvent):
        assert await _db_task_status(session_factory, event.task_id) is event.status
    elif isinstance(event, StepStatusEvent):
        assert await _db_step_status(session_factory, event.step_id) is event.status


async def test_runner_commits_publish_ordered_typed_deltas_and_final_charts(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory)
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child(
            "lines",
            f"PORT|{_TARGET}|443|HTTPS ready|high",
            f"PORT|{_TARGET}|80|HTTP ready|medium",
        ),
    )
    mark_calls: list[tuple[str, UUID | None, int, int]] = []
    original_mark = runtime.chart_coordinator.mark_dirty

    def recording_mark(
        scope_type: str,
        scope_id: UUID | None,
        *,
        revision: int,
        finding_count: int = 1,
    ) -> None:
        mark_calls.append((scope_type, scope_id, revision, finding_count))
        original_mark(
            scope_type,
            scope_id,
            revision=revision,
            finding_count=finding_count,
        )

    runtime.chart_coordinator.mark_dirty = recording_mark
    bus_subscription = runtime.event_bus.subscribe(scope.task_id)
    received: list[TaskStreamDelta] = []
    try:
        async with runtime.task_feed.open(scope.task_id) as connection:
            assert connection is not None
            snapshot = connection.snapshot
            assert snapshot.event == "snapshot"
            assert snapshot.task.status is TaskStatus.PENDING
            assert snapshot.snapshot_cursor == 0
            assert snapshot.steps[0].allowed_actions == []
            async with aclosing(connection.__aiter__()) as deltas:
                launch = await runtime.runner.launch_task(scope.task_id)
                assert launch.accepted
                terminal_seen = False
                while not terminal_seen:
                    delta = await _next_delta(deltas)
                    await _assert_event_matches_committed_database(delta, guarded_session_factory)
                    assert delta.cursor > snapshot.snapshot_cursor
                    if received:
                        assert delta.cursor > received[-1].cursor
                    received.append(delta)
                    if isinstance(delta, TaskStatusEvent) and delta.status is TaskStatus.COMPLETED:
                        terminal_seen = True

                await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
                final_chart_event: ChartsUpdatedEvent | None = None
                while final_chart_event is None:
                    try:
                        delta = await asyncio.wait_for(anext(deltas), timeout=2.0)
                    except TimeoutError:
                        break
                    received.append(delta)
                    if isinstance(delta, ChartsUpdatedEvent) and _artifact_versions_match_disk(
                        runtime.chart_renderer, scope.task_id, delta
                    ):
                        final_chart_event = delta
                assert final_chart_event is not None
                assert final_chart_event.artifact_input_revision == (
                    final_chart_event.current_data_revision
                )
                assert final_chart_event.scope_type == "task"
                assert final_chart_event.scope_id == scope.task_id
                assert final_chart_event.chart_urls
                assert len(final_chart_event.chart_artifacts) == 8
                terminal_index = next(
                    index
                    for index, event in enumerate(received)
                    if isinstance(event, TaskStatusEvent) and event.status is TaskStatus.COMPLETED
                )
                final_index = received.index(final_chart_event)
                assert final_index > terminal_index
                async with asyncio.timeout(2.0):
                    bus_events = [
                        cast(TaskStreamDelta, await bus_subscription.get()) for _ in received
                    ]
                assert bus_subscription.pending == 0
                assert [type(event) for event in bus_events] == [type(event) for event in received]
                assert [event.model_dump() for event in bus_events] == [
                    event.model_dump() for event in received
                ]
    finally:
        bus_subscription.close()
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()

    kinds = [event.event for event in received]
    assert "new-finding" in kinds
    assert "task-status" in kinds
    assert "step-status" in kinds
    assert "charts-updated" in kinds
    assert sum(isinstance(event, NewFindingEvent) for event in received) == 2
    task_status_events = [event for event in received if isinstance(event, TaskStatusEvent)]
    assert any(
        event.status is TaskStatus.RUNNING and not event.can_export for event in task_status_events
    )
    assert any(
        event.status is TaskStatus.COMPLETED and event.can_export for event in task_status_events
    )
    assert all(event.task_id == scope.task_id for event in received)
    marked_scopes = {(scope_type, scope_id) for scope_type, scope_id, _, _ in mark_calls}
    assert ("task", scope.task_id) in marked_scopes
    assert ("project", scope.project_id) in marked_scopes
    assert ("global", None) in marked_scopes
    assert sum(count for scope_type, _, _, count in mark_calls if scope_type == "task") == 2

    project_chart = runtime.chart_renderer.chart_path(
        "project", scope.project_id, "dark", ChartName.PORT_DISTRIBUTION
    )
    assert project_chart.is_file()

    async with runtime.task_feed.open(scope.task_id) as after:
        assert after is not None
        assert after.snapshot.task.status is TaskStatus.COMPLETED
        assert after.snapshot.can_export is True
        assert after.snapshot.task.findings_count == 2
        assert after.snapshot.allowed_actions == ["restart"]
        assert after.snapshot.steps[0].allowed_actions == ["restart"]
        assert len(after.snapshot.findings) == 2


async def test_dynamic_charts_regenerate_while_running_and_terminal_finalizes(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory)
    barriers = tmp_path / "barriers"
    barriers.mkdir()
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child(
            "phased",
            str(barriers),
            f"PORT|{_TARGET}|443|HTTPS live|high",
            f"PORT|{_TARGET}|80|HTTP live|medium",
        ),
    )
    application = create_app(runtime_factory=lambda: runtime)
    client_transport = httpx.ASGITransport(app=application)
    first_chart_revision: int | None = None
    second_chart_revision: int | None = None
    try:
        async with httpx.AsyncClient(transport=client_transport, base_url="http://test") as client:
            async with runtime.task_feed.open(scope.task_id) as connection:
                assert connection is not None
                snapshot = connection.snapshot
                initial_versions = {
                    (artifact.chart, artifact.theme): artifact.file_version
                    for artifact in snapshot.chart_artifacts
                }
                assert initial_versions
                async with aclosing(connection.__aiter__()) as deltas:
                    launch = await runtime.runner.launch_task(scope.task_id)
                    assert launch.accepted
                    first_finding_seen = False
                    first_chart_event: ChartsUpdatedEvent | None = None
                    while first_chart_event is None:
                        delta = await _next_delta(deltas)
                        await _assert_event_matches_committed_database(
                            delta, guarded_session_factory
                        )
                        if isinstance(delta, NewFindingEvent):
                            first_finding_seen = True
                        if isinstance(delta, ChartsUpdatedEvent):
                            first_chart_event = delta
                    assert first_finding_seen
                    assert (
                        await _db_task_status(guarded_session_factory, scope.task_id)
                        is TaskStatus.RUNNING
                    )
                    assert first_chart_event.current_data_revision == (
                        snapshot.current_data_revision + 1
                    )
                    assert first_chart_event.artifact_input_revision == (
                        first_chart_event.current_data_revision
                    )
                    assert _artifact_versions_match_disk(
                        runtime.chart_renderer, scope.task_id, first_chart_event
                    )
                    assert any(
                        artifact.file_version != initial_versions[(artifact.chart, artifact.theme)]
                        for artifact in first_chart_event.chart_artifacts
                    )
                    first_chart_revision = first_chart_event.current_data_revision
                    presentation = await runtime.stored_chart_service.presentation(
                        "task", scope.task_id, "dark"
                    )
                    assert presentation.current_data_revision == first_chart_revision
                    assert presentation.artifact_input_revision == first_chart_revision
                    assert presentation.cache_version == first_chart_event.cache_version
                    url = first_chart_event.chart_urls[ChartName.SEVERITY_BREAKDOWN]
                    response = await client.get(url)
                    assert response.status_code == 200
                    artifact = next(
                        item
                        for item in first_chart_event.chart_artifacts
                        if item.chart is ChartName.SEVERITY_BREAKDOWN and item.theme == "dark"
                    )
                    path = runtime.chart_renderer.chart_path(
                        "task", scope.task_id, "dark", ChartName.SEVERITY_BREAKDOWN
                    )
                    assert response.content == path.read_bytes()
                    assert artifact.file_version == path.stat().st_mtime_ns

                    await _wait_path(barriers / "emitted-0")
                    (barriers / "release-0").write_text("1", encoding="utf-8")
                    second_finding_seen = False
                    second_chart_event: ChartsUpdatedEvent | None = None
                    while second_chart_event is None:
                        delta = await _next_delta(deltas)
                        await _assert_event_matches_committed_database(
                            delta, guarded_session_factory
                        )
                        if isinstance(delta, NewFindingEvent):
                            second_finding_seen = True
                        if isinstance(delta, ChartsUpdatedEvent):
                            second_chart_event = delta
                    assert second_finding_seen
                    assert (
                        await _db_task_status(guarded_session_factory, scope.task_id)
                        is TaskStatus.RUNNING
                    )
                    assert second_chart_event.current_data_revision == (first_chart_revision + 1)
                    second_chart_revision = second_chart_event.current_data_revision
                    assert _artifact_versions_match_disk(
                        runtime.chart_renderer, scope.task_id, second_chart_event
                    )
                    assert second_chart_event.cache_version != first_chart_event.cache_version

                    await _wait_path(barriers / "emitted-1")
                    (barriers / "release-1").write_text("1", encoding="utf-8")
                    while True:
                        delta = await _next_delta(deltas)
                        await _assert_event_matches_committed_database(
                            delta, guarded_session_factory
                        )
                        if (
                            isinstance(delta, TaskStatusEvent)
                            and delta.status is TaskStatus.COMPLETED
                        ):
                            break
                    await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
                    final_event: ChartsUpdatedEvent | None = None
                    while final_event is None:
                        try:
                            delta = await asyncio.wait_for(anext(deltas), timeout=2.0)
                        except TimeoutError:
                            break
                        if isinstance(delta, ChartsUpdatedEvent) and (
                            _artifact_versions_match_disk(
                                runtime.chart_renderer, scope.task_id, delta
                            )
                        ):
                            final_event = delta
                    assert final_event is not None
                    assert final_event.current_data_revision == second_chart_revision
                    project_chart = runtime.chart_renderer.chart_path(
                        "project", scope.project_id, "dark", ChartName.SEVERITY_BREAKDOWN
                    )
                    assert project_chart.is_file()

            async with runtime.task_feed.open(scope.task_id) as final_snapshot:
                assert final_snapshot is not None
                assert final_snapshot.snapshot.task.status is TaskStatus.COMPLETED
                assert final_snapshot.snapshot.task.findings_count == 2
                assert final_snapshot.snapshot.allowed_actions == ["restart"]
                assert final_snapshot.snapshot.steps[0].allowed_actions == ["restart"]
                assert final_snapshot.snapshot.current_data_revision == second_chart_revision
                assert final_snapshot.snapshot.artifact_input_revision == second_chart_revision
                assert all(
                    runtime.chart_renderer.chart_path(
                        "task",
                        scope.task_id,
                        artifact.theme,
                        artifact.chart,
                    )
                    .stat()
                    .st_mtime_ns
                    == artifact.file_version
                    for artifact in final_snapshot.snapshot.chart_artifacts
                )
    finally:
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()


async def test_snapshot_boundary_orders_concurrent_runner_commit(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory)
    entered = asyncio.Event()
    release = asyncio.Event()
    holder: dict[str, AppRuntime] = {}

    async def blocking_loader(task_id: UUID, cursor: int) -> TaskSnapshotEvent | None:
        entered.set()
        await release.wait()
        runtime = holder["runtime"]
        loader = StoredTaskSnapshotLoader(guarded_session_factory, runtime.stored_chart_service)
        return await loader(task_id, cursor)

    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child("lines"),
        snapshot_loader=blocking_loader,
    )
    holder["runtime"] = runtime
    context = runtime.task_feed.open(scope.task_id)
    opening: asyncio.Task[Any] = asyncio.create_task(context.__aenter__())
    launch: asyncio.Task[Any] | None = None
    try:
        await entered.wait()
        launch = asyncio.create_task(runtime.runner.launch_task(scope.task_id))
        await asyncio.sleep(0.2)
        assert not launch.done()
        assert await _db_task_status(guarded_session_factory, scope.task_id) is TaskStatus.PENDING
        release.set()
        connection = await asyncio.wait_for(opening, timeout=10.0)
        assert connection is not None
        assert connection.snapshot.task.status is TaskStatus.PENDING
        assert connection.snapshot.snapshot_cursor == 0
        result = await asyncio.wait_for(launch, timeout=10.0)
        assert result.accepted
        async with aclosing(connection.__aiter__()) as deltas:
            terminal_seen = False
            previous_cursor = connection.snapshot.snapshot_cursor
            statuses: list[TaskStatus] = []
            while not terminal_seen:
                delta = await _next_delta(deltas)
                assert delta.cursor > previous_cursor
                assert delta.cursor > connection.snapshot.snapshot_cursor
                previous_cursor = delta.cursor
                if isinstance(delta, TaskStatusEvent):
                    assert (
                        await _db_task_status(guarded_session_factory, scope.task_id)
                        is delta.status
                    )
                    statuses.append(delta.status)
                    if delta.status is TaskStatus.COMPLETED:
                        terminal_seen = True
        assert TaskStatus.RUNNING in statuses
        await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
    finally:
        release.set()
        if launch is not None:
            launch.cancel()
            await asyncio.gather(launch, return_exceptions=True)
        if not opening.done():
            release.set()
            opening.cancel()
            await asyncio.gather(opening, return_exceptions=True)
        await context.__aexit__(None, None, None)
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()


class _AsgiStream:
    """Collect SSE body frames from the mounted task stream endpoint."""

    def __init__(self, application: Any, path: str) -> None:
        self._application = application
        self._path = path
        self.messages: list[Message] = []
        self._client: asyncio.Queue[Message] = asyncio.Queue()
        self._client.put_nowait({"type": "http.request", "body": b"", "more_body": False})
        self.task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": self._path,
            "root_path": "",
            "query_string": b"",
            "headers": [],
        }

        async def receive() -> Message:
            return await self._client.get()

        async def send(message: Message) -> None:
            self.messages.append(message)

        async def run() -> None:
            await self._application(scope, receive, send)

        self.task = asyncio.create_task(run())

    def frames(self) -> list[bytes]:
        return [
            cast(bytes, message["body"])
            for message in self.messages
            if message["type"] == "http.response.body" and message.get("body")
        ]

    async def wait_for_events(self, *names: str) -> list[tuple[str, Any]]:
        expected = set(names)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 20.0
        while loop.time() < deadline:
            parsed = [self._parse(frame) for frame in self.frames()]
            seen = {name for name, _payload in parsed}
            if expected <= seen:
                return parsed
            await asyncio.sleep(0.01)
        raise AssertionError(f"timed out waiting for stream events {names}")

    async def wait_frames(self, count: int) -> list[tuple[str, Any]]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 20.0
        while loop.time() < deadline:
            if len(self.frames()) >= count:
                return [self._parse(frame) for frame in self.frames()]
            await asyncio.sleep(0.01)
        raise AssertionError(f"timed out waiting for {count} stream frames")

    @staticmethod
    def _parse(frame: bytes) -> tuple[str, Any]:
        event_line, data_line, terminator = frame.split(b"\n", 2)
        assert terminator == b"\n"
        assert event_line.startswith(b"event: ")
        assert data_line.startswith(b"data: ")
        name = event_line[7:].decode()
        payload = json.loads(data_line[6:])
        if name == "snapshot":
            event: Any = TaskSnapshotEvent.model_validate(payload)
        else:
            event = _DELTA.validate_python(payload)
        return name, event

    async def disconnect(self) -> None:
        self._client.put_nowait({"type": "http.disconnect"})
        if self.task is not None:
            async with asyncio.timeout(10.0):
                await self.task


async def test_stream_route_delivers_typed_deltas_and_cleans_up_on_disconnect(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory)
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child("lines", f"PORT|{_TARGET}|443|Stream finding|high"),
    )
    application = create_app(runtime_factory=lambda: runtime)
    stream = _AsgiStream(application, f"/partials/tasks/{scope.task_id}/stream")
    try:
        await stream.start()
        parsed = await stream.wait_frames(1)
        name, snapshot = parsed[0]
        assert name == "snapshot"
        assert isinstance(snapshot, TaskSnapshotEvent)
        assert snapshot.snapshot_cursor == 0
        launch = await runtime.runner.launch_task(scope.task_id)
        assert launch.accepted
        parsed = await stream.wait_for_events(
            "new-finding", "step-status", "task-status", "charts-updated"
        )
        snapshot = cast(TaskSnapshotEvent, parsed[0][1])
        deltas = [event for _name, event in parsed[1:]]
        assert all(event.task_id == scope.task_id for event in deltas)
        assert all(event.cursor > snapshot.snapshot_cursor for event in deltas)
        assert [event.cursor for event in deltas] == sorted(event.cursor for event in deltas)
        typed_kinds = {type(event) for event in deltas}
        assert typed_kinds == {
            NewFindingEvent,
            StepStatusEvent,
            TaskStatusEvent,
            ChartsUpdatedEvent,
        }
        task_statuses = [event for event in deltas if isinstance(event, TaskStatusEvent)]
        assert [event.status for event in task_statuses] == [
            TaskStatus.RUNNING,
            TaskStatus.COMPLETED,
        ]
        assert [event.can_export for event in task_statuses] == [False, True]
        assert task_statuses[0].allowed_actions == ["pause", "stop"]
        assert task_statuses[-1].allowed_actions == ["restart"]
        step_statuses = [event for event in deltas if isinstance(event, StepStatusEvent)]
        assert step_statuses[0].status is TaskStatus.RUNNING
        assert step_statuses[0].allowed_actions == ["pause", "stop"]
        assert step_statuses[-1].status is TaskStatus.COMPLETED
        assert step_statuses[-1].allowed_actions == ["restart"]
        finding_event = next(event for event in deltas if isinstance(event, NewFindingEvent))
        assert (
            await _db_finding_title(guarded_session_factory, finding_event.finding.id)
            == finding_event.finding.title
        )
        chart_event = next(event for event in deltas if isinstance(event, ChartsUpdatedEvent))
        assert chart_event.scope_id == scope.task_id
        await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
        await stream.disconnect()
        await _wait_feed_idle(runtime)
    finally:
        if stream.task is not None and not stream.task.done():
            await stream.disconnect()
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()


async def test_stream_disconnect_while_active_releases_feed_and_runner_finishes(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory)
    barriers = tmp_path / "barriers"
    barriers.mkdir()
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child(
            "phased",
            str(barriers),
            f"PORT|{_TARGET}|443|First disconnected finding|high",
            f"PORT|{_TARGET}|8443|Second disconnected finding|high",
        ),
    )
    application = create_app(runtime_factory=lambda: runtime)
    stream = _AsgiStream(application, f"/partials/tasks/{scope.task_id}/stream")
    try:
        await stream.start()
        _name, snapshot = (await stream.wait_frames(1))[0]
        assert isinstance(snapshot, TaskSnapshotEvent)
        launch = await runtime.runner.launch_task(scope.task_id)
        assert launch.accepted
        await _wait_path(barriers / "emitted-0")
        await _wait_stream_frames(stream, 2)
        await stream.disconnect()
        await _wait_feed_idle(runtime)
        (barriers / "release-0").write_text("1", encoding="utf-8")
        await _wait_path(barriers / "emitted-1")
        (barriers / "release-1").write_text("1", encoding="utf-8")
        await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
        async with guarded_session_factory() as session:
            titles = (
                (
                    await session.execute(
                        select(Finding.title)
                        .where(Finding.task_id == scope.task_id)
                        .order_by(Finding.title)
                    )
                )
                .scalars()
                .all()
            )
        assert list(titles) == [
            "First disconnected finding",
            "Second disconnected finding",
        ]
        assert await _db_task_status(guarded_session_factory, scope.task_id) is (
            TaskStatus.COMPLETED
        )
    finally:
        if stream.task is not None and not stream.task.done():
            await stream.disconnect()
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()


async def test_second_task_reopens_project_charts_after_terminal_finalize(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory, name="project latch first task")
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child("lines", f"PORT|{_TARGET}|443|Project latch finding|high"),
    )
    try:
        launch = await runtime.runner.launch_task(scope.task_id)
        assert launch.accepted
        await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
        before = runtime.chart_renderer.current("project", scope.project_id)
        assert before is not None and before.published
        project_path = runtime.chart_renderer.chart_path(
            "project", scope.project_id, "dark", ChartName.SEVERITY_BREAKDOWN
        )
        bytes_before = project_path.read_bytes()

        second_task = await _create_task_in_project(
            guarded_session_factory, scope.project_id, "project latch second task"
        )
        launch_second = await runtime.runner.launch_task(second_task)
        assert launch_second.accepted
        await runtime.runner.wait_task(second_task, timeout_seconds=10.0)
        after = runtime.chart_renderer.current("project", scope.project_id)
        assert after is not None and after is not before and after.published
        assert after.input_revision > before.input_revision
        assert project_path.read_bytes() != bytes_before
    finally:
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()


async def test_resumed_stopped_task_republishes_live_charts(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory, name="resume latch task")
    barriers = tmp_path / "barriers"
    barriers.mkdir()
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child(
            "phased",
            str(barriers),
            f"PORT|{_TARGET}|443|Before stop|high",
            f"PORT|{_TARGET}|8443|After resume|critical",
        ),
    )
    try:
        async with runtime.task_feed.open(scope.task_id) as connection:
            assert connection is not None
            async with aclosing(connection.__aiter__()) as deltas:
                launch = await runtime.runner.launch_task(scope.task_id)
                assert launch.accepted
                await _wait_path(barriers / "emitted-0")
                first_finding: NewFindingEvent | None = None
                while first_finding is None:
                    delta = await _next_delta(deltas)
                    if isinstance(delta, NewFindingEvent):
                        first_finding = delta
                stopped = await runtime.runner.stop_task(scope.task_id)
                assert stopped.task_status is TaskStatus.STOPPED
                await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
                before = runtime.chart_renderer.current("task", scope.task_id)
                assert before is not None and before.published and before.final
                task_path = runtime.chart_renderer.chart_path(
                    "task", scope.task_id, "dark", ChartName.SEVERITY_BREAKDOWN
                )
                bytes_before = task_path.read_bytes()
                for name in ("emitted-0", "emitted-1", "release-0", "release-1"):
                    (barriers / name).unlink(missing_ok=True)

                resumed = await runtime.runner.resume_task(scope.task_id)
                assert resumed.outcome is RunnerOutcome.OK
                await _wait_path(barriers / "emitted-0")
                (barriers / "release-0").write_text("1", encoding="utf-8")

                second_finding: NewFindingEvent | None = None
                live_chart: ChartsUpdatedEvent | None = None
                async with asyncio.timeout(20.0):
                    while second_finding is None or live_chart is None:
                        delta = await _next_delta(deltas)
                        if (
                            isinstance(delta, NewFindingEvent)
                            and delta.finding.title == "After resume"
                        ):
                            second_finding = delta
                        elif (
                            isinstance(delta, ChartsUpdatedEvent)
                            and second_finding is not None
                            and delta.artifact_input_revision
                            == second_finding.current_data_revision
                            and _artifact_versions_match_disk(
                                runtime.chart_renderer, scope.task_id, delta
                            )
                        ):
                            live_chart = delta
                assert live_chart is not None
                assert (
                    await _db_task_status(guarded_session_factory, scope.task_id)
                    is TaskStatus.RUNNING
                )
                assert task_path.read_bytes() != bytes_before
                (barriers / "release-1").write_text("1", encoding="utf-8")
                await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
                final = runtime.chart_renderer.current("task", scope.task_id)
                assert final is not None and final.published
                assert final.input_revision > before.input_revision
    finally:
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()


async def test_event_bus_publication_failure_propagates_to_runner(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    scope = await _create_scope(guarded_session_factory, name="event bus failure task")
    runtime = _runtime(
        guarded_session_factory,
        tmp_path / "charts",
        lambda: _child("lines", f"PORT|{_TARGET}|443|Bus failure|high"),
        event_bus=_FailingEventBus(),
    )
    try:
        launch = await runtime.runner.launch_task(scope.task_id)
        assert launch.accepted
        with pytest.raises(TaskRunnerError, match="event bus unavailable"):
            await runtime.runner.wait_task(scope.task_id, timeout_seconds=10.0)
    finally:
        await runtime.chart_coordinator.close()
        runtime.task_feed.close()
        runtime.event_bus.close()
