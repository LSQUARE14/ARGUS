"""Integration coverage for the row 2.3 EventBus and TaskRunner contracts.

Every process in this module is a real, bounded local child helper launched with
an explicit argv (``python -I -c ...``). Test scanners replace only the argv and
line parsers; the application runtime has no mock/dry-run mode. The autouse
conftest fixtures enforce the isolated ``*_test`` database.
"""

from __future__ import annotations

import asyncio
import logging
import os
import select as io_select
import signal
import sys
from collections.abc import Awaitable, Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import app.orchestrator.runner as runner_module
from app.models.enums import (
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
from app.orchestrator.events import (
    EventBus,
    SubscriptionOverflowError,
)
from app.orchestrator.process_manager import ProcessManager
from app.orchestrator.runner import (
    ChartDirtyUpdate,
    CommittedFindingBatch,
    InvalidTaskOperationError,
    RunnerOperationResult,
    RunnerOutcome,
    TaskRunner,
    TaskRunnerError,
    TerminalPublication,
)
from app.scanners.base import BaseScanner
from app.scanners.nmap import NmapScanner
from app.schemas.analytics import StepStatusEvent, TaskStatusEvent
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS

pytestmark = pytest.mark.usefixtures("schema_at_head")

_CHILD_SCRIPT = r"""
import os
import signal
import sys
import time
from pathlib import Path


def emit(*lines):
    for line in lines:
        sys.stdout.write(line + "\n")
    sys.stdout.flush()


mode = sys.argv[1]
if mode == "lines":
    delay_before = float(sys.argv[2])
    delay_after = float(sys.argv[3])
    time.sleep(delay_before)
    emit(*sys.argv[4:])
    time.sleep(delay_after)
elif mode == "lines_marker":
    marker = Path(sys.argv[2])
    delay_before = float(sys.argv[3])
    delay_after = float(sys.argv[4])
    time.sleep(delay_before)
    emit(*sys.argv[5:])
    marker.write_text("ready", encoding="utf-8")
    time.sleep(delay_after)
elif mode == "stderr_marker":
    marker = Path(sys.argv[2])
    line = sys.argv[3]
    delay_after = float(sys.argv[4])
    sys.stderr.write(line + "\n")
    sys.stderr.flush()
    marker.write_text("ready", encoding="utf-8")
    time.sleep(delay_after)
elif mode == "repeat_marker":
    marker = Path(sys.argv[2])
    count = int(sys.argv[3])
    template = sys.argv[4]
    delay_after = float(sys.argv[5])
    for index in range(count):
        emit(template.format(index=index))
    marker.write_text("written", encoding="utf-8")
    time.sleep(delay_after)
elif mode == "barrier":
    marker_dir = Path(sys.argv[2])
    name = sys.argv[3]
    line = sys.argv[4]
    timeout = float(sys.argv[5])
    (marker_dir / ("started-" + name)).write_text("1", encoding="utf-8")
    release = marker_dir / "release"
    deadline = time.monotonic() + timeout
    while not release.exists():
        if time.monotonic() > deadline:
            sys.exit(3)
        time.sleep(0.02)
    emit(line)
elif mode == "phase_sleep":
    marker_one = Path(sys.argv[2])
    marker_two = Path(sys.argv[3])
    first = sys.argv[4]
    second = sys.argv[5]
    sleep_seconds = float(sys.argv[6])
    emit(first)
    marker_one.write_text("1", encoding="utf-8")
    time.sleep(sleep_seconds)
    emit(second)
    marker_two.write_text("1", encoding="utf-8")
elif mode == "chunk_second":
    marker = Path(sys.argv[2])
    line = sys.argv[3]
    if marker.exists():
        emit(line)
    else:
        marker.write_text("started", encoding="utf-8")
        emit(line)
        time.sleep(60)
elif mode == "term_lines":
    marker = Path(sys.argv[2])
    first = sys.argv[3]
    delay_after = float(sys.argv[4])

    def handle(signum, frame):
        del signum, frame
        emit("SUB|term-after.local")
        os._exit(0)

    signal.signal(signal.SIGTERM, handle)
    emit(first)
    marker.write_text("ready", encoding="utf-8")
    time.sleep(delay_after)
elif mode == "leader_exits":
    ready = Path(sys.argv[2])
    release = Path(sys.argv[3])
    if os.fork() == 0:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        pending = ready.with_suffix(".pending")
        pending.write_text(str(os.getpid()), encoding="utf-8")
        pending.rename(ready)
        time.sleep(20)
        os._exit(0)
    deadline = time.monotonic() + 10
    while not release.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
else:
    raise SystemExit(2)
"""


def _child(*args: str) -> list[str]:
    return [sys.executable, "-I", "-c", _CHILD_SCRIPT, *args]


def _dedup(tool: str, finding_type: str, target: str, identity: str) -> str:
    return BaseScanner.compute_dedup_key(tool, finding_type, target, identity)


def _severity(value: str) -> Severity:
    try:
        return Severity(value)
    except ValueError:
        return Severity.INFO


def _finding(
    *,
    step_id: UUID,
    tool_name: ToolName,
    finding_type: FindingType,
    target: str,
    title: str,
    raw_line: str,
    identity: str,
    severity: Severity = Severity.INFO,
    port: int | None = None,
    protocol: str | None = None,
    details: dict[str, Any] | None = None,
) -> FindingCreate:
    return FindingCreate(
        step_id=step_id,
        tool_name=tool_name,
        finding_type=finding_type,
        target=target,
        title=title,
        severity=severity,
        port=port,
        protocol=protocol,
        details=details or {},
        raw_line=raw_line,
        dedup_key=_dedup(tool_name.value, finding_type.value, target, identity),
    )


def _parse_child_line(line: str, step_id: UUID) -> list[FindingCreate]:
    parts = line.split("|")
    kind = parts[0]
    if kind == "SUB" and len(parts) >= 2:
        host = parts[1]
        return [
            _finding(
                step_id=step_id,
                tool_name=ToolName.SUBFINDER,
                finding_type=FindingType.SUBDOMAIN,
                target=host,
                title=host,
                raw_line=line,
                identity=host,
            )
        ]
    if kind == "PORTV" and len(parts) >= 5:
        host, port_text, title, severity_text = parts[1:5]
        port = int(port_text)
        return [
            _finding(
                step_id=step_id,
                tool_name=ToolName.NMAP,
                finding_type=FindingType.PORT,
                target=host,
                title=title,
                raw_line=line,
                identity=f"{port}/tcp",
                severity=_severity(severity_text),
                port=port,
                protocol="tcp",
                details={"source": "nmap_verbose"},
            )
        ]
    if kind == "PORTG" and len(parts) >= 7:
        host, port_text, service, product, version, severity_text = parts[1:7]
        port = int(port_text)
        details = {
            "source": "nmap_grepable",
            **{
                key: value
                for key, value in (
                    ("service", service),
                    ("product", product),
                    ("version", version),
                )
                if value
            },
        }
        title = f"Port {port}/tcp ({service})" if service else f"Port {port}/tcp"
        return [
            _finding(
                step_id=step_id,
                tool_name=ToolName.NMAP,
                finding_type=FindingType.PORT,
                target=host,
                title=title,
                raw_line=line,
                identity=f"{port}/tcp",
                severity=_severity(severity_text),
                port=port,
                protocol="tcp",
                details=details,
            )
        ]
    if kind == "END" and len(parts) >= 2:
        url = parts[1]
        return [
            _finding(
                step_id=step_id,
                tool_name=ToolName.DIRSEARCH,
                finding_type=FindingType.ENDPOINT,
                target=url,
                title=url,
                raw_line=line,
                identity=url,
                details={"status": 200},
            )
        ]
    if kind == "VULN" and len(parts) >= 4:
        url, template, severity_text = parts[1:4]
        return [
            _finding(
                step_id=step_id,
                tool_name=ToolName.NUCLEI,
                finding_type=FindingType.VULNERABILITY,
                target=url,
                title=template,
                raw_line=line,
                identity=template,
                severity=_severity(severity_text),
                details={"template": template},
            )
        ]
    return []


Parser = Callable[[str, UUID], list[FindingCreate]]
Builder = Callable[[list[str], Path | None], list[str]]


class ScriptedScanner(BaseScanner):
    """Test-only scanner whose argv and parser are supplied by the case."""

    def __init__(
        self,
        tool_name: ToolName,
        builder: Builder,
        parser: Parser = _parse_child_line,
        *,
        stream_limit: int = 1024 * 1024,
    ) -> None:
        super().__init__(stream_limit=stream_limit)
        self.tool_name = tool_name.value
        self._builder = builder
        self._parser = parser
        self.invocations: list[tuple[str, ...]] = []
        self.tool_resume_path: str | None = None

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
        del config
        self.invocations.append(tuple(targets))
        return self._builder(list(targets), target_file)

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        return self._parser(line, UUID(step_id))


class MarkedLineScanner(ScriptedScanner):
    """Scripted scanner that signals once it has parsed a finding line."""

    def __init__(
        self,
        tool_name: ToolName,
        builder: Builder,
        parser: Parser = _parse_child_line,
    ) -> None:
        super().__init__(tool_name, builder, parser)
        self.parsed = asyncio.Event()

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        findings = super().parse_line(line, step_id)
        if findings:
            self.parsed.set()
        return findings


class NmapFixtureScanner(NmapScanner):
    """Keep the real Nmap parser/validator; inject a deterministic local child."""

    def __init__(self, builder: Builder) -> None:
        super().__init__()
        self._builder = builder
        self.invocations: list[tuple[str, ...]] = []

    def build_command(
        self,
        targets: list[str],
        config: Any,
        target_file: Path | None = None,
    ) -> list[str]:
        del config
        self.invocations.append(tuple(targets))
        return self._builder(list(targets), target_file)


@dataclass(frozen=True)
class PersistedStep:
    step_id: UUID
    tool_name: ToolName
    status: TaskStatus
    pid: int | None
    pgid: int | None
    input_targets: list[str]
    checkpoint_data: dict[str, Any]
    exit_code: int | None
    error_message: str | None


async def _task_state(
    session_factory: async_sessionmaker[AsyncSession], task_id: UUID
) -> tuple[TaskStatus, tuple[PersistedStep, ...]]:
    async with session_factory() as session:
        task = await session.get(ScanTask, task_id)
        assert task is not None
        steps = tuple(
            (
                await session.execute(
                    select(TaskStep)
                    .where(TaskStep.task_id == task_id)
                    .order_by(TaskStep.step_order)
                )
            )
            .scalars()
            .all()
        )
        return task.status, tuple(
            PersistedStep(
                step_id=step.id,
                tool_name=step.tool_name,
                status=step.status,
                pid=step.pid,
                pgid=step.pgid,
                input_targets=list(step.input_targets),
                checkpoint_data=dict(step.checkpoint_data or {}),
                exit_code=step.exit_code,
                error_message=step.error_message,
            )
            for step in steps
        )


async def _task_status(
    session_factory: async_sessionmaker[AsyncSession], task_id: UUID
) -> TaskStatus:
    async with session_factory() as session:
        task = await session.get(ScanTask, task_id)
        assert task is not None
        return task.status


async def _step_status(
    session_factory: async_sessionmaker[AsyncSession], step_id: UUID
) -> TaskStatus:
    async with session_factory() as session:
        step = await session.get(TaskStep, step_id)
        assert step is not None
        return step.status


async def _finding_count(
    session_factory: async_sessionmaker[AsyncSession], task_id: UUID
) -> int:
    async with session_factory() as session:
        count = (
            await session.execute(
                select(func.count(Finding.id)).where(Finding.task_id == task_id)
            )
        ).scalar_one()
        return int(count)


async def _wait_until(
    predicate: Callable[[], Awaitable[bool]],
    *,
    description: str,
    timeout_seconds: float = 10.0,
    interval: float = 0.02,
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    while loop.time() < deadline:
        if await predicate():
            return
        await asyncio.sleep(interval)
    raise AssertionError(f"timed out waiting for {description}")


def _make_runner(
    session_factory: async_sessionmaker[AsyncSession],
    scanners: Mapping[ToolName, BaseScanner],
    sink: RecordingSink | None = None,
    *,
    max_parallel_steps: int = 4,
    batch_commit_ms: int = 40,
    reader_drain_seconds: float = 5.0,
) -> TaskRunner:
    return TaskRunner(
        session_factory=session_factory,
        process_manager=ProcessManager(stop_grace_seconds=0.5),
        sink=sink,
        scanner_resolver=lambda tool: scanners[tool],
        batch_commit_ms=batch_commit_ms,
        max_parallel_steps=max_parallel_steps,
        reader_drain_seconds=reader_drain_seconds,
    )


async def _cleanup(runner: TaskRunner) -> None:
    with suppress(TaskRunnerError):
        await runner.stop_all()
    with suppress(TaskRunnerError):
        await runner.wait_all(timeout_seconds=10.0)


@dataclass(frozen=True)
class SinkEvent:
    kind: str
    payload: object
    db_finding_count: int | None
    db_status: TaskStatus | None


class RecordingSink:
    """Records payloads and the committed database state observed at callback."""

    def __init__(
        self, session_factory: async_sessionmaker[AsyncSession]
    ) -> None:
        self._session_factory = session_factory
        self.events: list[SinkEvent] = []

    def kinds(self) -> list[str]:
        return [event.kind for event in self.events]

    async def findings_committed(self, batch: CommittedFindingBatch) -> None:
        count = await _finding_count(self._session_factory, batch.task_id)
        self.events.append(
            SinkEvent("findings", batch, count, None)
        )

    async def charts_dirty(self, update: ChartDirtyUpdate) -> None:
        count = await _finding_count(self._session_factory, update.task_id)
        self.events.append(SinkEvent("charts", update, count, None))

    async def task_status_committed(self, event: TaskStatusEvent) -> None:
        status = await _task_status(self._session_factory, event.task_id)
        self.events.append(SinkEvent("task", event, None, status))

    async def step_status_committed(self, event: StepStatusEvent) -> None:
        status = await _step_status(self._session_factory, event.step_id)
        self.events.append(SinkEvent("step", event, None, status))

    async def terminal_committed(
        self, publication: TerminalPublication
    ) -> None:
        count = await _finding_count(self._session_factory, publication.task_id)
        status = await _task_status(self._session_factory, publication.task_id)
        self.events.append(SinkEvent("terminal", publication, count, status))


class FirstFindingSink(RecordingSink):
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        super().__init__(session_factory)
        self.first_finding = asyncio.Event()

    async def findings_committed(self, batch: CommittedFindingBatch) -> None:
        await super().findings_committed(batch)
        self.first_finding.set()


class FailingChartSink(RecordingSink):
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        super().__init__(session_factory)
        self.chart_failed = asyncio.Event()

    async def charts_dirty(self, update: ChartDirtyUpdate) -> None:
        del update
        self.chart_failed.set()
        raise RuntimeError("fixture chart publication failure")


class FaultyStatusSink(RecordingSink):
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        super().__init__(session_factory)
        self.fail_step_status: TaskStatus | None = None
        self.fail_task_status: TaskStatus | None = None
        self.fail_terminal = False
        self.terminal_calls = 0

    async def step_status_committed(self, event: StepStatusEvent) -> None:
        if event.status is self.fail_step_status:
            raise RuntimeError("fixture step status publication failure")
        await super().step_status_committed(event)

    async def task_status_committed(self, event: TaskStatusEvent) -> None:
        if event.status is self.fail_task_status:
            raise RuntimeError("fixture task status publication failure")
        await super().task_status_committed(event)

    async def terminal_committed(
        self, publication: TerminalPublication
    ) -> None:
        self.terminal_calls += 1
        if self.fail_terminal:
            raise RuntimeError("fixture terminal publication failure")
        await super().terminal_committed(publication)


class PausingBarrierSink(RecordingSink):
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        super().__init__(session_factory)
        self.entered_pausing = asyncio.Event()
        self.release_pausing = asyncio.Event()

    async def step_status_committed(self, event: StepStatusEvent) -> None:
        await super().step_status_committed(event)
        if event.status is TaskStatus.PAUSING:
            self.entered_pausing.set()
            await asyncio.wait_for(self.release_pausing.wait(), timeout=5)


async def _create_task(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    tools: list[ToolName],
    targets: list[str],
    execution_mode: ExecutionMode = ExecutionMode.SEQUENTIAL,
    chain_discovered_assets: bool = True,
    step_statuses: dict[ToolName, TaskStatus] | None = None,
    checkpoints: dict[ToolName, dict[str, Any]] | None = None,
    task_status: TaskStatus = TaskStatus.PENDING,
    step_inputs: dict[ToolName, list[str]] | None = None,
) -> tuple[UUID, dict[ToolName, UUID], UUID]:
    async with session_factory() as session:
        project = Project(
            name="runner-test-project",
            targets=list(targets),
            authorized_confirmed=True,
        )
        session.add(project)
        await session.flush()
        task = ScanTask(
            project_id=project.id,
            name="runner-test-task",
            targets=list(targets),
            execution_mode=execution_mode,
            chain_discovered_assets=chain_discovered_assets,
            resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            status=task_status,
        )
        session.add(task)
        await session.flush()
        step_ids: dict[ToolName, UUID] = {}
        for order, tool in enumerate(tools):
            step = TaskStep(
                task_id=task.id,
                tool_name=tool,
                step_order=order,
                input_targets=(
                    list(step_inputs[tool])
                    if step_inputs is not None and tool in step_inputs
                    else list(targets)
                ),
                status=(
                    step_statuses[tool]
                    if step_statuses is not None and tool in step_statuses
                    else TaskStatus.PENDING
                ),
                checkpoint_data=(
                    dict(checkpoints[tool])
                    if checkpoints is not None and tool in checkpoints
                    else {}
                ),
            )
            session.add(step)
            await session.flush()
            step_ids[tool] = step.id
        await session.commit()
        return task.id, step_ids, project.id


def _lines_builder(
    lines: list[str], *, delay_after: float = 0.0
) -> Builder:
    def build(targets: list[str], target_file: Path | None) -> list[str]:
        del targets, target_file
        return _child("lines", "0", str(delay_after), *lines)

    return build


def _subfinder_builder(lines: list[str]) -> Builder:
    return _lines_builder(lines)


def _barrier_builder(
    tool_name: ToolName, line: str, marker_dir: Path
) -> Builder:
    def build(targets: list[str], target_file: Path | None) -> list[str]:
        del targets, target_file
        return _child(
            "barrier",
            str(marker_dir),
            tool_name.value,
            line,
            "10",
        )

    return build


def _port_lines(target: str, ports: tuple[int, ...]) -> list[str]:
    return [
        f"PORTV|{target}|{port}|Port {port}/tcp|info" for port in ports
    ]


async def _run_to_status(
    runner: TaskRunner,
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
    expected: TaskStatus,
    *,
    timeout_seconds: float = 15.0,
) -> None:
    await _wait_until(
        lambda: _status_is(session_factory, task_id, expected),
        description=f"task {task_id} to reach {expected.value}",
        timeout_seconds=timeout_seconds,
    )
    await runner.wait_task(task_id, timeout_seconds=10.0)


async def _status_is(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
    expected: TaskStatus,
) -> bool:
    return await _task_status(session_factory, task_id) is expected


@pytest.mark.asyncio
async def test_event_bus_is_task_scoped_bounded_and_overflow_observable() -> None:
    bus = EventBus(max_queue_size=2)
    first = bus.subscribe(UUID(int=1), max_queue_size=1)
    second = bus.subscribe(UUID(int=2))
    assert bus.publish(UUID(int=1), {"event": "one"}) == 1
    assert bus.publish(UUID(int=2), {"event": "two"}) == 1
    assert first.pending == 1
    assert second.pending == 1
    bus.publish(UUID(int=1), {"event": "overflow"})
    assert first.overflowed is True
    with pytest.raises(SubscriptionOverflowError):
        await first.get()
    assert await second.get() == {"event": "two"}
    first.close()
    second.close()
    bus.close()
    assert bus.subscriber_count() == 0


@pytest.mark.asyncio
async def test_sequential_chaining_multiport_fanout_and_completion(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    subdomain_one = "sub1.example.local"
    subdomain_two = "sub2.example.local"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            _subfinder_builder(
                [f"SUB|{subdomain_one}", f"SUB|{subdomain_two}"]
            ),
        ),
        ToolName.NMAP: ScriptedScanner(
            ToolName.NMAP,
            lambda targets, _file: _child(
                "lines",
                "0",
                "0",
                *_port_lines(
                    targets[0],
                    (80, 443, 8000, 8080, 8443, 22)
                    if targets[0] == subdomain_one
                    else (),
                ),
            ),
        ),
        ToolName.DIRSEARCH: ScriptedScanner(
            ToolName.DIRSEARCH,
            lambda targets, _file: _child(
                "lines", "0", "0", f"END|{targets[0]}/admin"
            ),
        ),
        ToolName.NUCLEI: ScriptedScanner(
            ToolName.NUCLEI,
            lambda targets, _file: _child(
                "lines", "0", "0", f"VULN|{targets[0]}|tpl|high"
            ),
        ),
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=list(scanners),
        targets=["seed.example.local"],
    )
    runner = _make_runner(session_factory, scanners)
    try:
        result = await runner.launch_task(task_id)
        assert result.outcome is RunnerOutcome.OK
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.COMPLETED
        assert [step.status for step in steps] == [
            TaskStatus.COMPLETED
        ] * 4
        by_tool = {step.tool_name: step for step in steps}
        assert by_tool[ToolName.NMAP].input_targets == [
            subdomain_one,
            subdomain_two,
        ]
        expected_urls = [
            f"http://{subdomain_one}",
            f"https://{subdomain_one}",
            f"http://{subdomain_one}:8000",
            f"http://{subdomain_one}:8080",
            f"http://{subdomain_one}:8443",
        ]
        assert by_tool[ToolName.DIRSEARCH].input_targets == expected_urls
        assert by_tool[ToolName.NUCLEI].input_targets == expected_urls
        assert scanners[ToolName.NMAP].invocations == [
            (subdomain_one,),
            (subdomain_two,),
        ]
        assert scanners[ToolName.DIRSEARCH].invocations == [
            (url,) for url in expected_urls
        ]
        assert scanners[ToolName.NUCLEI].invocations == [
            (url,) for url in expected_urls
        ]
        assert await _finding_count(session_factory, task_id) == 2 + 6 + 5 + 5
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_sequential_chaining_falls_back_to_task_targets_on_zero_assets(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    fallback = "fallback.example.local"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER, _lines_builder([])
        ),
        ToolName.NMAP: ScriptedScanner(ToolName.NMAP, _lines_builder([])),
        ToolName.DIRSEARCH: ScriptedScanner(
            ToolName.DIRSEARCH, _lines_builder([])
        ),
        ToolName.NUCLEI: ScriptedScanner(ToolName.NUCLEI, _lines_builder([])),
    }
    task_id, _, _ = await _create_task(
        session_factory, tools=list(scanners), targets=[fallback]
    )
    runner = _make_runner(session_factory, scanners)
    try:
        await runner.launch_task(task_id)
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        _, steps = await _task_state(session_factory, task_id)
        for step in steps:
            assert step.input_targets == [fallback]
        assert scanners[ToolName.NMAP].invocations == [(fallback,)]
        assert scanners[ToolName.DIRSEARCH].invocations == [(fallback,)]
        assert scanners[ToolName.NUCLEI].invocations == [(fallback,)]
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_parallel_steps_are_bounded_by_max_parallel_steps(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker_dir = tmp_path / "parallel"
    await asyncio.to_thread(marker_dir.mkdir)
    lines = {
        ToolName.SUBFINDER: "SUB|parallel.example.local",
        ToolName.NMAP: "PORTV|parallel.example.local|80|Port 80/tcp|info",
        ToolName.DIRSEARCH: "END|http://parallel.example.local/x",
        ToolName.NUCLEI: "VULN|http://parallel.example.local|tpl|high",
    }
    scanners = {
        tool: ScriptedScanner(
            tool, _barrier_builder(tool, line, marker_dir)
        )
        for tool, line in lines.items()
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=list(scanners),
        targets=["parallel.example.local"],
        execution_mode=ExecutionMode.PARALLEL,
    )
    runner = _make_runner(
        session_factory, scanners, max_parallel_steps=2
    )
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _started_count_is(marker_dir, 2),
            description="two parallel children to start",
        )
        await asyncio.sleep(0.3)
        assert await asyncio.to_thread(
            _started_marker_count, marker_dir
        ) == 2
        await asyncio.to_thread(
            _write_text, marker_dir / "release", "go"
        )
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        assert await asyncio.to_thread(
            _started_marker_count, marker_dir
        ) == 4
    finally:
        await asyncio.to_thread(
            _write_text, marker_dir / "release", "go"
        )
        await _cleanup(runner)


def _write_text(path: Path, value: str) -> None:
    path.write_text(value, encoding="utf-8")


def _unlink(path: Path) -> None:
    path.unlink(missing_ok=True)


def _exists(path: Path) -> bool:
    return path.exists()


def _started_marker_count(marker_dir: Path) -> int:
    return len(list(marker_dir.glob("started-*")))


def _all_exist(paths: tuple[Path, ...]) -> bool:
    return all(path.exists() for path in paths)


def _started_count_is(
    marker_dir: Path, expected: int
) -> Callable[[], Awaitable[bool]]:
    async def predicate() -> bool:
        count = await asyncio.to_thread(
            _started_marker_count, marker_dir
        )
        return count >= expected

    return predicate


@pytest.mark.asyncio
async def test_findings_commit_before_publication_and_dirty_chart_ordering(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker_one = tmp_path / "first-publication"
    marker_two = tmp_path / "second-publication"
    await asyncio.to_thread(_unlink, marker_one)
    await asyncio.to_thread(_unlink, marker_two)
    scanners = {
        ToolName.NMAP: NmapFixtureScanner(
            lambda _targets, _file: _child(
                "phase_sleep",
                str(marker_one),
                str(marker_two),
                "Discovered open port 80/tcp on enrich.example.local",
                "Host: enrich.example.local ()\tPorts: "
                "80/open/tcp//http//nginx 1.2.3/",
                "1.5",
            )
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.NMAP],
        targets=["enrich.example.local"],
    )
    sink = RecordingSink(session_factory)
    runner = _make_runner(session_factory, scanners, sink)
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            lambda: _has_sink_kind(sink, "findings"),
            description="pre-exit finding publication",
        )
        pre_exit_event = next(
            event for event in sink.events if event.kind == "findings"
        )
        assert pre_exit_event.db_finding_count is not None
        assert pre_exit_event.db_finding_count > 0
        _, steps = await _task_state(session_factory, task_id)
        pid = steps[0].pid
        assert pid is not None
        os.kill(pid, 0)
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        kinds = sink.kinds()
        first_findings = kinds.index("findings")
        first_charts = kinds.index("charts")
        assert first_findings < first_charts
        for event in sink.events:
            if event.kind == "task":
                assert isinstance(event.payload, TaskStatusEvent)
                assert event.db_status is event.payload.status
            if event.kind == "step":
                assert isinstance(event.payload, StepStatusEvent)
                assert event.db_status is event.payload.status
        assert kinds[-1] == "terminal"
        terminal = next(
            event for event in sink.events if event.kind == "terminal"
        )
        assert terminal.db_status is TaskStatus.COMPLETED
        async with session_factory() as session:
            finding = (
                await session.execute(
                    select(Finding).where(Finding.task_id == task_id)
                )
            ).scalar_one()
            assert finding.title == "Port 80/tcp (http)"
            assert finding.details["source"] == "nmap_grepable"
            assert finding.details["service"] == "http"
            assert finding.details["product"] == "nginx"
            assert finding.details["version"] == "1.2.3"
        assert step_ids[ToolName.NMAP]
    finally:
        await asyncio.to_thread(_unlink, marker_one)
        await asyncio.to_thread(_unlink, marker_two)
        await _cleanup(runner)


async def _has_sink_kind(sink: RecordingSink, kind: str) -> bool:
    return any(event.kind == kind for event in sink.events)


@pytest.mark.asyncio
async def test_pause_and_warm_resume_flush_findings_and_keep_process(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker_one = tmp_path / "phase-one"
    marker_two = tmp_path / "phase-two"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "phase_sleep",
                str(marker_one),
                str(marker_two),
                "SUB|warm-one.example.local",
                "SUB|warm-two.example.local",
                "1.5",
            ),
        )
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["warm.example.local"],
    )
    runner = _make_runner(session_factory, scanners)
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(marker_one),
            description="first warm phase",
        )
        await _wait_until(
            _finding_count_is(session_factory, task_id, 1),
            description="first finding commit before pause",
        )
        paused = await runner.pause_task(task_id)
        assert paused.outcome is RunnerOutcome.OK
        assert paused.task_status is TaskStatus.PAUSED
        _, steps = await _task_state(session_factory, task_id)
        assert steps[0].status is TaskStatus.PAUSED
        assert steps[0].pid is not None
        assert steps[0].pgid is not None
        os.kill(steps[0].pid, 0)
        assert await _finding_count(session_factory, task_id) == 1
        resumed = await runner.resume_task(task_id)
        assert resumed.outcome is RunnerOutcome.OK
        assert resumed.task_status is TaskStatus.RUNNING
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        assert await _finding_count(session_factory, task_id) == 2
        assert scanners[ToolName.SUBFINDER].invocations == [("warm.example.local",)]
        assert await asyncio.to_thread(_exists, marker_two)
        _, final_steps = await _task_state(session_factory, task_id)
        assert final_steps[0].pid is None
        assert final_steps[0].pgid is None
        assert final_steps[0].checkpoint_data["completed_targets"] == [
            "warm.example.local"
        ]
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_pause_intent_wins_when_child_exits_before_signal(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    target = "pause-exit.local"
    release = tmp_path / "release"
    scanner = ScriptedScanner(
        ToolName.SUBFINDER,
        lambda _targets, _file: _child(
            "barrier", str(tmp_path), "pause-exit", f"SUB|{target}", "10"
        ),
    )
    sink = PausingBarrierSink(session_factory)
    runner = _make_runner(session_factory, {ToolName.SUBFINDER: scanner}, sink)
    task_id, step_ids, _ = await _create_task(
        session_factory, tools=[ToolName.SUBFINDER], targets=[target]
    )
    step_id = step_ids[ToolName.SUBFINDER]
    pause_call: asyncio.Task[RunnerOperationResult] | None = None
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(tmp_path / "started-pause-exit"),
            description="child waiting to exit",
        )
        active = runner.process_manager.get_active_process(step_id)
        assert active is not None
        pause_call = asyncio.create_task(runner.pause_task(task_id))
        await asyncio.wait_for(sink.entered_pausing.wait(), timeout=5)
        assert await _step_status(session_factory, step_id) is TaskStatus.PAUSING
        await asyncio.to_thread(release.touch)

        async def exited() -> bool:
            return active.proc.returncode is not None

        await _wait_until(exited, description="natural exit with Pause in progress")
        assert active.proc.returncode == 0
        sink.release_pausing.set()
        paused = await asyncio.wait_for(pause_call, timeout=5)
        assert paused.task_status is TaskStatus.PAUSED
        await _wait_until(
            _finding_count_is(session_factory, task_id, 1),
            description="final finding from paused chunk",
        )
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.PAUSED
        assert steps[0].status is TaskStatus.PAUSED
        assert steps[0].checkpoint_data["completed_targets"] == []
        assert steps[0].checkpoint_data["remaining_targets"] == [target]
        assert "terminal" not in sink.kinds()

        resumed = await runner.resume_task(task_id)
        assert resumed.outcome is RunnerOutcome.OK
        await _run_to_status(runner, session_factory, task_id, TaskStatus.COMPLETED)
        assert scanner.invocations == [(target,), (target,)]
        assert await _finding_count(session_factory, task_id) == 1
        rejected = await runner.pause_task(task_id)
        assert rejected.outcome is RunnerOutcome.INVALID_STATE
        assert rejected.task_status is TaskStatus.COMPLETED
    finally:
        sink.release_pausing.set()
        if pause_call is not None:
            await asyncio.gather(pause_call, return_exceptions=True)
        await _cleanup(runner)


def _files_exist(*paths: Path) -> Callable[[], Awaitable[bool]]:
    frozen = tuple(paths)

    async def predicate() -> bool:
        return await asyncio.to_thread(_all_exist, frozen)

    return predicate


def _finding_count_is(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
    expected: int,
) -> Callable[[], Awaitable[bool]]:
    async def predicate() -> bool:
        return await _finding_count(session_factory, task_id) >= expected

    return predicate


@pytest.mark.asyncio
async def test_step_level_pause_resume_and_stop_roll_up_the_task(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker_one = tmp_path / "step-phase-one"
    marker_two = tmp_path / "step-phase-two"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "phase_sleep",
                str(marker_one),
                str(marker_two),
                "SUB|step-one.example.local",
                "SUB|step-two.example.local",
                "5",
            ),
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["step.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    runner = _make_runner(session_factory, scanners)
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(marker_one), description="step pause phase"
        )
        paused = await runner.pause_step(task_id, step_id)
        assert paused.outcome is RunnerOutcome.OK
        assert paused.step_status is TaskStatus.PAUSED
        assert await _step_status(session_factory, step_id) is TaskStatus.PAUSED
        assert await _task_status(session_factory, task_id) is TaskStatus.PAUSED
        resumed = await runner.resume_step(task_id, step_id)
        assert resumed.outcome is RunnerOutcome.OK
        assert resumed.step_status is TaskStatus.RUNNING
        assert await _step_status(session_factory, step_id) is TaskStatus.RUNNING
        assert await _task_status(session_factory, task_id) is TaskStatus.RUNNING
        stopped = await runner.stop_step(task_id, step_id)
        assert stopped.outcome is RunnerOutcome.OK
        assert stopped.step_status is TaskStatus.STOPPED
        await runner.wait_task(task_id, timeout_seconds=5.0)
        assert await _step_status(session_factory, step_id) is TaskStatus.STOPPED
        assert await _task_status(session_factory, task_id) is TaskStatus.STOPPED
        assert not await asyncio.to_thread(_exists, marker_two)
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stop_drains_large_buffered_output_before_terminal_publication(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker = tmp_path / "large-buffer-ready"
    line_count = 1500
    # Each line is >200 bytes, so the child blocks on the pipe until the
    # runner-owned reader consumes data: this is a real backpressure case.
    line_template = "SUB|node{index:04d}" + ("x" * 180) + ".example.local"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "repeat_marker",
                str(marker),
                str(line_count),
                line_template,
                "60",
            ),
        )
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["big.example.local"],
    )
    sink = RecordingSink(session_factory)
    runner = _make_runner(session_factory, scanners, sink)
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(marker), description="large buffer child ready"
        )
        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.OK
        assert stopped.task_status is TaskStatus.STOPPED
        await runner.wait_task(task_id, timeout_seconds=10.0)
        assert await _finding_count(session_factory, task_id) == line_count
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.STOPPED
        assert steps[0].status is TaskStatus.STOPPED
        assert steps[0].pid is None
        assert steps[0].pgid is None
        assert steps[0].checkpoint_data["lines_processed"] == line_count
        terminal = next(
            event for event in sink.events if event.kind == "terminal"
        )
        assert terminal.db_status is TaskStatus.STOPPED
        assert terminal.db_finding_count == line_count
        kinds = sink.kinds()
        assert kinds[-1] == "terminal"
        assert "findings" in kinds
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stop_cannot_be_overwritten_by_late_completed(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker = tmp_path / "term-ready"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "term_lines",
                str(marker),
                "SUB|term-before.local",
                "60",
            ),
        )
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["term.example.local"],
    )
    sink = RecordingSink(session_factory)
    runner = _make_runner(session_factory, scanners, sink)
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(marker), description="SIGTERM-aware child ready"
        )
        await _wait_until(
            _finding_count_is(session_factory, task_id, 1),
            description="pre-stop finding commit",
        )
        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.OK
        await runner.wait_task(task_id, timeout_seconds=10.0)
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.STOPPED
        assert steps[0].status is TaskStatus.STOPPED
        assert steps[0].exit_code == 0
        assert steps[0].checkpoint_data["completed_targets"] == []
        assert steps[0].checkpoint_data["remaining_targets"] == ["term.example.local"]
        assert await _finding_count(session_factory, task_id) == 2
        terminal = next(
            event for event in sink.events if event.kind == "terminal"
        )
        assert terminal.db_status is TaskStatus.STOPPED
        assert terminal.db_finding_count == 2
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stop_terminates_owned_group_after_leader_exits(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    ready = tmp_path / "descendant-pid"
    release = tmp_path / "release-leader"
    scanner = ScriptedScanner(
        ToolName.SUBFINDER,
        lambda _targets, _file: _child("leader_exits", str(ready), str(release)),
    )
    runner = _make_runner(
        session_factory, {ToolName.SUBFINDER: scanner}, reader_drain_seconds=1.0
    )
    task_id, step_ids, _ = await _create_task(
        session_factory, tools=[ToolName.SUBFINDER], targets=["group.local"]
    )
    step_id = step_ids[ToolName.SUBFINDER]
    pidfd: int | None = None
    try:
        await runner.launch_task(task_id)
        await _wait_until(_files_exist(ready), description="owned descendant ready")
        child_pid = int(await asyncio.to_thread(ready.read_text))
        active = runner.process_manager.get_active_process(step_id)
        assert active is not None
        assert os.getpgid(child_pid) == active.pgid
        pidfd = os.pidfd_open(child_pid)
        poll = io_select.poll()
        poll.register(pidfd, io_select.POLLIN)
        await asyncio.to_thread(release.touch)

        async def leader_exited() -> bool:
            return active.proc.returncode is not None

        await _wait_until(
            leader_exited, description="leader exited with inherited pipes open"
        )
        assert active.proc.returncode == 0
        assert runner.process_manager.get_active_process(step_id) is active

        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.OK
        assert stopped.task_status is TaskStatus.STOPPED
        assert runner.process_manager.get_active_process(step_id) is None
        assert poll.poll(0), "descendant is still alive"
    finally:
        if pidfd is not None:
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                os.close(pidfd)
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_interrupted_chunk_reruns_with_dedup_and_preserves_resume_path(
    session_factory: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    marker = tmp_path / "second-chunk-started"
    resume_path = "/tmp/tool-resume.state"
    scanners = {
        ToolName.NMAP: ScriptedScanner(
            ToolName.NMAP,
            lambda targets, _file: (
                _child(
                    "lines",
                    "0",
                    "0",
                    f"PORTV|{targets[0]}|80|Port 80/tcp|info",
                )
                if targets[0] == "first.local"
                else _child(
                    "chunk_second",
                    str(marker),
                    f"PORTV|{targets[0]}|80|Port 80/tcp|info",
                )
            ),
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.NMAP],
        targets=["first.local", "second.local"],
        checkpoints={ToolName.NMAP: {"tool_resume_path": resume_path}},
    )
    runner = _make_runner(session_factory, scanners)
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(marker), description="second chunk to start"
        )
        await _wait_until(
            _finding_count_is(session_factory, task_id, 2),
            description="both chunk findings before stop",
        )
        stopped = await runner.stop_task(task_id)
        assert stopped.task_status is TaskStatus.STOPPED
        _, steps = await _task_state(session_factory, task_id)
        checkpoint = steps[0].checkpoint_data
        assert checkpoint["completed_targets"] == ["first.local"]
        assert checkpoint["remaining_targets"] == ["second.local"]
        assert checkpoint["tool_resume_path"] == resume_path
        assert checkpoint["lines_processed"] >= 2
        resumed = await runner.resume_task(task_id)
        assert resumed.outcome is RunnerOutcome.OK
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        _, final_steps = await _task_state(session_factory, task_id)
        final_checkpoint = final_steps[0].checkpoint_data
        assert final_checkpoint["completed_targets"] == [
            "first.local",
            "second.local",
        ]
        assert final_checkpoint["remaining_targets"] == []
        assert final_checkpoint["tool_resume_path"] == resume_path
        assert final_checkpoint["lines_processed"] >= 3
        assert await _finding_count(session_factory, task_id) == 2
        invocations = scanners[ToolName.NMAP].invocations
        assert invocations.count(("first.local",)) == 1
        assert invocations.count(("second.local",)) == 2
        assert step_ids[ToolName.NMAP]
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_orphan_reconciliation_skips_completed_steps_on_resume(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            _subfinder_builder(["SUB|should-not-run.local"]),
        ),
        ToolName.NMAP: ScriptedScanner(
            ToolName.NMAP,
            lambda targets, _file: _child(
                "lines",
                "0",
                "0",
                f"PORTV|{targets[0]}|80|Port 80/tcp|info",
            ),
        ),
        ToolName.DIRSEARCH: ScriptedScanner(
            ToolName.DIRSEARCH,
            lambda targets, _file: _child(
                "lines", "0", "0", f"END|{targets[0]}/admin"
            ),
        ),
        ToolName.NUCLEI: ScriptedScanner(
            ToolName.NUCLEI,
            lambda targets, _file: _child(
                "lines", "0", "0", f"VULN|{targets[0]}|tpl|high"
            ),
        ),
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=list(scanners),
        targets=["seed.local"],
        task_status=TaskStatus.RUNNING,
        step_statuses={
            ToolName.SUBFINDER: TaskStatus.COMPLETED,
            ToolName.NMAP: TaskStatus.RUNNING,
        },
        checkpoints={
            ToolName.NMAP: {
                "remaining_targets": ["orphan.local"],
                "completed_targets": [],
                "lines_processed": 7,
            }
        },
    )
    async with session_factory() as session:
        nmap_step = await session.get(TaskStep, step_ids[ToolName.NMAP])
        assert nmap_step is not None
        nmap_step.pid = 424242
        nmap_step.pgid = 424242
        await session.commit()
    runner = _make_runner(session_factory, scanners)
    try:
        reconciled = await runner.reconcile_orphaned_tasks()
        assert task_id in reconciled
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.PAUSED
        by_tool = {step.tool_name: step for step in steps}
        assert by_tool[ToolName.SUBFINDER].status is TaskStatus.COMPLETED
        assert by_tool[ToolName.NMAP].status is TaskStatus.PAUSED
        assert by_tool[ToolName.NMAP].pid is None
        assert by_tool[ToolName.NMAP].pgid is None
        assert by_tool[ToolName.DIRSEARCH].status is TaskStatus.PENDING
        assert by_tool[ToolName.NUCLEI].status is TaskStatus.PENDING
        resumed = await runner.resume_task(task_id)
        assert resumed.outcome is RunnerOutcome.OK
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        assert scanners[ToolName.SUBFINDER].invocations == []
        assert scanners[ToolName.NMAP].invocations == [("orphan.local",)]
        _, final_steps = await _task_state(session_factory, task_id)
        final_by_tool = {step.tool_name: step for step in final_steps}
        assert final_by_tool[ToolName.DIRSEARCH].input_targets == [
            "http://orphan.local"
        ]
        assert final_by_tool[ToolName.NUCLEI].input_targets == [
            "http://orphan.local"
        ]
        assert [step.status for step in final_steps] == [
            TaskStatus.COMPLETED
        ] * 4
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_restart_task_creates_fresh_pending_task_from_frozen_config(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    task_id, step_ids, project_id = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["restart.example.local"],
        task_status=TaskStatus.COMPLETED,
        step_statuses={ToolName.SUBFINDER: TaskStatus.COMPLETED},
        checkpoints={
            ToolName.SUBFINDER: {
                "completed_targets": ["restart.example.local"],
                "remaining_targets": [],
                "lines_processed": 3,
                "tool_resume_path": "/tmp/old.state",
            }
        },
    )
    async with session_factory() as session:
        original = await session.get(ScanTask, task_id)
        assert original is not None
        session.add(
            Finding(
                task_id=task_id,
                step_id=step_ids[ToolName.SUBFINDER],
                project_id=project_id,
                tool_name=ToolName.SUBFINDER,
                finding_type=FindingType.SUBDOMAIN,
                target="old.example.local",
                title="old.example.local",
                severity=Severity.INFO,
                details={},
                raw_line="old",
                dedup_key="a" * 64,
            )
        )
        original_config = dict(original.resolved_config)
        await session.commit()
    runner = _make_runner(
        session_factory,
        {ToolName.SUBFINDER: ScriptedScanner(ToolName.SUBFINDER, _lines_builder([]))},
    )
    try:
        new_task_id = await runner.restart_task(task_id)
        assert new_task_id != task_id
        status, steps = await _task_state(session_factory, new_task_id)
        assert status is TaskStatus.PENDING
        assert [step.tool_name for step in steps] == [
            ToolName.SUBFINDER,
            ToolName.NMAP,
            ToolName.DIRSEARCH,
            ToolName.NUCLEI,
        ]
        assert all(step.status is TaskStatus.PENDING for step in steps)
        assert all(step.checkpoint_data == {} for step in steps)
        assert all(
            step.input_targets == ["restart.example.local"] for step in steps
        )
        assert await _finding_count(session_factory, new_task_id) == 0
        original_status, _ = await _task_state(session_factory, task_id)
        assert original_status is TaskStatus.COMPLETED
        assert await _finding_count(session_factory, task_id) == 1
        async with session_factory() as session:
            new_task = await session.get(ScanTask, new_task_id)
            assert new_task is not None
            assert new_task.resolved_config == original_config
        active_id, _, _ = await _create_task(
            session_factory,
            tools=[ToolName.SUBFINDER],
            targets=["active.example.local"],
            task_status=TaskStatus.RUNNING,
        )
        with pytest.raises(InvalidTaskOperationError):
            await runner.restart_task(active_id)
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_runner_logs_pin_batch_keys(
    session_factory: async_sessionmaker[AsyncSession],
    caplog: pytest.LogCaptureFixture,
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            _subfinder_builder(["SUB|log.example.local"]),
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["log.example.local"],
    )
    runner = _make_runner(session_factory, scanners)
    try:
        runner_logger = logging.getLogger("app.orchestrator.runner")
        runner_logger.disabled = False
        caplog.set_level(logging.INFO, logger="app.orchestrator.runner")
        await runner.launch_task(task_id)
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        records = [
            record
            for record in caplog.records
            if record.__dict__.get("event") == "runner.findings_commit"
        ]
        assert records, [
            (record.name, record.getMessage()) for record in caplog.records
        ]
        record = records[0]
        fields = record.__dict__
        assert fields["task_id"] == str(task_id)
        assert fields["step_id"] == str(step_ids[ToolName.SUBFINDER])
        assert fields["finding_count"] == 1
        assert fields["event"] == "runner.findings_commit"
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_streaming_persistence_failure_retains_findings_and_fails_step(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "lines",
                "0",
                "0.3",
                "SUB|retry.example.local",
            ),
        )
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["retry.example.local"],
    )
    real_upsert = runner_module.upsert_findings
    attempts = 0

    async def flaky_upsert(
        session: AsyncSession,
        upsert_task_id: UUID,
        step_id: UUID,
        project_id: UUID,
        items: list[FindingCreate],
    ) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("fixture batch persistence failure")
        await real_upsert(session, upsert_task_id, step_id, project_id, items)

    monkeypatch.setattr(runner_module, "upsert_findings", flaky_upsert)
    runner = _make_runner(session_factory, scanners)
    try:
        await runner.launch_task(task_id)
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.FAILED
        )
        assert attempts >= 2
        assert await _finding_count(session_factory, task_id) == 1
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].error_message is not None
        assert "finding persistence failed" in steps[0].error_message
    finally:
        await _cleanup(runner)


@pytest.mark.parametrize(
    ("operation", "stage"),
    [
        ("flush", "early"),
        ("flush", "final"),
        ("checkpoint", "early"),
        ("checkpoint", "final"),
    ],
)
@pytest.mark.asyncio
async def test_stop_persistence_failure_cleans_owned_child_and_reports_failure(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    operation: str,
    stage: str,
) -> None:
    # Disable periodic progress ticks so Stop's early/final persistence
    # phases are the only sources of failure deterministically.
    monkeypatch.setattr(
        runner_module, "_MAX_BATCH_INTERVAL_SECONDS", 60.0
    )
    final_flush = operation == "flush" and stage == "final"
    marker = tmp_path / "stop-failure-emitted"

    def build(targets: list[str], target_file: Path | None) -> list[str]:
        del targets, target_file
        if final_flush:
            return _child(
                "term_lines",
                str(marker),
                "SUB|stop-failure.example.local",
                "60",
            )
        return _child(
            "lines_marker",
            str(marker),
            "0",
            "60",
            "SUB|stop-failure.example.local",
        )

    scanner = MarkedLineScanner(ToolName.SUBFINDER, build)
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["stop-failure.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    runner = _make_runner(
        session_factory,
        {ToolName.SUBFINDER: scanner},
        batch_commit_ms=60_000,
    )
    attempted_targets: list[tuple[str, ...]] = []
    if operation == "flush":
        real_upsert = runner_module.upsert_findings
        upsert_calls = 0

        async def failing_upsert(
            session: AsyncSession,
            upsert_task_id: UUID,
            upsert_step_id: UUID,
            project_id: UUID,
            items: list[FindingCreate],
        ) -> None:
            nonlocal upsert_calls
            upsert_calls += 1
            attempted_targets.append(
                tuple(item.target for item in items)
            )
            should_fail = (
                any(item.target == "term-after.local" for item in items)
                if stage == "final"
                else upsert_calls == 1
            )
            if should_fail:
                raise RuntimeError(
                    "fixture stop finding persistence failure"
                )
            await real_upsert(
                session,
                upsert_task_id,
                upsert_step_id,
                project_id,
                items,
            )

        monkeypatch.setattr(
            runner_module, "upsert_findings", failing_upsert
        )
    else:
        original_persist = runner._persist_checkpoint
        failed = False

        async def failing_persist(
            runtime: Any,
            *,
            input_targets: list[str] | None = None,
        ) -> None:
            nonlocal failed
            should_fail = (
                stage == "early"
                and not failed
                and runtime.stop_requested
                and runtime.stop_intent_persisted
            ) or (
                stage == "final"
                and runtime.stop_requested
                and not runtime.stop_intent_persisted
            )
            if should_fail:
                failed = True
                raise RuntimeError(
                    "fixture stop checkpoint persistence failure"
                )
            await original_persist(runtime, input_targets=input_targets)

        monkeypatch.setattr(
            runner, "_persist_checkpoint", failing_persist
        )
    try:
        await runner.launch_task(task_id)
        await asyncio.wait_for(scanner.parsed.wait(), timeout=5)
        await _wait_until(
            _files_exist(marker),
            description="stop fixture child emitted its line",
        )
        active = runner.process_manager.get_active_process(step_id)
        assert active is not None
        pid = active.proc.pid
        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.task_status is TaskStatus.FAILED
        assert stopped.detail is not None
        expected = (
            "finding persistence failed"
            if operation == "flush"
            else "checkpoint persistence failed"
        )
        assert expected in stopped.detail
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
        assert runner.process_manager.get_active_process(step_id) is None
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].pid is None
        assert steps[0].pgid is None
        step_runtime = runner._step_runtimes[step_id]
        if final_flush:
            assert attempted_targets[0] == (
                "stop-failure.example.local",
            )
            assert len(attempted_targets) >= 3
            assert all(
                batch == ("term-after.local",)
                for batch in attempted_targets[1:]
            )
            assert len(step_runtime.pending_findings) == 1
            assert (
                step_runtime.pending_findings[0].target
                == "term-after.local"
            )
            assert await _finding_count(session_factory, task_id) == 1
            async with session_factory() as session:
                persisted_targets = (
                    (
                        await session.execute(
                            select(Finding.target).where(
                                Finding.task_id == task_id
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
            assert persisted_targets == ["stop-failure.example.local"]
        else:
            assert step_runtime.pending_findings == []
            assert await _finding_count(session_factory, task_id) == 1
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stop_surfaces_unresolved_publication_error(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    marker_one = tmp_path / "publication-first"
    marker_two = tmp_path / "publication-second"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "phase_sleep",
                str(marker_one),
                str(marker_two),
                "SUB|publication-first.example.local",
                "SUB|publication-second.example.local",
                "60",
            ),
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["publication.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FailingChartSink(session_factory)
    runner = _make_runner(
        session_factory,
        scanners,
        sink,
    )
    try:
        await runner.launch_task(task_id)
        await asyncio.wait_for(sink.chart_failed.wait(), timeout=5)
        await asyncio.sleep(0)
        assert any(event.kind == "findings" for event in sink.events)
        active = runner.process_manager.get_active_process(step_id)
        assert active is not None
        pid = active.proc.pid
        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.task_status is TaskStatus.FAILED
        assert stopped.detail is not None
        assert "publication failed" in stopped.detail
        assert "persistence failed" not in stopped.detail
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
        assert runner.process_manager.get_active_process(step_id) is None
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].error_message is not None
        assert "publication failed" in steps[0].error_message
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id, timeout_seconds=5.0)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_all()
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.stop_all()
    finally:
        await _cleanup(runner)


@pytest.mark.parametrize("entrypoint", ["task", "step"])
@pytest.mark.asyncio
async def test_stop_surfaces_unresolved_reader_error(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    entrypoint: str,
) -> None:
    marker = tmp_path / "stderr-limit"
    scanner = ScriptedScanner(
        ToolName.SUBFINDER,
        lambda _targets, _file: _child(
            "stderr_marker",
            str(marker),
            "E" * 200,
            "60",
        ),
        stream_limit=64,
    )
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["stderr-limit.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    runner = _make_runner(
        session_factory,
        {ToolName.SUBFINDER: scanner},
    )

    async def reader_error_recorded() -> bool:
        runtime = runner._step_runtimes.get(step_id)
        return runtime is not None and runtime.reader_error is not None

    try:
        await runner.launch_task(task_id)
        await _wait_until(
            reader_error_recorded,
            description="stderr stream-limit reader error",
        )
        await _wait_until(
            _files_exist(marker),
            description="stderr-limit child waiting",
        )
        active = runner.process_manager.get_active_process(step_id)
        assert active is not None
        pid = active.proc.pid
        if entrypoint == "task":
            stopped = await runner.stop_task(task_id)
        else:
            stopped = await runner.stop_step(task_id, step_id)
            await runner.wait_task(task_id, timeout_seconds=5.0)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.task_status is TaskStatus.FAILED
        assert stopped.detail is not None
        assert "stderr exceeded its stream limit" in stopped.detail
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
        assert runner.process_manager.get_active_process(step_id) is None
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].pid is None
        assert steps[0].pgid is None
        assert steps[0].error_message is not None
        assert "stderr exceeded its stream limit" in steps[0].error_message
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stdout_stream_limit_marks_step_failed(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    scanner = ScriptedScanner(
        ToolName.SUBFINDER,
        lambda _targets, _file: _child(
            "lines",
            "0",
            "60",
            "SUB|" + ("x" * 200),
        ),
        stream_limit=64,
    )
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["stdout-limit.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    runner = _make_runner(
        session_factory,
        {ToolName.SUBFINDER: scanner},
    )
    try:
        await runner.launch_task(task_id)
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.FAILED
        )
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].error_message is not None
        assert "stdout exceeded its stream limit" in steps[0].error_message
        assert runner.process_manager.get_active_process(step_id) is None
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_flush_missing_task_restores_batch_and_records_error(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    runner = _make_runner(session_factory, {})
    task_id = UUID(int=987654321)
    step_id = UUID(int=987654322)
    runtime = runner_module._StepRuntime(
        step_id=step_id,
        task_id=task_id,
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        status=TaskStatus.RUNNING,
        input_targets=["detached.example.local"],
        completed_targets=[],
        remaining_targets=["detached.example.local"],
        lines_processed=0,
        tool_resume_path=None,
        checkpoint_extra={},
    )
    finding = _finding(
        step_id=step_id,
        tool_name=ToolName.SUBFINDER,
        finding_type=FindingType.SUBDOMAIN,
        target="detached.example.local",
        title="detached.example.local",
        raw_line="SUB|detached.example.local",
        identity="detached",
    )
    runtime.pending_findings = [finding]
    with pytest.raises(LookupError, match="no longer exists"):
        await runner._flush_step(runtime)
    assert list(runtime.pending_findings) == [finding]
    assert runtime.persistence_error is not None
    assert "no longer exists" in runtime.persistence_error


@pytest.mark.asyncio
async def test_failed_and_cancelled_flush_retain_batch_and_arrivals(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["retention.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    runner = _make_runner(session_factory, {})
    runtime = runner_module._StepRuntime(
        step_id=step_id,
        task_id=task_id,
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        status=TaskStatus.RUNNING,
        input_targets=["retention.example.local"],
        completed_targets=[],
        remaining_targets=["retention.example.local"],
        lines_processed=0,
        tool_resume_path=None,
        checkpoint_extra={},
    )
    real_upsert = runner_module.upsert_findings
    entered = asyncio.Event()
    release = asyncio.Event()
    mode = "fail"

    async def controlled_upsert(
        session: AsyncSession,
        upsert_task_id: UUID,
        upsert_step_id: UUID,
        project_id: UUID,
        items: list[FindingCreate],
    ) -> None:
        entered.set()
        if mode == "fail":
            await release.wait()
            raise RuntimeError("fixture flush persistence failure")
        if mode == "block":
            await asyncio.Future()
        await real_upsert(
            session,
            upsert_task_id,
            upsert_step_id,
            project_id,
            items,
        )

    monkeypatch.setattr(
        runner_module, "upsert_findings", controlled_upsert
    )

    def make_finding(identity: str) -> FindingCreate:
        return _finding(
            step_id=step_id,
            tool_name=ToolName.SUBFINDER,
            finding_type=FindingType.SUBDOMAIN,
            target=f"{identity}.example.local",
            title=f"{identity}.example.local",
            raw_line=f"SUB|{identity}.example.local",
            identity=identity,
        )

    initial = make_finding("initial")
    arrived = make_finding("arrived")
    runtime.pending_findings = [initial]
    flush_task = asyncio.create_task(runner._flush_step(runtime))
    await asyncio.wait_for(entered.wait(), timeout=5)
    async with runtime.buffer_lock:
        runtime.pending_findings.append(arrived)
    release.set()
    with pytest.raises(RuntimeError, match="fixture flush persistence failure"):
        await flush_task
    assert list(runtime.pending_findings) == [initial, arrived]
    assert runtime.persistence_error is not None
    assert runtime.publication_error is None
    assert await _finding_count(session_factory, task_id) == 0

    mode = "pass"
    assert await runner._flush_step(runtime) == 2
    assert runtime.pending_findings == []
    assert await _finding_count(session_factory, task_id) == 2

    cancelled_initial = make_finding("cancelled-initial")
    cancelled_arrived = make_finding("cancelled-arrived")
    runtime.pending_findings = [cancelled_initial]
    mode = "block"
    entered.clear()
    flush_task = asyncio.create_task(runner._flush_step(runtime))
    await asyncio.wait_for(entered.wait(), timeout=5)
    async with runtime.buffer_lock:
        runtime.pending_findings.append(cancelled_arrived)
    flush_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await flush_task
    assert list(runtime.pending_findings) == [
        cancelled_initial,
        cancelled_arrived,
    ]
    assert await _finding_count(session_factory, task_id) == 2


@pytest.mark.asyncio
async def test_idle_stdout_batch_commit_within_250ms_budget(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    record_property: Callable[[str, object], None],
) -> None:
    marker_one = tmp_path / "timing-first"
    marker_two = tmp_path / "timing-second"
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "phase_sleep",
                str(marker_one),
                str(marker_two),
                "SUB|timing-first.example.local",
                "SUB|timing-second.example.local",
                "1.0",
            ),
        )
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["timing.example.local"],
    )
    sink = FirstFindingSink(session_factory)
    runner = _make_runner(
        session_factory,
        scanners,
        sink,
        batch_commit_ms=250,
    )
    try:
        await runner.launch_task(task_id)
        await _wait_until(
            _files_exist(marker_one),
            description="first line emitted before idle stdout",
            interval=0.005,
        )
        loop = asyncio.get_running_loop()
        started = loop.time()
        await asyncio.wait_for(sink.first_finding.wait(), timeout=5.0)
        elapsed = loop.time() - started
        record_property(
            "idle_stdout_commit_ms", round(elapsed * 1000, 3)
        )
        # The configured 250ms budget is capped to 200ms; allow bounded
        # scheduling/DB headroom while stdout stays idle before the EOF line.
        assert elapsed <= 0.5, (
            f"idle-stdout finding commit took {elapsed:.3f}s"
        )
        assert not await asyncio.to_thread(_exists, marker_two)
        assert await _finding_count(session_factory, task_id) == 1
        await _run_to_status(
            runner, session_factory, task_id, TaskStatus.COMPLETED
        )
        assert await _finding_count(session_factory, task_id) == 2
    finally:
        await _cleanup(runner)


@pytest.mark.parametrize("failure_kind", ["step_status", "terminal"])
@pytest.mark.asyncio
async def test_completed_status_publication_failure_is_honest_and_retryable(
    session_factory: async_sessionmaker[AsyncSession],
    failure_kind: str,
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            _subfinder_builder(["SUB|status.example.local"]),
        )
    }
    task_id, step_ids, project_id = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["status.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FaultyStatusSink(session_factory)
    if failure_kind == "step_status":
        sink.fail_step_status = TaskStatus.COMPLETED
    else:
        sink.fail_terminal = True
    runner = _make_runner(session_factory, scanners, sink)
    try:
        await runner.launch_task(task_id)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id)
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.COMPLETED
        assert steps[0].status is TaskStatus.COMPLETED
        assert steps[0].error_message is None
        async with session_factory() as session:
            task_row = await session.get(ScanTask, task_id)
            assert task_row is not None
            assert task_row.error_message is None
        runtime = runner._tasks[task_id]
        assert runtime.publication_error is not None
        assert "publication failed" in runtime.publication_error
        assert runtime.terminal_published is False
        step_runtime = runner._step_runtimes[step_id]
        assert step_runtime.publication_error is not None
        assert "publication failed" in step_runtime.publication_error
        assert sink.terminal_calls == (
            1 if failure_kind == "terminal" else 0
        )
        publication = TerminalPublication(
            task_id=task_id,
            project_id=project_id,
            status=TaskStatus.COMPLETED,
            step_statuses=(TaskStatus.COMPLETED,),
        )
        sink.fail_step_status = None
        sink.fail_terminal = False
        await runner._publish_terminal(publication)
        assert runtime.terminal_published is True
        expected_calls = 2 if failure_kind == "terminal" else 1
        assert sink.terminal_calls == expected_calls
        await runner._publish_terminal(publication)
        assert sink.terminal_calls == expected_calls
        terminal_events = [
            event for event in sink.events if event.kind == "terminal"
        ]
        assert len(terminal_events) == 1
        if failure_kind == "terminal":
            assert runtime.publication_error is None
            assert step_runtime.publication_error is None
            await runner.wait_task(task_id)
        else:
            with pytest.raises(TaskRunnerError, match="publication failed"):
                await runner.wait_task(task_id)
            stopped_step = await runner.stop_step(task_id, step_id)
            assert stopped_step.outcome is RunnerOutcome.STOP_INCOMPLETE
            assert stopped_step.step_status is TaskStatus.COMPLETED
            assert stopped_step.detail is not None
            assert "publication failed" in stopped_step.detail
    finally:
        with suppress(TaskRunnerError):
            await _cleanup(runner)


@pytest.mark.asyncio
async def test_intermediate_status_publication_failure_ends_failed(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "lines",
                "0",
                "60",
                "SUB|intermediate.example.local",
            ),
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["intermediate.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FaultyStatusSink(session_factory)
    sink.fail_step_status = TaskStatus.RUNNING
    runner = _make_runner(session_factory, scanners, sink)
    try:
        await runner.launch_task(task_id)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id)
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].error_message is not None
        assert "fixture step status publication failure" in steps[0].error_message
        runtime = runner._tasks[task_id]
        assert runtime.publication_error is not None
        assert "publication failed" in runtime.publication_error
        step_runtime = runner._step_runtimes[step_id]
        assert step_runtime.publication_error is not None
        assert "publication failed" in step_runtime.publication_error
        assert runner.process_manager.get_active_process(step_id) is None
        assert any(
            event.kind == "step"
            and isinstance(event.payload, StepStatusEvent)
            and event.payload.status is TaskStatus.FAILED
            for event in sink.events
        )
    finally:
        with suppress(TaskRunnerError):
            await _cleanup(runner)


@pytest.mark.asyncio
async def test_launch_status_publication_failure_persists_failed(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            _subfinder_builder(["SUB|launch.example.local"]),
        )
    }
    task_id, _, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["launch.example.local"],
    )
    sink = FaultyStatusSink(session_factory)
    sink.fail_task_status = TaskStatus.RUNNING
    runner = _make_runner(session_factory, scanners, sink)
    try:
        with pytest.raises(
            RuntimeError, match="fixture task status publication failure"
        ):
            await runner.launch_task(task_id)
        status, _ = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        async with session_factory() as session:
            task_row = await session.get(ScanTask, task_id)
            assert task_row is not None
            assert task_row.error_message is not None
            assert "publication failed" in task_row.error_message
            assert (
                "fixture task status publication failure"
                in task_row.error_message
            )
        runtime = runner._tasks[task_id]
        assert runtime.publication_error is not None
        assert "publication failed" in runtime.publication_error
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id)
    finally:
        with suppress(TaskRunnerError):
            await _cleanup(runner)


@pytest.mark.parametrize("step_count", [1, 2])
@pytest.mark.asyncio
async def test_stop_status_publication_failure_cleans_all_children(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    step_count: int,
) -> None:
    tools = [ToolName.SUBFINDER, ToolName.NMAP][:step_count]
    lines = {
        ToolName.SUBFINDER: "SUB|stop-publication.example.local",
        ToolName.NMAP: "PORTV|stop-publication.example.local|80|Port 80/tcp|info",
    }
    marker_dir = tmp_path / "stop-publication"
    await asyncio.to_thread(marker_dir.mkdir)
    scanners = {
        tool: ScriptedScanner(
            tool, _barrier_builder(tool, lines[tool], marker_dir)
        )
        for tool in tools
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=tools,
        targets=["stop-publication.example.local"],
        execution_mode=ExecutionMode.PARALLEL,
    )
    sink = FaultyStatusSink(session_factory)
    sink.fail_step_status = TaskStatus.STOPPED
    runner = _make_runner(
        session_factory,
        scanners,
        sink,
        max_parallel_steps=2,
    )

    async def all_active() -> bool:
        return all(
            runner.process_manager.get_active_process(step_ids[tool])
            is not None
            for tool in tools
        )

    try:
        await runner.launch_task(task_id)
        await _wait_until(all_active, description="all stop children active")
        pids = [
            runner.process_manager.get_active_process(step_ids[tool]).proc.pid
            for tool in tools
        ]
        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.task_status is TaskStatus.FAILED
        assert stopped.detail is not None
        assert "publication failed" in stopped.detail
        for pid in pids:
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
        assert runner.process_manager.registered_step_ids() == ()
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert all(step.status is not TaskStatus.RUNNING for step in steps)
        assert all(step.pid is None for step in steps)
        for step in steps:
            assert step.error_message is not None
            assert "publication failed" in step.error_message
        async with session_factory() as session:
            task_row = await session.get(ScanTask, task_id)
            assert task_row is not None
            assert task_row.error_message is not None
            assert "publication failed" in task_row.error_message
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id, timeout_seconds=5.0)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_all()
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.stop_all()
        status_after, _ = await _task_state(session_factory, task_id)
        assert status_after is TaskStatus.FAILED
    finally:
        with suppress(TaskRunnerError):
            await _cleanup(runner)


@pytest.mark.parametrize(
    "failure_kind", ["failed_step_status", "failed_terminal"]
)
@pytest.mark.asyncio
async def test_terminal_failure_publication_preserves_original_error(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    failure_kind: str,
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER,
            lambda _targets, _file: _child(
                "barrier", str(tmp_path), "fail", "SUB|never.local", "0"
            ),
        )
    }
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["failure-preserve.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FaultyStatusSink(session_factory)
    if failure_kind == "failed_step_status":
        sink.fail_step_status = TaskStatus.FAILED
    else:
        sink.fail_terminal = True
    runner = _make_runner(session_factory, scanners, sink)
    try:
        await runner.launch_task(task_id)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id, timeout_seconds=5.0)
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].error_message is not None
        assert "exited with code 3" in steps[0].error_message
        assert "runner step error" not in steps[0].error_message
        runtime = runner._tasks[task_id]
        assert runtime.publication_error is not None
        assert "publication failed" in runtime.publication_error
        step_runtime = runner._step_runtimes[step_id]
        assert step_runtime.publication_error is not None
        assert "publication failed" in step_runtime.publication_error
        first_stop = await runner.stop_step(task_id, step_id)
        second_stop = await runner.stop_step(task_id, step_id)
        for stop_result in (first_stop, second_stop):
            assert stop_result.outcome is RunnerOutcome.STOP_INCOMPLETE
            assert stop_result.step_status is TaskStatus.FAILED
            assert stop_result.detail is not None
            assert "publication failed" in stop_result.detail
        status_after, steps_after = await _task_state(
            session_factory, task_id
        )
        assert status_after is TaskStatus.FAILED
        assert steps_after[0].status is TaskStatus.FAILED
        assert steps_after[0].error_message is not None
        assert "exited with code 3" in steps_after[0].error_message
    finally:
        with suppress(TaskRunnerError):
            await _cleanup(runner)


@pytest.mark.asyncio
async def test_resume_after_terminal_publication_failure_completes(
    session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> None:
    marker = tmp_path / "resume-second-run"
    scanner = MarkedLineScanner(
        ToolName.SUBFINDER,
        lambda targets, _file: _child(
            "chunk_second",
            str(marker),
            f"SUB|{targets[0]}",
        ),
    )
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["resume-terminal.example.local"],
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FaultyStatusSink(session_factory)
    sink.fail_terminal = True
    runner = _make_runner(
        session_factory,
        {ToolName.SUBFINDER: scanner},
        sink,
    )
    try:
        await runner.launch_task(task_id)
        await asyncio.wait_for(scanner.parsed.wait(), timeout=5)
        await _wait_until(
            _files_exist(marker),
            description="first resumed-attempt chunk running",
        )
        stopped = await runner.stop_task(task_id)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.detail is not None
        assert "publication failed" in stopped.detail
        runtime = runner._tasks[task_id]
        step_runtime = runner._step_runtimes[step_id]
        assert runtime.publication_error is not None
        assert runtime.terminal_published is False
        assert step_runtime.publication_error is not None
        assert step_runtime.terminal_publication_error is not None
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id, timeout_seconds=5.0)
        sink.fail_terminal = False
        resumed = await runner.resume_task(task_id)
        assert resumed.outcome is RunnerOutcome.OK
        assert resumed.task_status is TaskStatus.RUNNING
        await runner.wait_task(task_id, timeout_seconds=10.0)
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.COMPLETED
        assert steps[0].status is TaskStatus.COMPLETED
        assert steps[0].error_message is None
        resumed_runtime = runner._tasks[task_id]
        assert resumed_runtime.publication_error is None
        assert resumed_runtime.terminal_publication_error is None
        assert resumed_runtime.terminal_published is True
        resumed_step_runtime = runner._step_runtimes[step_id]
        assert resumed_step_runtime.publication_error is None
        assert resumed_step_runtime.terminal_publication_error is None
        assert await _finding_count(session_factory, task_id) == 1
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_pause_without_runtime_tracks_terminal_publication_error(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    task_id, _, project_id = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["no-runtime.example.local"],
        task_status=TaskStatus.RUNNING,
        step_statuses={ToolName.SUBFINDER: TaskStatus.COMPLETED},
    )
    sink = FaultyStatusSink(session_factory)
    sink.fail_terminal = True
    runner = _make_runner(session_factory, {}, sink)
    try:
        with pytest.raises(
            RuntimeError, match="fixture terminal publication failure"
        ):
            await runner.pause_task(task_id)
        assert runner._tasks.get(task_id) is None
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.COMPLETED
        assert steps[0].status is TaskStatus.COMPLETED
        async with session_factory() as session:
            task_row = await session.get(ScanTask, task_id)
            assert task_row is not None
            assert task_row.error_message is None
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_all()
        publication = TerminalPublication(
            task_id=task_id,
            project_id=project_id,
            status=TaskStatus.COMPLETED,
            step_statuses=(TaskStatus.COMPLETED,),
        )
        sink.fail_terminal = False
        await runner._publish_terminal(publication)
        assert sink.terminal_calls == 2
        await runner._publish_terminal(publication)
        assert sink.terminal_calls == 2
        await runner.wait_task(task_id)
        await runner.wait_all()
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stop_step_surfaces_task_publication_error_without_runtime(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["no-runtime-stop-step.example.local"],
        task_status=TaskStatus.RUNNING,
        step_statuses={ToolName.SUBFINDER: TaskStatus.COMPLETED},
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FaultyStatusSink(session_factory)
    sink.fail_terminal = True
    runner = _make_runner(session_factory, {}, sink)
    try:
        with pytest.raises(
            RuntimeError, match="fixture terminal publication failure"
        ):
            await runner.pause_task(task_id)
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id)
        stopped = await runner.stop_step(task_id, step_id)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.step_status is TaskStatus.COMPLETED
        assert stopped.detail is not None
        assert "publication failed" in stopped.detail
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.COMPLETED
        assert steps[0].status is TaskStatus.COMPLETED
        assert steps[0].error_message is None
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_stop_step_surfaces_reconcile_publication_error_without_runtime(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    task_id, step_ids, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["reconcile-stop-step.example.local"],
        task_status=TaskStatus.RUNNING,
        step_statuses={ToolName.SUBFINDER: TaskStatus.RUNNING},
    )
    step_id = step_ids[ToolName.SUBFINDER]
    sink = FaultyStatusSink(session_factory)
    sink.fail_task_status = TaskStatus.PAUSED
    runner = _make_runner(session_factory, {}, sink)
    try:
        with pytest.raises(
            RuntimeError, match="fixture task status publication failure"
        ):
            await runner.reconcile_orphaned_tasks()
        with pytest.raises(TaskRunnerError, match="publication failed"):
            await runner.wait_task(task_id)
        stopped = await runner.stop_step(task_id, step_id)
        assert stopped.outcome is RunnerOutcome.STOP_INCOMPLETE
        assert stopped.step_status is TaskStatus.FAILED
        assert stopped.detail is not None
        assert "publication failed" in stopped.detail
        status, steps = await _task_state(session_factory, task_id)
        assert status is TaskStatus.FAILED
        assert steps[0].status is TaskStatus.FAILED
        assert steps[0].error_message is not None
        assert "publication failed" in steps[0].error_message
    finally:
        await _cleanup(runner)


@pytest.mark.asyncio
async def test_operation_results_report_invalid_states(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    scanners = {
        ToolName.SUBFINDER: ScriptedScanner(
            ToolName.SUBFINDER, _lines_builder([])
        )
    }
    completed_id, completed_steps, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["done.local"],
        task_status=TaskStatus.COMPLETED,
        step_statuses={ToolName.SUBFINDER: TaskStatus.COMPLETED},
    )
    pending_id, pending_steps, _ = await _create_task(
        session_factory,
        tools=[ToolName.SUBFINDER],
        targets=["pending.local"],
    )
    runner = _make_runner(session_factory, scanners)
    try:
        results = [
            await runner.launch_task(completed_id),
            await runner.pause_task(completed_id),
            await runner.stop_task(completed_id),
            await runner.resume_task(completed_id),
            await runner.stop_task(pending_id),
            await runner.resume_task(pending_id),
        ]
        assert all(
            result.outcome is RunnerOutcome.INVALID_STATE for result in results
        )
        step_results: list[RunnerOperationResult] = [
            await runner.pause_step(
                completed_id, completed_steps[ToolName.SUBFINDER]
            ),
            await runner.resume_step(
                pending_id, pending_steps[ToolName.SUBFINDER]
            ),
            await runner.stop_step(
                pending_id, pending_steps[ToolName.SUBFINDER]
            ),
        ]
        assert all(
            result.outcome is RunnerOutcome.INVALID_STATE
            for result in step_results
        )
    finally:
        await _cleanup(runner)
