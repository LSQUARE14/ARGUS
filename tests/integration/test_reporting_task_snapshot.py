"""Verify complete stored task snapshots against isolated PostgreSQL."""

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Select, event, text, update
from sqlalchemy.engine import Connection, ExecutionContext, ScalarResult
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.analytics.aggregator import AnalyticsService
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_task_snapshot import read_task_snapshot
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingRead
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import StepRead, TaskRead

_TIME = datetime(2026, 12, 15, 12, tzinfo=UTC)
_TARGET = "stored-snapshot.example.invalid"


def _project(name: str) -> Project:
    return Project(id=uuid4(), name=name, targets=[_TARGET])


def _task(project: Project, status: TaskStatus) -> ScanTask:
    return ScanTask(
        id=uuid4(),
        project_id=project.id,
        name="Stored task",
        targets=[_TARGET],
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
        status=status,
    )


def _step(
    task: ScanTask,
    number: int,
    order: int,
    *,
    status: TaskStatus = TaskStatus.COMPLETED,
    started_at: datetime | None = None,
    pid: int | None = None,
    pgid: int | None = None,
    exit_code: int | None = None,
) -> TaskStep:
    return TaskStep(
        id=UUID(int=number),
        task_id=task.id,
        step_order=order,
        tool_name=ToolName.NMAP,
        input_targets=[_TARGET],
        status=status,
        started_at=started_at,
        pid=pid,
        pgid=pgid,
        exit_code=exit_code,
        finished_at=_TIME if status is TaskStatus.COMPLETED else None,
        checkpoint_data={"saved": True},
    )


def _finding(task: ScanTask, step: TaskStep, number: int) -> Finding:
    return Finding(
        id=UUID(int=number),
        task_id=task.id,
        project_id=task.project_id,
        step_id=step.id,
        tool_name=step.tool_name,
        finding_type=FindingType.PORT,
        target=_TARGET,
        title="Stored observation",
        severity=Severity.INFO,
        port=443,
        protocol="tcp",
        details={"source": "import"},
        raw_line="synthetic stored observation",
        dedup_key=f"{number:064x}",
        discovered_at=_TIME,
    )


async def test_complete_task_scope_and_stable_order(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project, foreign_project = _project("Snapshot project"), _project("Other project")
    task = _task(project, TaskStatus.STOPPED)
    sibling = _task(project, TaskStatus.COMPLETED)
    timestamp_step = _step(task, 4, 1, started_at=_TIME)
    pid_step = _step(task, 3, 1, pid=100)
    pgid_step = _step(task, 2, 2, pgid=100)
    exit_step = _step(task, 1, 3, exit_code=0)
    pending_step = _step(task, 5, 0, status=TaskStatus.PENDING, pid=0, pgid=-1)
    finished_without_launch = _step(task, 6, 4)
    sibling_step = _step(sibling, 7, 0, started_at=_TIME)
    launched = [timestamp_step, pid_step, pgid_step, exit_step]
    eligible = [_finding(task, launched[number % 4], number) for number in range(1, 206)]
    eligible[0].discovered_at = _TIME + timedelta(days=1)
    eligible[-1].discovered_at = _TIME - timedelta(days=1)
    foreign_finding = _finding(task, timestamp_step, 206)
    foreign_finding.project_id = foreign_project.id

    async with session_factory.begin() as writer:
        writer.add_all([project, foreign_project])
        await writer.flush()
        writer.add_all([task, sibling])
        await writer.flush()
        writer.add_all([*launched, pending_step, finished_without_launch, sibling_step])
        await writer.flush()
        writer.add_all(
            [
                *eligible,
                foreign_finding,
                _finding(task, sibling_step, 207),
                _finding(sibling, timestamp_step, 208),
                _finding(sibling, sibling_step, 209),
                _finding(task, pending_step, 210),
                _finding(task, finished_without_launch, 211),
            ]
        )

    snapshot = await read_task_snapshot(session_factory, task.id)

    assert snapshot is not None
    assert isinstance(snapshot.task, TaskRead)
    assert snapshot.task.id == task.id
    assert snapshot.can_export is True
    assert snapshot.allowed_actions == ["resume", "restart"]
    assert all(isinstance(step, StepRead) for step in snapshot.steps)
    assert [step.allowed_actions for step in snapshot.steps] == [
        [],
        ["restart"],
        ["restart"],
        ["restart"],
        ["restart"],
        ["restart"],
    ]
    assert [step.id.int for step in snapshot.steps] == [5, 3, 4, 2, 1, 6]
    assert all(isinstance(finding, FindingRead) for finding in snapshot.findings)
    assert [finding.id.int for finding in snapshot.findings] == [1, *range(204, 1, -1), 205]
    assert snapshot.findings[0].details == {"source": "import"}
    assert snapshot.findings[0].raw_line == "synthetic stored observation"
    assert snapshot.task.findings_count == snapshot.analytics.total_findings == 205
    assert snapshot.analytics.unique_findings == 205
    assert snapshot.analytics.scope_type == "task" and snapshot.analytics.scope_id == task.id
    assert snapshot.analytics.port_distribution == [{"port": 443, "count": 205}]
    assert await read_task_snapshot(session_factory, task.id) == snapshot


async def test_missing_empty_export_eligibility_and_session_release(
    session_factory: async_sessionmaker[AsyncSession],
    test_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = _project("Empty snapshot project")
    tasks = [_task(project, status) for status in TaskStatus]
    async with session_factory.begin() as writer:
        writer.add(project)
        await writer.flush()
        writer.add_all(tasks)

    commands: list[str] = []
    checkin = Mock()
    real_summarize = AnalyticsService.summarize_snapshot

    def record_statement(
        _connection: Connection,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: ExecutionContext | None,
        _executemany: bool,
    ) -> None:
        commands.append(statement.split(maxsplit=1)[0].upper())

    async def summarize_after_checkin(
        scope: str, task_id: UUID, findings: Sequence[FindingRead]
    ) -> AnalyticsSummary:
        checkin.assert_called_once()
        assert scope == "task"
        return await real_summarize("task", task_id, findings)

    monkeypatch.setattr(
        AnalyticsService, "summarize_snapshot", staticmethod(summarize_after_checkin)
    )
    event.listen(test_engine.sync_engine, "checkin", checkin)
    event.listen(test_engine.sync_engine, "before_cursor_execute", record_statement)
    try:
        for task in tasks:
            snapshot = await read_task_snapshot(session_factory, task.id)
            assert snapshot is not None
            assert snapshot.task.status is task.status
            assert snapshot.can_export is (
                task.status in {TaskStatus.COMPLETED, TaskStatus.STOPPED, TaskStatus.FAILED}
            )
            assert snapshot.steps == []
            assert snapshot.findings == []
            assert (
                snapshot.allowed_actions
                == {
                    TaskStatus.PENDING: [],
                    TaskStatus.RUNNING: ["pause", "stop"],
                    TaskStatus.PAUSING: ["stop"],
                    TaskStatus.PAUSED: ["resume", "stop"],
                    TaskStatus.STOPPED: ["restart"],
                    TaskStatus.COMPLETED: ["restart"],
                    TaskStatus.FAILED: ["restart"],
                }[task.status]
            )
            assert snapshot.task.findings_count == snapshot.analytics.total_findings == 0
            checkin.reset_mock()
        assert await read_task_snapshot(session_factory, uuid4()) is None
        checkin.assert_called_once()
        assert set(commands) == {"SET", "SELECT"}
    finally:
        event.remove(test_engine.sync_engine, "before_cursor_execute", record_statement)
        event.remove(test_engine.sync_engine, "checkin", checkin)


async def test_commit_after_first_read_is_visible_in_next_snapshot(
    session_factory: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project("Concurrent snapshot project")
    task = _task(project, TaskStatus.RUNNING)
    step = _step(task, 1, 0, status=TaskStatus.RUNNING, started_at=_TIME)
    original = _finding(task, step, 1)
    async with session_factory.begin() as writer:
        writer.add(project)
        await writer.flush()
        writer.add(task)
        await writer.flush()
        writer.add(step)
        await writer.flush()
        writer.add(original)

    committed = False
    real_scalars = AsyncSession.scalars

    async def commit_between_queries[Row](
        session: AsyncSession, statement: Select[tuple[Row]]
    ) -> ScalarResult[Row]:
        nonlocal committed
        if not committed:
            assert not session.autoflush
            assert await session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
            assert await session.scalar(text("SHOW transaction_read_only")) == "on"
            async with asyncio.timeout(5), session_factory.begin() as writer:
                await writer.execute(
                    update(ScanTask)
                    .where(ScanTask.id == task.id)
                    .values(status=TaskStatus.COMPLETED)
                )
                await writer.execute(
                    update(TaskStep)
                    .where(TaskStep.id == step.id)
                    .values(status=TaskStatus.COMPLETED)
                )
                await writer.execute(
                    update(Finding).where(Finding.id == original.id).values(title="Enriched")
                )
                writer.add(_finding(task, step, 2))
            committed = True
        return await real_scalars(session, statement)

    with monkeypatch.context() as patch:
        patch.setattr(AsyncSession, "scalars", commit_between_queries)
        during = await read_task_snapshot(session_factory, task.id)
    after = await read_task_snapshot(session_factory, task.id)

    assert committed and during is not None and after is not None
    assert during.task.status is during.steps[0].status is TaskStatus.RUNNING
    assert during.can_export is False
    assert during.task.findings_count == during.analytics.total_findings == 1
    assert [(finding.id.int, finding.title) for finding in during.findings] == [
        (1, "Stored observation")
    ]
    assert after.task.status is after.steps[0].status is TaskStatus.COMPLETED
    assert after.can_export is True
    assert after.task.findings_count == after.analytics.total_findings == 2
    assert [(finding.id.int, finding.title) for finding in after.findings] == [
        (2, "Stored observation"),
        (1, "Enriched"),
    ]
