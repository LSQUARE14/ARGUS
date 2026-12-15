"""Exercise the stored task-detail reader against the isolated PostgreSQL database."""

import asyncio
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import ColumnElement, event, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app import reporting_task_detail
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_findings import query_findings_page
from app.reporting_task_detail import read_task_detail
from app.schemas.finding import FindingFilterParams, PaginatedFindings
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import StepRead, TaskRead

_TIME = datetime(2026, 12, 15, 12, tzinfo=UTC)
_TARGET = "stored-task.example.invalid"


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
    status: TaskStatus,
    *,
    tool: ToolName = ToolName.NMAP,
    started_at: datetime | None = None,
    exit_code: int | None = None,
    pid: int | None = None,
) -> TaskStep:
    return TaskStep(
        id=UUID(int=number),
        task_id=task.id,
        step_order=order,
        tool_name=tool,
        input_targets=[_TARGET],
        status=status,
        started_at=started_at,
        exit_code=exit_code,
        pid=pid,
        finished_at=_TIME if status in {TaskStatus.COMPLETED, TaskStatus.FAILED} else None,
    )


def _finding(
    task: ScanTask,
    step: TaskStep,
    number: int,
    *,
    title: str = "Stored port 443 100%_verified",
    severity: Severity = Severity.HIGH,
) -> Finding:
    return Finding(
        id=UUID(int=number),
        task_id=task.id,
        project_id=task.project_id,
        step_id=step.id,
        tool_name=step.tool_name,
        finding_type=FindingType.PORT,
        target=_TARGET,
        title=title,
        severity=severity,
        port=443,
        raw_line="synthetic stored observation",
        dedup_key=f"{number:064x}",
        discovered_at=_TIME,
    )


async def test_task_detail_filters_only_eligible_findings_and_preserves_other_steps(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = Project(id=uuid4(), name="Stored project", targets=[_TARGET])
    task = _task(project, TaskStatus.STOPPED)
    neighbor = _task(project, TaskStatus.COMPLETED)
    stopped = _step(task, 2, 1, TaskStatus.STOPPED, started_at=_TIME)
    completed = _step(task, 1, 1, TaskStatus.COMPLETED, exit_code=0)
    legacy_pid = _step(task, 4, 2, TaskStatus.FAILED, tool=ToolName.SUBFINDER, pid=100)
    unstarted = _step(task, 3, 0, TaskStatus.PENDING)
    failed_before_launch = _step(task, 5, 3, TaskStatus.FAILED)
    neighbor_step = _step(neighbor, 6, 0, TaskStatus.COMPLETED, started_at=_TIME)
    async with session_factory.begin() as writer:
        writer.add(project)
        await writer.flush()
        writer.add_all([task, neighbor])
        await writer.flush()
        writer.add_all(
            [stopped, completed, legacy_pid, unstarted, failed_before_launch, neighbor_step]
        )
        await writer.flush()
        writer.add_all(
            [
                _finding(task, stopped, 1),
                _finding(task, stopped, 2),
                _finding(task, completed, 3, title="Stored port 443 100ABverified"),
                _finding(task, completed, 4, severity=Severity.LOW),
                _finding(task, legacy_pid, 5),
                _finding(task, unstarted, 6),
                _finding(task, failed_before_launch, 7),
                _finding(neighbor, neighbor_step, 8),
                _finding(task, neighbor_step, 9),
                _finding(neighbor, stopped, 10),
            ]
        )

    params = FindingFilterParams(tool=ToolName.NMAP, severity=Severity.HIGH, q="100%_VERIFIED")
    unfiltered = await read_task_detail(session_factory, task.id)
    first = await read_task_detail(
        session_factory, task.id, params.model_copy(update={"page_size": 1})
    )
    second = await read_task_detail(
        session_factory, task.id, params.model_copy(update={"page_size": 1, "page": 2})
    )
    beyond = await read_task_detail(
        session_factory, task.id, params.model_copy(update={"page_size": 1, "page": 10**25})
    )
    nul = await read_task_detail(session_factory, task.id, FindingFilterParams(q="\x00"))

    assert unfiltered is not None and first is not None and second is not None
    assert beyond is not None and nul is not None
    assert isinstance(first.task, TaskRead)
    assert first.task.id == task.id and first.task.status is TaskStatus.STOPPED
    assert first.can_export is True
    assert first.allowed_actions == ["resume", "restart"]
    assert all(isinstance(step, StepRead) for step in first.steps)
    assert [step.allowed_actions for step in first.steps] == [
        [],
        ["restart"],
        ["resume", "restart"],
        ["restart"],
        ["restart"],
    ]
    assert [(step.id, step.status) for step in first.steps] == [
        (unstarted.id, TaskStatus.PENDING),
        (completed.id, TaskStatus.COMPLETED),
        (stopped.id, TaskStatus.STOPPED),
        (legacy_pid.id, TaskStatus.FAILED),
        (failed_before_launch.id, TaskStatus.FAILED),
    ]
    assert [item.id.int for item in unfiltered.findings_page.items] == [5, 4, 3, 2, 1]
    assert [item.id.int for item in first.findings_page.items] == [2]
    assert [item.id.int for item in second.findings_page.items] == [1]
    assert first.findings_page.total == second.findings_page.total == 2
    assert first.findings_page.pages == second.findings_page.pages == 2
    assert beyond.findings_page == PaginatedFindings(
        items=[], total=2, page=10**25, page_size=1, pages=2
    )
    assert nul.findings_page == PaginatedFindings(items=[], total=0, page=1, page_size=50, pages=0)
    assert first.task.findings_count == unfiltered.findings_page.total == 5
    assert first.analytics == unfiltered.analytics == second.analytics == nul.analytics
    assert first.analytics.scope_type == "task" and first.analytics.scope_id == task.id
    assert first.analytics.total_findings == first.analytics.unique_findings == 5
    assert first.analytics.counts_by_tool == {ToolName.NMAP: 4, ToolName.SUBFINDER: 1}
    assert first.analytics.counts_by_severity == {Severity.HIGH: 4, Severity.LOW: 1}
    assert first.analytics.port_distribution == [{"port": 443, "count": 5}]


async def test_task_detail_export_status_empty_data_and_connection_release(
    session_factory: async_sessionmaker[AsyncSession], test_engine: AsyncEngine
) -> None:
    project = Project(id=uuid4(), name="Empty project", targets=[_TARGET])
    tasks = [_task(project, status) for status in TaskStatus]
    async with session_factory.begin() as writer:
        writer.add(project)
        await writer.flush()
        writer.add_all(tasks)

    checkin = Mock()
    event.listen(test_engine.sync_engine, "checkin", checkin)
    try:
        for task in tasks:
            data = await read_task_detail(session_factory, task.id)
            checkin.assert_called_once()
            checkin.reset_mock()
            assert data is not None and data.steps == []
            assert data.task.status is task.status
            assert data.can_export is (
                task.status in {TaskStatus.COMPLETED, TaskStatus.STOPPED, TaskStatus.FAILED}
            )
            assert data.task.findings_count == data.analytics.total_findings == 0
            assert data.findings_page == PaginatedFindings(
                items=[], total=0, page=1, page_size=50, pages=0
            )
        assert await read_task_detail(session_factory, uuid4()) is None
        checkin.assert_called_once()
    finally:
        event.remove(test_engine.sync_engine, "checkin", checkin)


async def test_task_detail_holds_snapshot_across_status_and_findings_commit(
    session_factory: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    project = Project(id=uuid4(), name="Snapshot project", targets=[_TARGET])
    task = _task(project, TaskStatus.RUNNING)
    step = _step(task, 1, 0, TaskStatus.RUNNING, started_at=_TIME)
    async with session_factory.begin() as writer:
        writer.add(project)
        await writer.flush()
        writer.add(task)
        await writer.flush()
        writer.add(step)
        await writer.flush()
        writer.add(_finding(task, step, 1))

    # Commit after page count/items, before analytics reads the finding projection.
    async def read_page_then_commit(
        session: AsyncSession,
        filters: FindingFilterParams | None = None,
        *,
        scope: ColumnElement[bool] | None = None,
    ) -> PaginatedFindings:
        assert not session.autoflush
        assert await session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
        assert await session.scalar(text("SHOW transaction_read_only")) == "on"
        page = await query_findings_page(session, filters, scope=scope)
        async with asyncio.timeout(5), session_factory.begin() as writer:
            await writer.execute(
                update(ScanTask).where(ScanTask.id == task.id).values(status=TaskStatus.COMPLETED)
            )
            await writer.execute(
                update(TaskStep).where(TaskStep.id == step.id).values(status=TaskStatus.COMPLETED)
            )
            writer.add(_finding(task, step, 2))
        return page

    with monkeypatch.context() as patch:
        patch.setattr(reporting_task_detail, "query_findings_page", read_page_then_commit)
        during = await read_task_detail(session_factory, task.id)
    after = await read_task_detail(session_factory, task.id)

    assert during is not None and after is not None
    assert during.task.status is during.steps[0].status is TaskStatus.RUNNING
    assert during.can_export is False
    assert (
        during.task.findings_count
        == during.findings_page.total
        == during.analytics.total_findings
        == 1
    )
    assert [item.id.int for item in during.findings_page.items] == [1]
    assert after.task.status is after.steps[0].status is TaskStatus.COMPLETED
    assert after.can_export is True
    assert (
        after.task.findings_count
        == after.findings_page.total
        == after.analytics.total_findings
        == 2
    )
    assert [item.id.int for item in after.findings_page.items] == [2, 1]
