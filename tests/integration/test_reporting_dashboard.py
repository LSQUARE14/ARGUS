"""Verify the stored dashboard reader against the isolated PostgreSQL test database."""

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock
from uuid import UUID

import pytest
from pydantic import ValidationError
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app import reporting_dashboard
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_dashboard import read_dashboard
from app.schemas.analytics import DashboardAnalyticsSummary
from app.schemas.finding import PaginatedFindings
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import TaskSummary

_BASE_TIME = datetime(2026, 12, 15, 12, tzinfo=UTC)
_STORED_TARGET = "dashboard.example.invalid"


async def _add_project(session: AsyncSession, name: str) -> Project:
    project = Project(name=name, targets=[_STORED_TARGET])
    session.add(project)
    await session.flush()
    return project


async def _add_task(
    session: AsyncSession,
    project: Project,
    status: TaskStatus,
) -> tuple[ScanTask, TaskStep]:
    task = ScanTask(
        project_id=project.id,
        name=f"Stored {status.value} task",
        targets=project.targets,
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
        status=status,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        task_id=task.id,
        tool_name=ToolName.SUBFINDER,
        step_order=0,
        input_targets=project.targets,
        status=status,
    )
    session.add(step)
    await session.flush()
    return task, step


def _add_finding(
    session: AsyncSession,
    task: ScanTask,
    step: TaskStep,
    number: int,
    severity: Severity,
    discovered_at: datetime = _BASE_TIME,
) -> None:
    session.add(
        Finding(
            id=UUID(int=number),
            task_id=task.id,
            project_id=task.project_id,
            step_id=step.id,
            tool_name=ToolName.SUBFINDER,
            finding_type=FindingType.SUBDOMAIN,
            target=_STORED_TARGET,
            title=f"Stored observation {number}",
            severity=severity,
            raw_line="synthetic observation",
            dedup_key=f"{number:064x}",
            discovered_at=discovered_at,
        )
    )


async def test_empty_dashboard_releases_connection_before_return(
    session_factory: async_sessionmaker[AsyncSession],
    test_engine: AsyncEngine,
) -> None:
    checkin = Mock()
    event.listen(test_engine.sync_engine, "checkin", checkin)
    try:
        data = await read_dashboard(session_factory)
        checkin.assert_called_once()
    finally:
        event.remove(test_engine.sync_engine, "checkin", checkin)

    assert data.project_count == data.active_task_count == data.total_findings_count == 0
    assert data.active_tasks == []
    assert data.analytics == DashboardAnalyticsSummary(
        total_findings=0,
        unique_findings=0,
        counts_by_severity={},
        counts_by_tool={},
        counts_by_type={},
        port_distribution=[],
        timeline_buckets=[],
    )
    assert "scope_id" not in data.analytics.model_dump()
    assert data.findings_page == PaginatedFindings(items=[], total=0, page=1, page_size=50, pages=0)


async def test_dashboard_reads_all_projects_and_pages_all_stored_findings(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory.begin() as writer:
        first = await _add_project(writer, "First project")
        second = await _add_project(writer, "Second project")
        for status in (
            TaskStatus.PENDING,
            TaskStatus.PAUSING,
            TaskStatus.STOPPED,
            TaskStatus.FAILED,
        ):
            await _add_task(writer, first, status)
        running, running_step = await _add_task(writer, first, TaskStatus.RUNNING)
        paused, paused_step = await _add_task(writer, second, TaskStatus.PAUSED)
        completed, completed_step = await _add_task(writer, second, TaskStatus.COMPLETED)
        _add_finding(writer, running, running_step, 3, Severity.LOW)
        _add_finding(writer, running, running_step, 2, Severity.HIGH)
        _add_finding(writer, paused, paused_step, 1, Severity.INFO)
        _add_finding(
            writer, completed, completed_step, 4, Severity.LOW, _BASE_TIME - timedelta(days=1)
        )

    first_page = await read_dashboard(session_factory, page_size=2)
    second_page = await read_dashboard(session_factory, page=2, page_size=2)
    beyond = await read_dashboard(session_factory, page=10**25, page_size=2)

    assert first_page.project_count == 2
    assert first_page.active_task_count == 4
    assert all(isinstance(task, TaskSummary) for task in first_page.active_tasks)
    assert {task.status: task.findings_count for task in first_page.active_tasks} == {
        TaskStatus.PENDING: 0,
        TaskStatus.RUNNING: 2,
        TaskStatus.PAUSING: 0,
        TaskStatus.PAUSED: 1,
    }
    assert first_page == await read_dashboard(session_factory, page_size=2)
    assert first_page.total_findings_count == first_page.analytics.total_findings == 4
    assert first_page.analytics.scope_type == "global"
    assert first_page.analytics.unique_findings == 4
    assert first_page.analytics.counts_by_severity == {
        Severity.LOW: 2,
        Severity.HIGH: 1,
        Severity.INFO: 1,
    }
    assert first_page.analytics.counts_by_type == {FindingType.SUBDOMAIN: 4}
    assert first_page.findings_page.page == 1
    assert first_page.findings_page.pages == second_page.findings_page.pages == 2
    assert second_page.findings_page.page == 2
    assert [item.id.int for item in first_page.findings_page.items] == [3, 2]
    assert [item.id.int for item in second_page.findings_page.items] == [1, 4]
    assert {item.project_id for item in second_page.findings_page.items} == {second.id}
    assert {item.task_id for item in second_page.findings_page.items} == {paused.id, completed.id}
    assert beyond.findings_page == PaginatedFindings(
        items=[], total=4, page=10**25, page_size=2, pages=2
    )


async def test_dashboard_reads_one_committed_snapshot_across_concurrent_write(
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory.begin() as writer:
        original = await _add_project(writer, "Original project")
        running, step = await _add_task(writer, original, TaskStatus.RUNNING)
        _add_finding(writer, running, step, 1, Severity.INFO)

    read_active_tasks = reporting_dashboard._read_active_tasks

    async def commit_after_project_count(session: AsyncSession) -> list[TaskSummary]:
        assert not session.autoflush
        assert await session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
        assert await session.scalar(text("SHOW transaction_read_only")) == "on"
        async with asyncio.timeout(5), session_factory.begin() as writer:
            new_project = await _add_project(writer, "New project")
            await _add_task(writer, new_project, TaskStatus.PENDING)
            _add_finding(writer, running, step, 2, Severity.HIGH)
        return await read_active_tasks(session)

    with monkeypatch.context() as patch:
        patch.setattr(reporting_dashboard, "_read_active_tasks", commit_after_project_count)
        during = await read_dashboard(session_factory, page_size=1)

    assert during.project_count == during.active_task_count == 1
    assert [task.findings_count for task in during.active_tasks] == [1]
    assert during.total_findings_count == during.analytics.total_findings == 1
    assert during.analytics.counts_by_severity == {Severity.INFO: 1}
    assert during.findings_page.pages == 1
    assert [item.id.int for item in during.findings_page.items] == [1]

    refreshed = await read_dashboard(session_factory, page_size=1)
    assert refreshed.project_count == refreshed.active_task_count == 2
    assert {task.status: task.findings_count for task in refreshed.active_tasks} == {
        TaskStatus.PENDING: 0,
        TaskStatus.RUNNING: 2,
    }
    assert refreshed.total_findings_count == refreshed.analytics.total_findings == 2
    assert refreshed.analytics.counts_by_severity == {Severity.HIGH: 1, Severity.INFO: 1}
    assert refreshed.findings_page.pages == 2
    assert [item.id.int for item in refreshed.findings_page.items] == [2]


async def test_dashboard_validates_pagination_before_opening_session() -> None:
    session_factory = Mock()
    with pytest.raises(ValidationError, match="page_size"):
        await read_dashboard(session_factory, page_size=201)
    with pytest.raises(ValidationError, match="page"):
        await read_dashboard(session_factory, page=0)
    session_factory.assert_not_called()
