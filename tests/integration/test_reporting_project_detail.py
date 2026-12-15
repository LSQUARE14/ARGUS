"""Verify the project reporting reader on the isolated PostgreSQL fixture."""

import asyncio
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app import reporting_project_detail
from app.analytics.exporter import ExportScope, ExportService
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.reporting_project_detail import read_project_detail
from app.schemas.project import ProjectRead
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import TaskSummary
from app.schemas.template import TemplateRead

_TARGET = "project-report.example.invalid"


async def _add_tasks(
    session: AsyncSession, project_id: UUID, *statuses: TaskStatus
) -> list[ScanTask]:
    tasks = [
        ScanTask(
            project_id=project_id,
            name=f"Stored {status.value} task",
            targets=[_TARGET],
            execution_mode=ExecutionMode.SEQUENTIAL,
            resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            status=status,
        )
        for status in statuses
    ]
    session.add_all(tasks)
    await session.flush()
    return tasks


async def _add_finding(
    session: AsyncSession, task: ScanTask, severity: Severity, *, step: TaskStep | None = None
) -> TaskStep:
    if step is None:
        step = TaskStep(
            task_id=task.id,
            tool_name=ToolName.SUBFINDER,
            step_order=0,
            input_targets=[_TARGET],
            status=task.status,
        )
        session.add(step)
        await session.flush()
    session.add(
        Finding(
            task_id=task.id,
            project_id=task.project_id,
            step_id=step.id,
            tool_name=ToolName.SUBFINDER,
            finding_type=FindingType.SUBDOMAIN,
            target=_TARGET,
            title="Stored observation",
            severity=severity,
            raw_line="synthetic observation",
            dedup_key=uuid4().hex,
        )
    )
    return step


async def test_project_detail_counts_only_project_tasks_and_findings(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory.begin() as writer:
        project = Project(name="Report scope", description="Stored description", targets=[_TARGET])
        other = Project(name="Other scope", targets=[_TARGET])
        preset = ScanTemplate(
            name="Z fixture preset",
            is_preset=True,
            tool_configs=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
        )
        custom = ScanTemplate(
            name="A fixture custom",
            tool_configs=PRESET_CONFIGS["Standard"].model_dump(mode="json"),
        )
        writer.add_all([project, other, preset, custom])
        await writer.flush()
        completed, stopped, failed = await _add_tasks(
            writer, project.id, TaskStatus.COMPLETED, TaskStatus.STOPPED, TaskStatus.FAILED
        )
        completed.template_id = preset.id
        [running_elsewhere] = await _add_tasks(writer, other.id, TaskStatus.RUNNING)
        step = await _add_finding(writer, completed, Severity.INFO)
        await _add_finding(writer, completed, Severity.HIGH, step=step)
        await _add_finding(writer, failed, Severity.LOW)
        await _add_finding(writer, running_elsewhere, Severity.CRITICAL)

    data = await read_project_detail(session_factory, project.id)

    assert data is not None
    assert data.project == ProjectRead.model_validate(project)
    assert all(isinstance(task, TaskSummary) for task in data.tasks)
    assert all(task.project_id == project.id for task in data.tasks)
    assert {task.id: task.findings_count for task in data.tasks} == {
        completed.id: 2,
        stopped.id: 0,
        failed.id: 1,
    }
    assert {task.template_id for task in data.tasks} == {preset.id, None}
    assert data.analytics.scope_type == "project"
    assert data.analytics.scope_id == project.id
    assert data.analytics.total_findings == data.analytics.unique_findings == 3
    assert data.analytics.counts_by_severity == {
        Severity.INFO: 1,
        Severity.LOW: 1,
        Severity.HIGH: 1,
    }
    assert data.templates == [
        TemplateRead.model_validate(custom),
        TemplateRead.model_validate(preset),
    ]
    assert data.can_export is True
    eligibility = await ExportService(session_factory).check_eligibility(
        ExportScope.PROJECT, project.id
    )
    assert data.can_export == eligibility.eligible


async def test_empty_and_absent_project_detail_release_the_dedicated_connection(
    session_factory: async_sessionmaker[AsyncSession], test_engine: AsyncEngine
) -> None:
    async with session_factory.begin() as writer:
        project = Project(name="Empty scope", targets=[])
        writer.add(project)
        await writer.flush()

    checkin = Mock()
    event.listen(test_engine.sync_engine, "checkin", checkin)
    try:
        data = await read_project_detail(session_factory, project.id)
        checkin.assert_called_once()
        assert await read_project_detail(session_factory, uuid4()) is None
        assert checkin.call_count == 2
    finally:
        event.remove(test_engine.sync_engine, "checkin", checkin)

    assert data is not None
    assert data.tasks == []
    assert data.templates == []
    assert data.analytics.total_findings == data.analytics.unique_findings == 0
    assert data.analytics.scope_id == project.id
    assert data.can_export is True


async def test_project_detail_reads_one_snapshot_across_a_concurrent_commit(
    session_factory: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    async with session_factory.begin() as writer:
        project = Project(name="Original scope", targets=[_TARGET])
        writer.add(project)
        await writer.flush()
        [running] = await _add_tasks(writer, project.id, TaskStatus.RUNNING)
        first_step = await _add_finding(writer, running, Severity.INFO)

    read_tasks = reporting_project_detail._read_project_tasks

    async def commit_after_project_read(
        session: AsyncSession, project_id: UUID
    ) -> list[TaskSummary]:
        assert not session.autoflush
        assert await session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
        assert await session.scalar(text("SHOW transaction_read_only")) == "on"
        async with asyncio.timeout(5), session_factory.begin() as writer:
            stored_project = await writer.get(Project, project_id)
            stored_task = await writer.get(ScanTask, running.id)
            assert stored_project is not None and stored_task is not None
            stored_project.name = "Updated scope"
            stored_task.status = TaskStatus.COMPLETED
            await _add_finding(writer, stored_task, Severity.HIGH, step=first_step)
            writer.add(
                ScanTemplate(
                    name="New fixture template",
                    tool_configs=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
                )
            )
        return await read_tasks(session, project_id)

    with monkeypatch.context() as patch:
        patch.setattr(reporting_project_detail, "_read_project_tasks", commit_after_project_read)
        during = await read_project_detail(session_factory, project.id)

    assert during is not None
    assert during.project.name == "Original scope"
    assert [(task.status, task.findings_count) for task in during.tasks] == [
        (TaskStatus.RUNNING, 1)
    ]
    assert during.analytics.counts_by_severity == {Severity.INFO: 1}
    assert during.templates == []
    assert during.can_export is False

    refreshed = await read_project_detail(session_factory, project.id)
    assert refreshed is not None
    assert refreshed.project.name == "Updated scope"
    assert [(task.status, task.findings_count) for task in refreshed.tasks] == [
        (TaskStatus.COMPLETED, 2)
    ]
    assert refreshed.analytics.counts_by_severity == {Severity.INFO: 1, Severity.HIGH: 1}
    assert [template.name for template in refreshed.templates] == ["New fixture template"]
    assert refreshed.can_export is True
