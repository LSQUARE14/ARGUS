"""Read a complete task projection from stored reporting data."""

from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.aggregator import AnalyticsService
from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.models.enums import TaskStatus
from app.models.finding import Finding
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.orchestrator.state_machine import TaskStateMachine
from app.reporting_findings import executed_task_findings_scope
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingRead
from app.schemas.task import StepRead, TaskRead

_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")


def step_allowed_actions(step_status: TaskStatus) -> list[str]:
    """Derive a step's authoritative actions with the shared state machine.

    The runner publishes step status events using the same derivation: the
    step's own status is evaluated as its single child status.
    """
    return TaskStateMachine.allowed_actions(step_status, [step_status])


def task_allowed_actions(task_status: TaskStatus, steps: Sequence[StepRead]) -> list[str]:
    """Derive task-level actions from the task and its ordered stored steps."""
    return TaskStateMachine.allowed_actions(task_status, [step.status for step in steps])


@dataclass(frozen=True)
class StoredTaskSnapshotData:
    """Materialized reporting data for a single task."""

    task: TaskRead
    steps: list[StepRead]
    findings: list[FindingRead]
    analytics: AnalyticsSummary
    allowed_actions: list[str]
    can_export: bool


async def read_task_snapshot(
    session_factory: async_sessionmaker[AsyncSession], task_id: UUID
) -> StoredTaskSnapshotData | None:
    """Read one committed view, releasing the session before computing analytics."""
    async with session_factory(autoflush=False) as session:
        await session.execute(_SNAPSHOT_SQL)
        task_row = (
            (await session.execute(select(ScanTask.__table__).where(ScanTask.id == task_id)))
            .mappings()
            .one_or_none()
        )
        if task_row is None:
            return None

        step_rows = await session.scalars(
            select(TaskStep)
            .where(TaskStep.task_id == task_id)
            .order_by(TaskStep.step_order.asc(), TaskStep.id.asc())
        )
        steps = [
            StepRead.model_validate(row).model_copy(
                update={"allowed_actions": step_allowed_actions(row.status)}
            )
            for row in step_rows
        ]
        finding_rows = await session.scalars(
            select(Finding)
            .where(executed_task_findings_scope(task_id, task_row["project_id"]))
            .order_by(Finding.discovered_at.desc(), Finding.id.desc())
        )
        findings = [FindingRead.model_validate(row) for row in finding_rows]

    analytics = await AnalyticsService.summarize_snapshot("task", task_id, findings)
    task = TaskRead.model_validate({**task_row, "findings_count": len(findings)})
    return StoredTaskSnapshotData(
        task=task,
        steps=steps,
        findings=findings,
        analytics=analytics,
        allowed_actions=task_allowed_actions(task.status, steps),
        can_export=task.status in TERMINAL_EXPORT_STATUSES,
    )
