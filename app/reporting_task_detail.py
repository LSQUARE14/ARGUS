"""Read task detail from one PostgreSQL snapshot of stored reporting data."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.aggregator import AnalyticsService
from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_findings import executed_task_findings_scope, query_findings_page
from app.reporting_task_snapshot import step_allowed_actions, task_allowed_actions
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingFilterParams, PaginatedFindings
from app.schemas.task import StepRead, TaskRead

_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")


@dataclass(frozen=True)
class TaskDetailData:
    """Materialized task details for the reporting page adapter."""

    task: TaskRead
    steps: list[StepRead]
    findings_page: PaginatedFindings
    analytics: AnalyticsSummary
    allowed_actions: list[str]
    can_export: bool


async def read_task_detail(
    session_factory: async_sessionmaker[AsyncSession],
    task_id: UUID,
    filters: FindingFilterParams | None = None,
) -> TaskDetailData | None:
    """Read one task, or return ``None`` when its ID is absent.

    The chart-ready analytics and task count cover all eligible findings;
    filters apply only to the page. The dedicated session closes on exit.
    """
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
        scope = executed_task_findings_scope(task_id, task_row["project_id"])
        findings_page = await query_findings_page(session, filters, scope=scope)
        projected_findings = await AnalyticsService(session)._read_findings(scope)

    analytics = await AnalyticsService._summarize_scope("task", task_id, projected_findings)
    task = TaskRead.model_validate({**task_row, "findings_count": analytics.total_findings})
    return TaskDetailData(
        task=task,
        steps=steps,
        findings_page=findings_page,
        analytics=analytics,
        allowed_actions=task_allowed_actions(task.status, steps),
        can_export=task.status in TERMINAL_EXPORT_STATUSES,
    )
