"""Read the dashboard's stored data from one PostgreSQL snapshot."""

from dataclasses import dataclass

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.aggregator import AnalyticsService
from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.models.finding import Finding
from app.models.project import Project
from app.models.task import ScanTask
from app.reporting_findings import DEFAULT_PAGE_SIZE, query_findings_page
from app.schemas.analytics import DashboardAnalyticsSummary
from app.schemas.finding import FindingFilterParams, PaginatedFindings
from app.schemas.task import TaskSummary

_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")


@dataclass(frozen=True)
class DashboardData:
    """Materialized dashboard data for the page adapter."""

    project_count: int
    active_tasks: list[TaskSummary]
    analytics: DashboardAnalyticsSummary
    findings_page: PaginatedFindings

    @property
    def active_task_count(self) -> int:
        return len(self.active_tasks)

    @property
    def total_findings_count(self) -> int:
        return self.findings_page.total


async def _read_active_tasks(session: AsyncSession) -> list[TaskSummary]:
    findings_count = (
        select(func.count(Finding.id))
        .where(Finding.task_id == ScanTask.id)
        .correlate(ScanTask)
        .scalar_subquery()
        .label("findings_count")
    )
    statement = (
        select(
            ScanTask.id,
            ScanTask.project_id,
            ScanTask.template_id,
            ScanTask.name,
            ScanTask.targets,
            ScanTask.execution_mode,
            ScanTask.chain_discovered_assets,
            ScanTask.resolved_config,
            ScanTask.status,
            ScanTask.started_at,
            ScanTask.paused_at,
            ScanTask.completed_at,
            ScanTask.error_message,
            ScanTask.created_at,
            ScanTask.updated_at,
            findings_count,
        )
        .where(ScanTask.status.not_in(TERMINAL_EXPORT_STATUSES))
        .order_by(ScanTask.created_at.desc(), ScanTask.id.desc())
    )
    rows = (await session.execute(statement)).mappings().all()
    return [TaskSummary.model_validate(row) for row in rows]


async def read_dashboard(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    page: int = 1,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> DashboardData:
    """Read all dashboard data and release the snapshot before returning.

    Active tasks are persisted tasks in nonterminal states. The supplied
    factory opens a dedicated session that rolls back on close.
    """
    filters = FindingFilterParams(page=page, page_size=page_size)
    async with session_factory(autoflush=False) as session:
        await session.execute(_SNAPSHOT_SQL)
        project_count = (await session.execute(select(func.count(Project.id)))).scalar_one()
        active_tasks = await _read_active_tasks(session)
        analytics = await AnalyticsService(session).summarize_global()
        findings_page = await query_findings_page(session, filters)

    return DashboardData(
        project_count=project_count,
        active_tasks=active_tasks,
        analytics=analytics,
        findings_page=findings_page,
    )
