"""Read the stored project detail context from one PostgreSQL snapshot."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.models.finding import Finding
from app.models.project import Project
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.schemas.analytics import AnalyticsSummary
from app.schemas.project import ProjectRead
from app.schemas.task import TaskSummary
from app.schemas.template import TemplateRead

_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")


@dataclass(frozen=True, slots=True)
class ProjectDetailData:
    """Materialized server-side context for the project report.

    The task table displays the stored name, targets, status, execution mode,
    finding count, and update time. The typed records also carry internal
    configuration, including HTTP headers, so templates should render only
    their explicit display fields.
    """

    project: ProjectRead
    tasks: list[TaskSummary]
    templates: list[TemplateRead]
    analytics: AnalyticsSummary
    can_export: bool


async def _read_project_tasks(session: AsyncSession, project_id: UUID) -> list[TaskSummary]:
    findings_count = (
        select(func.count(Finding.id))
        .where(Finding.task_id == ScanTask.id, Finding.project_id == project_id)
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
        .where(ScanTask.project_id == project_id)
        .order_by(ScanTask.created_at.desc(), ScanTask.id.desc())
    )
    rows = (await session.execute(statement)).mappings().all()
    return [TaskSummary.model_validate(row) for row in rows]


async def read_project_detail(
    session_factory: async_sessionmaker[AsyncSession], project_id: UUID
) -> ProjectDetailData | None:
    """Return committed report data, or ``None`` for an absent project."""
    async with session_factory(autoflush=False) as session:
        await session.execute(_SNAPSHOT_SQL)
        stored_project = await session.get(Project, project_id)
        if stored_project is None:
            return None

        project = ProjectRead.model_validate(stored_project)
        tasks = await _read_project_tasks(session, project_id)
        stored_templates = await session.scalars(
            select(ScanTemplate).order_by(ScanTemplate.name, ScanTemplate.id)
        )
        templates = [TemplateRead.model_validate(template) for template in stored_templates]

        # Load the analytics runtime only when a stored report needs it.
        from app.analytics.aggregator import AnalyticsService

        analytics = await AnalyticsService(session).summarize_project(project_id)

    return ProjectDetailData(
        project=project,
        tasks=tasks,
        templates=templates,
        analytics=analytics,
        can_export=all(task.status in TERMINAL_EXPORT_STATUSES for task in tasks),
    )
