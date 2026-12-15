"""Read-only analytics endpoints for stored findings."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics.aggregator import AnalyticsService
from app.db.session import get_db
from app.models.project import Project
from app.models.task import ScanTask
from app.schemas.analytics import AnalyticsSummary, DashboardAnalyticsSummary

router = APIRouter(tags=["analytics"])


@router.get("/api/dashboard/analytics", response_model=DashboardAnalyticsSummary)
async def get_dashboard_analytics(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> DashboardAnalyticsSummary:
    """Summarize persisted findings across all projects."""
    return await AnalyticsService(session).summarize_global()


@router.get("/api/projects/{project_id}/analytics", response_model=AnalyticsSummary)
async def get_project_analytics(
    project_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> AnalyticsSummary:
    """Summarize persisted findings for one existing project scope."""
    project_exists = await session.scalar(
        select(Project.id).where(Project.id == project_id).execution_options(autoflush=False)
    )
    if project_exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found",
        )
    return await AnalyticsService(session).summarize_project(project_id)


@router.get("/api/tasks/{task_id}/analytics", response_model=AnalyticsSummary)
async def get_task_analytics(
    task_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> AnalyticsSummary:
    """Summarize persisted findings for one existing task scope."""
    task_exists = await session.scalar(
        select(ScanTask.id).where(ScanTask.id == task_id).execution_options(autoflush=False)
    )
    if task_exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )
    return await AnalyticsService(session).summarize_task(task_id)
