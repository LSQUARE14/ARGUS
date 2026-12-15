"""Production stored-task snapshot loader for the passive task stream.

A snapshot combines two read-only observations. Task rows, steps, findings,
analytics and export eligibility come from one stored projection read in a
single repeatable-read, read-only database view. Chart URLs and artifact
metadata come from a separate ``StoredChartService`` observation with its own
committed read boundary and its own local data revision. A write that commits
between those observations can therefore appear in one and not the other;
neither read is relabeled with the other's revision. Both observations release
their database sessions before this loader returns the materialized snapshot.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.reporting_charts import StoredChartService
from app.reporting_task_snapshot import read_task_snapshot
from app.schemas.reporting_live import TaskSnapshotEvent

__all__ = ["StoredTaskSnapshotLoader"]


class StoredTaskSnapshotLoader:
    """Load a complete task snapshot and its separate chart metadata observation."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        chart_service: StoredChartService,
    ) -> None:
        self._session_factory = session_factory
        self._chart_service = chart_service

    async def __call__(self, task_id: UUID, snapshot_cursor: int) -> TaskSnapshotEvent | None:
        """Materialize one feed-assigned snapshot cursor for an existing task."""
        data = await read_task_snapshot(self._session_factory, task_id)
        if data is None:
            return None
        try:
            charts = await self._chart_service.task_metadata(task_id)
        except HTTPException as exc:
            if exc.status_code == status.HTTP_404_NOT_FOUND:
                return None
            raise
        return TaskSnapshotEvent(
            event="snapshot",
            task_id=task_id,
            snapshot_cursor=snapshot_cursor,
            timestamp=datetime.now(UTC),
            task=data.task,
            steps=data.steps,
            findings=data.findings,
            analytics=data.analytics,
            allowed_actions=data.allowed_actions,
            can_export=data.can_export,
            chart_urls=charts.chart_urls,
            cache_version=charts.cache_version,
            current_data_revision=charts.current_data_revision,
            artifact_input_revision=charts.artifact_input_revision,
            chart_artifacts=charts.chart_artifacts,
        )
