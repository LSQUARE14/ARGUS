"""Build deterministic analytics from a scalar projection of persisted findings."""

import asyncio
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, NamedTuple, TypedDict
from uuid import UUID

import numpy as np
import pandas as pd
from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import FindingType, Severity, ToolName
from app.models.finding import Finding
from app.schemas.analytics import AnalyticsSummary, DashboardAnalyticsSummary
from app.schemas.finding import FindingRead

_Scope = Literal["task", "project"]


class _ProjectedFinding(NamedTuple):
    project_id: UUID
    dedup_key: str
    severity: Severity
    tool_name: ToolName
    finding_type: FindingType
    port: int | None
    discovered_at: datetime


class _Metrics(TypedDict):
    total_findings: int
    unique_findings: int
    counts_by_severity: dict[Severity, int]
    counts_by_tool: dict[ToolName, int]
    counts_by_type: dict[FindingType, int]
    port_distribution: list[dict[str, Any]]
    timeline_buckets: list[dict[str, Any]]


def _category_counts[Category: StrEnum](
    series: pd.Series, category: type[Category]
) -> dict[Category, int]:
    counts = series.value_counts().sort_index()
    return {category(value): int(count) for value, count in counts.items()}


def _utc_day(timestamp: datetime) -> str:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0).isoformat()


def _aggregate(findings: Iterable[_ProjectedFinding | FindingRead]) -> _Metrics:
    """Count observations and emit populated UTC days and open ports in ascending order."""
    frame = pd.DataFrame.from_records(
        (
            (
                finding.project_id,
                finding.dedup_key,
                finding.severity,
                finding.tool_name,
                finding.finding_type,
                finding.port,
                _utc_day(finding.discovered_at),
            )
            for finding in findings
        ),
        columns=["project_id", "dedup_key", "severity", "tool", "type", "port", "day"],
    )
    open_ports = frame.loc[frame["type"].eq(FindingType.PORT), "port"].dropna()
    ports, port_counts = np.unique(open_ports.to_numpy(dtype=np.int64), return_counts=True)
    days = frame["day"].value_counts().sort_index()
    return {
        "total_findings": len(frame),
        "unique_findings": len(frame.drop_duplicates(subset=["project_id", "dedup_key"])),
        "counts_by_severity": _category_counts(frame["severity"], Severity),
        "counts_by_tool": _category_counts(frame["tool"], ToolName),
        "counts_by_type": _category_counts(frame["type"], FindingType),
        "port_distribution": [
            {"port": int(port), "count": int(count)}
            for port, count in zip(ports, port_counts, strict=True)
        ],
        "timeline_buckets": [
            {"bucket": str(day), "count": int(count)} for day, count in days.items()
        ],
    }


class AnalyticsService:
    """Read through the caller's session and aggregate outside the event loop.

    Timeline buckets contain observations per populated UTC day and are labeled by
    ISO 8601 UTC midnight. Port buckets count port findings per observed port number.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def summarize_task(self, task_id: UUID) -> AnalyticsSummary:
        findings = await self._read_findings(Finding.task_id == task_id)
        return await self._summarize_scope("task", task_id, findings)

    async def summarize_project(self, project_id: UUID) -> AnalyticsSummary:
        findings = await self._read_findings(Finding.project_id == project_id)
        return await self._summarize_scope("project", project_id, findings)

    async def summarize_global(self) -> DashboardAnalyticsSummary:
        findings = await self._read_findings()
        return DashboardAnalyticsSummary(**await asyncio.to_thread(_aggregate, findings))

    @staticmethod
    async def summarize_snapshot(
        scope_type: _Scope, scope_id: UUID, findings: Sequence[FindingRead]
    ) -> AnalyticsSummary:
        """Reuse findings already materialized for this scope in the caller's read view."""
        return await AnalyticsService._summarize_scope(scope_type, scope_id, findings)

    @staticmethod
    async def _summarize_scope(
        scope_type: _Scope, scope_id: UUID, findings: Iterable[_ProjectedFinding | FindingRead]
    ) -> AnalyticsSummary:
        return AnalyticsSummary(
            scope_type=scope_type,
            scope_id=scope_id,
            **await asyncio.to_thread(_aggregate, findings),
        )

    async def _read_findings(
        self, condition: ColumnElement[bool] | None = None
    ) -> Iterable[_ProjectedFinding]:
        statement = select(
            Finding.project_id,
            Finding.dedup_key,
            Finding.severity,
            Finding.tool_name,
            Finding.finding_type,
            Finding.port,
            Finding.discovered_at,
        ).execution_options(autoflush=False)
        if condition is not None:
            statement = statement.where(condition)
        rows = (await self._session.execute(statement)).tuples().all()
        return (_ProjectedFinding(*row) for row in rows)
