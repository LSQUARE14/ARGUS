"""Read-only PNG routes over committed findings."""

import asyncio
import stat
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from itertools import count
from json import dumps
from pathlib import Path
from typing import Annotated
from uuid import UUID
from weakref import WeakValueDictionary

from fastapi import APIRouter, Depends, HTTPException, Response, status
from PIL import Image
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.charts import (
    CHARTS,
    PNG_SIGNATURE,
    THEMES,
    ChartArtifact,
    ChartFinding,
    ChartPublication,
    ChartRenderer,
    ScopeType,
    Theme,
    read_chart_findings,
)
from app.config import get_settings
from app.db import session as db_session
from app.models.enums import ChartName
from app.models.project import Project
from app.models.task import ScanTask
from app.reporting_findings import executed_task_findings_scope
from app.reporting_live_charts import build_live_chart_metadata
from app.schemas.reporting_live import ChartArtifactMetadata

router = APIRouter(tags=["charts"])
_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
_MAX_FRESHNESS_ENTRIES = 128
_Scope = tuple[ScopeType, UUID | None]


@dataclass(frozen=True, slots=True)
class ChartPresentation:
    """Versioned PNG URLs and revisions for one scope and theme.

    ``cache_version`` is the newest file version among this theme's four PNG
    artifacts. It is independent of the observation's data revisions and does
    not replace the per-chart version carried by each URL.
    """

    current_data_revision: int
    artifact_input_revision: int
    chart_urls: dict[ChartName, str]
    cache_version: int


@dataclass(frozen=True, slots=True)
class TaskChartMetadata:
    """Snapshot-ready chart metadata from one stored task observation.

    ``current_data_revision`` is this service's observation revision, the same
    axis used by :meth:`StoredChartService.presentation` and the task charts
    partial. The remaining fields come from ``build_live_chart_metadata`` for
    the default dark theme after both themes' published files are verified.
    """

    current_data_revision: int
    artifact_input_revision: int | None
    cache_version: int
    chart_urls: dict[ChartName, str]
    chart_artifacts: list[ChartArtifactMetadata]


@dataclass(slots=True)
class _ObservedInput:
    digest: bytes
    revision: int
    publication: ChartPublication | None = None


def _input_digest(findings: tuple[ChartFinding, ...]) -> bytes:
    """Hash sorted, newline-delimited JSON rows, including each duplicate."""
    rows = sorted(
        dumps((severity, tool, kind, port, discovered_at.isoformat()), separators=(",", ":"))
        for severity, tool, kind, port, discovered_at in findings
    )
    digest = sha256()
    for row in rows:
        digest.update(f"{row}\n".encode())
    return digest.digest()


class StoredChartService:
    """Own a renderer for stored-data reads in one application process.

    Every request reads all projected rows. The worker thread uses temporary
    storage to sort their encodings, and the freshness LRU retains only digests
    and artifact metadata. Its limit applies to service entries. The renderer
    manages its own per-scope metadata and PNGs on disk.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        renderer: ChartRenderer,
    ) -> None:
        self._session_factory = session_factory
        self._renderer = renderer
        self._locks: WeakValueDictionary[_Scope, asyncio.Lock] = WeakValueDictionary()
        self._freshness: OrderedDict[_Scope, _ObservedInput] = OrderedDict()
        self._revisions = count(1)

    async def _read_snapshot(self, scope: _Scope) -> tuple[ChartFinding, ...]:
        scope_type, scope_id = scope
        async with self._session_factory() as session, session.begin():
            await session.execute(_SNAPSHOT_SQL)
            if scope_type == "task":
                task = (
                    await session.execute(
                        select(ScanTask.id, ScanTask.project_id).where(ScanTask.id == scope_id)
                    )
                ).one_or_none()
                if task is None:
                    self._freshness.pop(scope, None)
                    raise HTTPException(status.HTTP_404_NOT_FOUND, "Task not found")
                task_id, project_id = task
                return await read_chart_findings(
                    session,
                    scope_type,
                    task_id,
                    predicate=executed_task_findings_scope(task_id, project_id),
                )
            elif scope_type == "project":
                exists = await session.scalar(select(Project.id).where(Project.id == scope_id))
                if exists is None:
                    self._freshness.pop(scope, None)
                    raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
            return await read_chart_findings(session, scope_type, scope_id)

    def _check_cache_path(self, path: Path) -> None:
        root = self._renderer.charts_dir
        if path.resolve() != root.resolve() / path.relative_to(root):
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Invalid chart cache path")

    def _check_render_paths(self, scope: _Scope) -> None:
        # The renderer stages every chart in both themes before replacing its destination.
        for theme in THEMES:
            for chart in CHARTS:
                path = self._renderer.chart_path(*scope, theme, chart)
                self._check_cache_path(path)
                temporary = path.with_suffix(".png.tmp")
                self._check_cache_path(temporary)
                try:
                    staged = temporary.lstat()
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(staged.st_mode) or staged.st_nlink != 1:
                    raise HTTPException(
                        status.HTTP_500_INTERNAL_SERVER_ERROR, "Invalid chart cache path"
                    )

    def _read_artifact(self, artifact: ChartArtifact) -> bytes | None:
        path = artifact.path
        self._check_cache_path(path)
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_mtime_ns != artifact.file_version:
                return None
            content = path.read_bytes()
        except FileNotFoundError:
            return None
        if not content.startswith(PNG_SIGNATURE):
            return None
        try:
            with Image.open(BytesIO(content)) as image:
                image.verify()
        except (OSError, SyntaxError, ValueError):
            return None
        return content

    def _read_artifacts(
        self, publication: ChartPublication, theme: Theme, charts: tuple[ChartName, ...]
    ) -> dict[ChartName, bytes] | None:
        contents = {}
        for chart in charts:
            content = self._read_artifact(publication.artifact(chart, theme))
            if content is None:
                return None
            contents[chart] = content
        return contents

    def _read_artifact_groups(
        self,
        publication: ChartPublication,
        groups: tuple[tuple[Theme, tuple[ChartName, ...]], ...],
    ) -> dict[tuple[Theme, ChartName], bytes] | None:
        contents: dict[tuple[Theme, ChartName], bytes] = {}
        for theme, charts in groups:
            group_contents = self._read_artifacts(publication, theme, charts)
            if group_contents is None:
                return None
            for chart, content in group_contents.items():
                contents[(theme, chart)] = content
        return contents

    def _remember(self, scope: _Scope, observed: _ObservedInput) -> None:
        self._freshness[scope] = observed
        self._freshness.move_to_end(scope)
        if len(self._freshness) > _MAX_FRESHNESS_ENTRIES:
            self._freshness.popitem(last=False)

    async def png(
        self, scope_type: ScopeType, scope_id: UUID | None, chart: ChartName, theme: Theme
    ) -> bytes:
        _, _, contents = await self._load_artifacts((scope_type, scope_id), theme, (chart,))
        return contents[chart]

    async def task_metadata(self, task_id: UUID) -> TaskChartMetadata:
        """Ensure and return task chart metadata from one stored observation.

        Missing, stale, or corrupt PNGs in either theme are regenerated through
        the on-demand render path before metadata is built, so a terminal task
        recovers after a restart without a new finding or stream event. Chart
        metadata forms its own read and data-revision observation, separate
        from any stored task snapshot read.
        """
        groups: tuple[tuple[Theme, tuple[ChartName, ...]], ...] = tuple(
            (theme, CHARTS) for theme in THEMES
        )
        revision, publication, _ = await self._load_groups(("task", task_id), groups)
        live = build_live_chart_metadata(
            task_id=task_id,
            theme="dark",
            current_data_revision=revision,
            publication=publication,
        )
        return TaskChartMetadata(
            current_data_revision=revision,
            artifact_input_revision=live.artifact_input_revision,
            cache_version=live.cache_version,
            chart_urls=live.chart_urls,
            chart_artifacts=live.chart_artifacts,
        )

    async def presentation(
        self, scope_type: ScopeType, scope_id: UUID | None, theme: Theme
    ) -> ChartPresentation:
        """Ensure all four themed PNGs for the chart projection's committed snapshot.

        Revisions are local to this service and an observed input stays at the
        same revision while retained in the freshness cache. Separate report
        reads have their own snapshot boundaries.
        """
        revision, publication, _ = await self._load_artifacts((scope_type, scope_id), theme, CHARTS)
        if scope_type == "global":
            prefix = "/api/dashboard/charts"
        else:
            prefix = f"/api/{scope_type}s/{scope_id}/charts"
        versions = {chart: publication.artifact(chart, theme).file_version for chart in CHARTS}
        chart_urls = {
            chart: f"{prefix}/{chart.value}.png?theme={theme}&v={version}"
            for chart, version in versions.items()
        }
        return ChartPresentation(
            current_data_revision=revision,
            artifact_input_revision=publication.input_revision,
            chart_urls=chart_urls,
            cache_version=max(versions.values()),
        )

    async def _load_groups(
        self,
        scope: _Scope,
        groups: tuple[tuple[Theme, tuple[ChartName, ...]], ...],
    ) -> tuple[int, ChartPublication, dict[tuple[Theme, ChartName], bytes]]:
        lock = self._locks.setdefault(scope, asyncio.Lock())
        # Take the snapshot after acquiring the lock so queued requests cannot
        # attach a later input revision to an earlier database snapshot.
        async with lock:
            findings = await self._read_snapshot(scope)
            digest = await asyncio.to_thread(_input_digest, findings)
            observed = self._freshness.get(scope)
            if observed is None or observed.digest != digest:
                observed = _ObservedInput(digest, next(self._revisions))
            self._remember(scope, observed)
            publication = observed.publication
            if publication is not None:
                contents = await asyncio.to_thread(self._read_artifact_groups, publication, groups)
                if contents is not None:
                    return observed.revision, publication, contents

            # If a render fails or its caller is cancelled, all existing files
            # need verification again. Detached renderer work retains its own guard.
            observed.publication = None
            await asyncio.to_thread(self._check_render_paths, scope)
            rendered = await self._renderer.render_scope(
                *scope, findings, revision=observed.revision
            )
            # The renderer can describe a rejected render using another set's
            # file versions. Only accept a publication made from this input.
            if not rendered.published or rendered.input_revision != observed.revision:
                raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Chart PNG unavailable")
            contents = await asyncio.to_thread(self._read_artifact_groups, rendered, groups)
            if contents is None:
                raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Chart PNG unavailable")
            observed.publication = rendered
            self._remember(scope, observed)
            return observed.revision, rendered, contents

    async def _load_artifacts(
        self, scope: _Scope, theme: Theme, charts: tuple[ChartName, ...]
    ) -> tuple[int, ChartPublication, dict[ChartName, bytes]]:
        revision, publication, contents = await self._load_groups(scope, ((theme, charts),))
        return revision, publication, {chart: contents[(theme, chart)] for chart in charts}


@lru_cache(maxsize=1)
def _stored_chart_service(
    session_factory: async_sessionmaker[AsyncSession], charts_dir: Path
) -> StoredChartService:
    return StoredChartService(session_factory, ChartRenderer(charts_dir))


def get_configured_stored_chart_service() -> StoredChartService:
    """Return the process-wide chart service for the configured database and cache."""
    return _stored_chart_service(db_session.async_session_maker, get_settings().CHARTS_DIR)


async def get_stored_chart_service() -> StoredChartService:
    """Return the stored-chart service bound to the configured database and cache."""
    return get_configured_stored_chart_service()


_ChartService = Annotated[StoredChartService, Depends(get_stored_chart_service)]


async def _chart_response(
    service: StoredChartService,
    scope_type: ScopeType,
    scope_id: UUID | None,
    chart_name: str,
    theme: Theme,
) -> Response:
    try:
        chart = ChartName(chart_name.removesuffix(".png"))
    except ValueError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Chart not found") from None
    content = await service.png(scope_type, scope_id, chart, theme)
    return Response(content, media_type="image/png", headers={"Cache-Control": "no-store"})


@router.get("/api/dashboard/charts/{chart_name}", response_class=Response)
async def get_dashboard_chart(
    chart_name: str, service: _ChartService, theme: Theme = "dark"
) -> Response:
    """Render one dashboard chart from stored findings."""
    return await _chart_response(service, "global", None, chart_name, theme)


@router.get("/api/projects/{project_id}/charts/{chart_name}", response_class=Response)
async def get_project_chart(
    project_id: UUID, chart_name: str, service: _ChartService, theme: Theme = "dark"
) -> Response:
    """Render one chart for an existing project."""
    return await _chart_response(service, "project", project_id, chart_name, theme)


@router.get("/api/tasks/{task_id}/charts/{chart_name}", response_class=Response)
async def get_task_chart(
    task_id: UUID, chart_name: str, service: _ChartService, theme: Theme = "dark"
) -> Response:
    """Render one chart for an existing task."""
    return await _chart_response(service, "task", task_id, chart_name, theme)
