"""Production runtime wiring for task orchestration, live reporting and charts.

The runtime is intentionally constructed without touching the database or the
filesystem. Construction only creates in-process collaborators: a shared
``ChartRenderer``, a revision registry shared by stored-chart reads and live
chart coordination, the ``EventBus``, ``PassiveTaskFeed``, the throttled chart
coordinator and the ``TaskRunner``. Database access and preset seeding happen
only when :meth:`AppRuntime.startup` runs from the application lifespan.

Revision and cursor axes
------------------------
* SSE cursors are assigned exclusively by :class:`PassiveTaskFeed`. Every
  task-scoped delta (``new-finding``, ``task-status``, ``step-status`` and
  ``charts-updated``) carries the feed-assigned cursor. A snapshot's
  ``snapshot_cursor`` is the feed cursor captured while holding both the feed
  guard and the runner's ``commit_boundary`` guard, so a committed update that
  a snapshot omits can only publish with a strictly greater cursor.
* Task ``current_data_revision`` is the shared chart/data revision for that
  task. A committed finding batch advances it once through
  :class:`ChartRevisionRegistry`; chart sources observe the same revision for
  their committed snapshot. Snapshot chart metadata, status/step deltas and
  chart publication deltas therefore share one monotonic task revision axis.
  Project/global chart revisions come from the same registry's content
  observations and are not mixed with task stream cursors.
* Chart publication metadata is built only through
  ``build_live_chart_metadata``. Each ``charts-updated`` event reports the
  actual input revision of the publication it describes. Older source data is
  never relabelled with a newer revision; an older publication that finishes
  late is rejected by the renderer and never emitted by the coordinator sink.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from json import dumps
from pathlib import Path
from typing import Final
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.charts import (
    ChartFinding,
    ChartPublication,
    ChartRenderer,
    ChartSource,
    ScopeType,
    Theme,
    ThrottledChartCoordinator,
    read_chart_findings,
)
from app.config import get_settings
from app.db import session as db_session
from app.db.seed import seed_preset_templates
from app.models.enums import ChartName
from app.models.project import Project
from app.models.task import ScanTask
from app.orchestrator.events import EventBus
from app.orchestrator.process_manager import ProcessManager
from app.orchestrator.runner import (
    ChartDirtyUpdate,
    CommitPublicationBoundary,
    CommittedFindingBatch,
    ScannerResolver,
    TaskRunner,
    TerminalPublication,
)
from app.reporting_charts import StoredChartService
from app.reporting_findings import executed_task_findings_scope
from app.reporting_live_charts import build_live_chart_metadata
from app.reporting_task_feed import DeltaBuilder, PassiveTaskFeed, SnapshotLoader
from app.reporting_task_live import StoredTaskSnapshotLoader
from app.reporting_task_stream import TaskStreamDelta
from app.schemas.analytics import (
    ChartsUpdatedEvent,
    NewFindingEvent,
    StepStatusEvent,
    TaskStatusEvent,
)
from app.schemas.finding import FindingRead

logger = logging.getLogger("app")

ScopeKey = tuple[ScopeType, UUID | None]
RuntimeFactory = Callable[[], "AppRuntime"]

_SNAPSHOT_SQL: Final = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
_DEFAULT_CHART_THEME: Final[Theme] = "dark"


def _projection_digest(findings: tuple[ChartFinding, ...]) -> bytes:
    """Hash sorted, newline-delimited projected rows (stable across row order)."""
    rows = sorted(
        dumps((severity, tool, kind, port, discovered_at.isoformat()), separators=(",", ":"))
        for severity, tool, kind, port, discovered_at in findings
    )
    digest = sha256()
    for row in rows:
        digest.update(f"{row}\n".encode())
    return digest.digest()


@dataclass(slots=True)
class _ScopeRevision:
    revision: int = 0
    digest: bytes | None = None
    committed_dirty: bool = False


class ChartRevisionRegistry:
    """Coherent per-scope data revisions shared by chart reads and commits.

    Observing a scope takes its async lock around the database snapshot and the
    digest/revision update. A commit notification uses the same lock, so an old
    database snapshot can never receive a revision advanced by a later commit.
    """

    def __init__(self) -> None:
        self._locks: dict[ScopeKey, asyncio.Lock] = {}
        self._states: dict[ScopeKey, _ScopeRevision] = {}

    def scope_lock(self, scope_type: ScopeType, scope_id: UUID | None) -> asyncio.Lock:
        key: ScopeKey = (scope_type, scope_id)
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        return lock

    def current_revision(self, scope_type: ScopeType, scope_id: UUID | None) -> int:
        state = self._states.get((scope_type, scope_id))
        return 0 if state is None else state.revision

    async def observe_locked(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: tuple[ChartFinding, ...],
    ) -> int:
        """Assign or reuse the revision for one committed projection.

        The caller must hold ``scope_lock(scope_type, scope_id)`` across both
        the database read that produced ``findings`` and this call.
        """
        digest = await asyncio.to_thread(_projection_digest, findings)
        key: ScopeKey = (scope_type, scope_id)
        state = self._states.get(key)
        if state is None:
            state = self._states[key] = _ScopeRevision()
        if state.digest is None:
            if state.revision == 0:
                state.revision = 1
            state.digest = digest
            state.committed_dirty = False
            return state.revision
        if digest != state.digest:
            state.digest = digest
            if state.committed_dirty:
                state.committed_dirty = False
            else:
                state.revision += 1
            return state.revision
        state.committed_dirty = False
        return state.revision

    async def note_committed(self, scope_type: ScopeType, scope_id: UUID | None) -> int:
        """Advance a scope revision after a committed display-affecting write."""
        async with self.scope_lock(scope_type, scope_id):
            state = self._states.setdefault((scope_type, scope_id), _ScopeRevision())
            state.revision += 1
            state.committed_dirty = True
            return state.revision


async def read_scope_chart_findings(
    session_factory: async_sessionmaker[AsyncSession],
    scope_type: ScopeType,
    scope_id: UUID | None,
) -> tuple[ChartFinding, ...]:
    """Read one scope's committed chart projection from a read-only snapshot."""
    async with session_factory() as session, session.begin():
        await session.execute(_SNAPSHOT_SQL)
        if scope_type == "task":
            task = (
                await session.execute(
                    select(ScanTask.id, ScanTask.project_id).where(ScanTask.id == scope_id)
                )
            ).one_or_none()
            if task is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Task not found")
            task_id, project_id = task
            return await read_chart_findings(
                session,
                "task",
                task_id,
                predicate=executed_task_findings_scope(task_id, project_id),
            )
        if scope_type == "project":
            exists = await session.scalar(select(Project.id).where(Project.id == scope_id))
            if exists is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
        return await read_chart_findings(session, scope_type, scope_id)


class CommittedChartSourceLoader:
    """Production chart source loader over committed findings."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        revisions: ChartRevisionRegistry,
    ) -> None:
        self._session_factory = session_factory
        self._revisions = revisions

    async def __call__(self, scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        async with self._revisions.scope_lock(scope_type, scope_id):
            findings = await read_scope_chart_findings(self._session_factory, scope_type, scope_id)
            revision = await self._revisions.observe_locked(scope_type, scope_id, findings)
        return ChartSource(revision=revision, findings=findings)


class RuntimeChartService(StoredChartService):
    """Stored chart service sharing renderer state and revisions with live work."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        renderer: ChartRenderer,
        revisions: ChartRevisionRegistry,
    ) -> None:
        super().__init__(session_factory, renderer)
        self._shared_revisions = revisions

    async def _load_groups(
        self,
        scope: ScopeKey,
        groups: tuple[tuple[Theme, tuple[ChartName, ...]], ...],
    ) -> tuple[int, ChartPublication, dict[tuple[Theme, ChartName], bytes]]:
        scope_type, scope_id = scope
        for _attempt in range(3):
            async with self._shared_revisions.scope_lock(scope_type, scope_id):
                findings = await self._read_snapshot(scope)
                revision = await self._shared_revisions.observe_locked(
                    scope_type, scope_id, findings
                )
            publication = self._renderer.current(scope_type, scope_id)
            if (
                publication is not None
                and publication.published
                and publication.input_revision == revision
            ):
                contents = await asyncio.to_thread(self._read_artifact_groups, publication, groups)
                if contents is not None:
                    return revision, publication, contents
            await asyncio.to_thread(self._check_render_paths, scope)
            rendered = await self._renderer.render_scope(
                scope_type,
                scope_id,
                findings,
                revision=revision,
            )
            if rendered.published and rendered.input_revision == revision:
                contents = await asyncio.to_thread(self._read_artifact_groups, rendered, groups)
                if contents is not None:
                    return revision, rendered, contents
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Chart PNG unavailable")


class RuntimeSink:
    """Bridge ``TaskRunner`` post-commit publications into reporting and charts."""

    def __init__(
        self,
        *,
        feed: PassiveTaskFeed,
        revisions: ChartRevisionRegistry,
        source_loader: CommittedChartSourceLoader,
        renderer: ChartRenderer,
        event_bus: EventBus | None = None,
    ) -> None:
        self._feed = feed
        self._revisions = revisions
        self._source_loader = source_loader
        self._renderer = renderer
        self._event_bus = event_bus
        self._coordinator: ThrottledChartCoordinator | None = None
        self._pending_dirty: dict[UUID, tuple[UUID, int, int]] = {}

    def bind_coordinator(self, coordinator: ThrottledChartCoordinator) -> None:
        self._coordinator = coordinator

    def _require_coordinator(self) -> ThrottledChartCoordinator:
        if self._coordinator is None:
            raise RuntimeError("runtime sink coordinator is not bound")
        return self._coordinator

    async def _publish_builders(self, task_id: UUID, builders: Sequence[DeltaBuilder]) -> None:
        built: list[TaskStreamDelta] = []

        def recording(builder: DeltaBuilder) -> DeltaBuilder:
            def build(cursor: int) -> TaskStreamDelta:
                event = builder(cursor)
                built.append(event)
                return event

            return build

        recorded = [recording(builder) for builder in builders]

        async def commit_builders() -> Sequence[DeltaBuilder]:
            return recorded

        await self._feed.commit(task_id, commit_builders)
        if self._event_bus is not None:
            for event in built:
                self._event_bus.publish(task_id, event)

    @staticmethod
    def _mark_dirty(
        coordinator: ThrottledChartCoordinator,
        scope_type: ScopeType,
        scope_id: UUID | None,
        *,
        revision: int,
        finding_count: int,
    ) -> None:
        """Reopen a finalized scope before recording new committed work."""
        coordinator.reopen_scope(scope_type, scope_id)
        coordinator.mark_dirty(
            scope_type,
            scope_id,
            revision=revision,
            finding_count=finding_count,
        )

    async def findings_committed(self, batch: CommittedFindingBatch) -> None:
        """Publish committed findings and invalidate task/project/global charts."""
        coordinator = self._require_coordinator()
        revision = await self._revisions.note_committed("task", batch.task_id)
        self._mark_dirty(
            coordinator,
            "task",
            batch.task_id,
            revision=revision,
            finding_count=batch.finding_count,
        )
        self._mark_dirty(
            coordinator,
            "project",
            batch.project_id,
            revision=revision,
            finding_count=batch.finding_count,
        )
        self._mark_dirty(
            coordinator,
            "global",
            None,
            revision=revision,
            finding_count=batch.finding_count,
        )
        self._pending_dirty[batch.task_id] = (
            batch.project_id,
            batch.finding_count,
            revision,
        )
        timestamp = datetime.now(UTC)
        builders = [
            self._new_finding_builder(batch.task_id, finding, revision, timestamp)
            for finding in batch.findings
        ]
        if builders:
            await self._publish_builders(batch.task_id, builders)

    @staticmethod
    def _new_finding_builder(
        task_id: UUID,
        finding: FindingRead,
        revision: int,
        timestamp: datetime,
    ) -> DeltaBuilder:
        validated = FindingRead.model_validate(finding)

        def build(cursor: int) -> NewFindingEvent:
            return NewFindingEvent(
                event="new-finding",
                task_id=task_id,
                cursor=cursor,
                timestamp=timestamp,
                current_data_revision=revision,
                finding=validated,
            )

        return build

    async def charts_dirty(self, update: ChartDirtyUpdate) -> None:
        """Mark task, project and global chart scopes dirty after a commit."""
        coordinator = self._require_coordinator()
        pending = self._pending_dirty.pop(update.task_id, None)
        if pending is not None and pending[:2] == (update.project_id, update.finding_count):
            revision = pending[2]
            # findings_committed already counted these findings once.
            finding_count = 0
        else:
            revision = self._revisions.current_revision("task", update.task_id)
            finding_count = update.finding_count
        self._mark_dirty(
            coordinator,
            "task",
            update.task_id,
            revision=revision,
            finding_count=finding_count,
        )
        self._mark_dirty(
            coordinator,
            "project",
            update.project_id,
            revision=revision,
            finding_count=finding_count,
        )
        if update.global_invalidation:
            self._mark_dirty(
                coordinator,
                "global",
                None,
                revision=revision,
                finding_count=finding_count,
            )

    async def task_status_committed(self, event: TaskStatusEvent) -> None:
        """Publish an already committed task status on the shared revision axis."""
        revision = self._revisions.current_revision("task", event.task_id)

        def build(cursor: int) -> TaskStatusEvent:
            return event.model_copy(update={"cursor": cursor, "current_data_revision": revision})

        await self._publish_builders(event.task_id, [build])

    async def step_status_committed(self, event: StepStatusEvent) -> None:
        """Publish an already committed step status on the shared revision axis."""
        revision = self._revisions.current_revision("task", event.task_id)

        def build(cursor: int) -> StepStatusEvent:
            return event.model_copy(update={"cursor": cursor, "current_data_revision": revision})

        await self._publish_builders(event.task_id, [build])

    def _chart_builder(self, task_id: UUID, publication: ChartPublication) -> DeltaBuilder:
        metadata = build_live_chart_metadata(
            task_id=task_id,
            theme=_DEFAULT_CHART_THEME,
            current_data_revision=publication.input_revision,
            publication=publication,
        )
        timestamp = datetime.now(UTC)

        def build(cursor: int) -> ChartsUpdatedEvent:
            return ChartsUpdatedEvent(
                event="charts-updated",
                task_id=task_id,
                cursor=cursor,
                timestamp=timestamp,
                current_data_revision=publication.input_revision,
                scope_type="task",
                scope_id=task_id,
                chart_urls=metadata.chart_urls,
                cache_version=metadata.cache_version,
                artifact_input_revision=metadata.artifact_input_revision,
                chart_artifacts=metadata.chart_artifacts,
            )

        return build

    async def publish_chart_publication(self, publication: ChartPublication) -> None:
        """Coordinator sink: publish live task chart updates as typed deltas."""
        if (
            not publication.published
            or publication.scope_type != "task"
            or publication.scope_id is None
        ):
            return
        if publication.final:
            # Terminal publication is emitted by terminal_committed after all
            # final scope renders have been awaited.
            return
        builder = self._chart_builder(publication.scope_id, publication)
        await self._publish_builders(publication.scope_id, [builder])

    async def terminal_committed(self, publication: TerminalPublication) -> None:
        """Await final task/project charts, invalidate global, publish charts-updated."""
        coordinator = self._require_coordinator()
        task_source = await self._source_loader("task", publication.task_id)
        project_source = await self._source_loader("project", publication.project_id)
        task_publication = await coordinator.finalize_scope(
            "task", publication.task_id, revision=task_source.revision
        )
        await coordinator.finalize_scope(
            "project", publication.project_id, revision=project_source.revision
        )
        self._mark_dirty(
            coordinator,
            "global",
            None,
            revision=max(task_source.revision, project_source.revision),
            finding_count=0,
        )
        chosen = (
            task_publication
            if task_publication.published
            else self._renderer.current("task", publication.task_id)
        )
        if chosen is None or not chosen.published:
            return
        builder = self._chart_builder(publication.task_id, chosen)
        await self._publish_builders(publication.task_id, [builder])


async def invalidate_chart_scopes(
    runtime: AppRuntime,
    scopes: Sequence[tuple[ScopeType, UUID | None]],
) -> None:
    """Advance committed revisions and mark deleted-data chart scopes dirty."""
    for scope_type, scope_id in scopes:
        revision = await runtime.chart_revisions.note_committed(scope_type, scope_id)
        if runtime.chart_coordinator.closed:
            continue
        runtime.chart_coordinator.reopen_scope(scope_type, scope_id)
        runtime.chart_coordinator.mark_dirty(
            scope_type,
            scope_id,
            revision=revision,
            finding_count=0,
        )


def remove_chart_cache_directory(
    runtime: AppRuntime,
    scope_type: ScopeType,
    scope_id: UUID,
) -> None:
    """Remove one deleted scope's derived chart cache directory if confined."""
    if scope_type == "global":
        return
    charts_dir = runtime.chart_renderer.charts_dir.resolve()
    scope_root = (charts_dir / scope_type).resolve()
    target = (scope_root / str(scope_id)).resolve()
    if target.parent != scope_root:
        return
    shutil.rmtree(target, ignore_errors=True)


@dataclass(slots=True)
class AppRuntime:
    """Application-scoped collaborators reachable via ``app.state.runtime``."""

    session_factory: async_sessionmaker[AsyncSession]
    event_bus: EventBus
    chart_renderer: ChartRenderer
    chart_revisions: ChartRevisionRegistry
    stored_chart_service: StoredChartService
    chart_source_loader: CommittedChartSourceLoader
    chart_coordinator: ThrottledChartCoordinator
    commit_boundary: CommitPublicationBoundary
    task_feed: PassiveTaskFeed
    runner: TaskRunner
    sink: RuntimeSink = field(repr=False)

    async def startup(self) -> None:
        """Seed presets and reconcile orphaned active tasks."""
        async with self.session_factory() as session:
            await seed_preset_templates(session)
        reconciled = await self.runner.reconcile_orphaned_tasks()
        logger.info(
            "application startup complete",
            extra={
                "event": "application.startup",
                "task_id": None,
                "step_id": None,
                "reconciled_count": len(reconciled),
                "reconciled_task_ids": [str(task_id) for task_id in reconciled],
            },
        )

    async def shutdown(self) -> None:
        """Stop active tasks, drain final chart renders and close fan-out."""
        stopped_count = 0
        failure: BaseException | None = None
        try:
            results = await self.runner.stop_all()
            stopped_count = len(results)
        except BaseException as exc:  # keep draining charts/fan-out before propagating
            failure = exc
        try:
            await self.chart_coordinator.close()
        finally:
            self.task_feed.close()
            self.event_bus.close()
        logger.info(
            "application shutdown complete",
            extra={
                "event": "application.shutdown",
                "task_id": None,
                "step_id": None,
                "stopped_task_count": stopped_count,
                "stopped_count": stopped_count,
                "shutdown_failed": failure is not None,
            },
        )
        if failure is not None:
            raise failure


def build_runtime(
    *,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    charts_dir: Path | None = None,
    chart_renderer: ChartRenderer | None = None,
    stored_chart_service: StoredChartService | None = None,
    chart_coordinator: ThrottledChartCoordinator | None = None,
    task_feed: PassiveTaskFeed | None = None,
    snapshot_loader: SnapshotLoader | None = None,
    scanner_resolver: ScannerResolver | None = None,
    event_bus: EventBus | None = None,
    process_manager: ProcessManager | None = None,
    commit_boundary: CommitPublicationBoundary | None = None,
    queue_capacity: int = 64,
    chart_throttle_seconds: float | None = None,
    chart_finding_threshold: int | None = None,
    chart_source_reload_attempts: int = 5,
    chart_source_reload_delay: float = 0.1,
    batch_commit_ms: int | None = None,
    max_parallel_steps: int | None = None,
    reader_drain_seconds: float | None = None,
) -> AppRuntime:
    """Build an isolated runtime without database or filesystem side effects.

    Tests can supply their own guarded ``session_factory``, temporary
    ``charts_dir``, scanner resolver, event bus, feed or coordinator. Passing
    none uses the configured application database and ``CHARTS_DIR`` settings.
    """
    resolved_session_factory: async_sessionmaker[AsyncSession]
    if session_factory is None:
        resolved_session_factory = db_session.async_session_maker
    else:
        resolved_session_factory = session_factory
    if chart_renderer is None:
        if stored_chart_service is not None:
            chart_renderer = stored_chart_service._renderer  # shared renderer state
        else:
            resolved_charts_dir = (
                get_settings().CHARTS_DIR if charts_dir is None else Path(charts_dir)
            )
            chart_renderer = ChartRenderer(resolved_charts_dir)
    revisions = ChartRevisionRegistry()
    chart_service: StoredChartService
    if stored_chart_service is not None:
        chart_service = stored_chart_service
    else:
        chart_service = RuntimeChartService(resolved_session_factory, chart_renderer, revisions)
    source_loader = CommittedChartSourceLoader(resolved_session_factory, revisions)
    boundary = commit_boundary if commit_boundary is not None else CommitPublicationBoundary()
    if task_feed is None:
        loader: SnapshotLoader
        if snapshot_loader is not None:
            loader = snapshot_loader
        else:
            loader = StoredTaskSnapshotLoader(resolved_session_factory, chart_service)
        feed = PassiveTaskFeed(
            loader,
            queue_capacity=queue_capacity,
            snapshot_guard=boundary.guard,
        )
    else:
        feed = task_feed
    bus = event_bus if event_bus is not None else EventBus()
    sink = RuntimeSink(
        feed=feed,
        revisions=revisions,
        source_loader=source_loader,
        renderer=chart_renderer,
        event_bus=bus,
    )
    coordinator = (
        chart_coordinator
        if chart_coordinator is not None
        else ThrottledChartCoordinator(
            chart_renderer,
            source_loader,
            sink=sink.publish_chart_publication,
            throttle_seconds=chart_throttle_seconds,
            finding_threshold=chart_finding_threshold,
            source_reload_attempts=chart_source_reload_attempts,
            source_reload_delay=chart_source_reload_delay,
        )
    )
    sink.bind_coordinator(coordinator)
    runner = TaskRunner(
        session_factory=resolved_session_factory,
        process_manager=process_manager,
        sink=sink,
        commit_boundary=boundary,
        scanner_resolver=scanner_resolver,
        event_bus=bus,
        batch_commit_ms=batch_commit_ms,
        max_parallel_steps=max_parallel_steps,
        reader_drain_seconds=reader_drain_seconds,
    )
    return AppRuntime(
        session_factory=resolved_session_factory,
        event_bus=bus,
        chart_renderer=chart_renderer,
        chart_revisions=revisions,
        stored_chart_service=chart_service,
        chart_source_loader=source_loader,
        chart_coordinator=coordinator,
        commit_boundary=boundary,
        task_feed=feed,
        runner=runner,
        sink=sink,
    )


__all__ = [
    "AppRuntime",
    "ChartRevisionRegistry",
    "CommittedChartSourceLoader",
    "RuntimeChartService",
    "RuntimeFactory",
    "RuntimeSink",
    "build_runtime",
    "invalidate_chart_scopes",
    "read_scope_chart_findings",
    "remove_chart_cache_directory",
]
