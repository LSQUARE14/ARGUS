"""Sole lifecycle coordinator for scan tasks, steps, readers and findings.

Public contract for rows 2.7 and 2.8
====================================

``TaskRunner`` owns every task/step transition, process registration and
reader/finding finalization. ``ProcessManager`` remains the signal and registry
adapter and ``TaskStateMachine`` remains the transition authority.

Operations and result types
---------------------------
``launch_task`` / ``start_task``, ``pause_task``, ``stop_task``,
``resume_task``, ``pause_step``, ``stop_step``, ``resume_step``,
``restart_task``, ``reconcile_orphaned_tasks``, ``stop_all``, ``wait_task``,
``wait_all`` and ``active_task_ids`` are the public operations. Lifecycle
operations return :class:`RunnerOperationResult`; an invalid operator action
reports ``RunnerOutcome.INVALID_STATE`` so a REST layer can answer ``409``.
``restart_task`` creates a fresh ``Pending`` ``ScanTask`` (new steps, empty
checkpoint) from the original frozen ``resolved_config`` and returns its ID; it
does not launch it.

Publication seam
----------------
Every short display-affecting database commit and its post-commit publications
run under ``commit_boundary.guard(task_id)``. Row 2.7 must enter the *same*
guard around its consistent snapshot read and cursor capture, then release it
before writing to a client. A change omitted by a snapshot therefore publishes
strictly after that snapshot boundary. The runner never holds a database session
or row transaction across ``readline()``, a signal, a reader drain or sink
transport.

``RunnerSink`` receives committed payloads only: one
``CommittedFindingBatch`` after the finding ``upsert_findings`` commit, then a
``ChartDirtyUpdate``; cursor-bearing ``TaskStatusEvent``/``StepStatusEvent``
after their state commit with the task's monotonic cursor and current data
revision; and ``TerminalPublication`` after all final finding and state commits.
Finding batches advance the task's current data revision under the same commit
boundary. The default sink is a no-op, so the runner has no import
dependency on unbuilt runtime wiring.

Lock order
----------
Operator and natural-exit paths take ``task lock -> step lock`` and only then
touch the per-step finding buffer. The commit boundary is an isolated innermost
guard around a short commit plus its publications; it is never held while
acquiring a task/step/buffer lock. Sinks must not re-enter runner operations.

Recovery ownership
------------------
Process group teardown belongs exclusively to ``ProcessManager``. A clean Stop
proves leader/owned-group teardown only; the runner still performs its own
bounded reader drain, final finding commit and checkpoint commit before any
terminal state or terminal publication. ``transport_pending`` is advisory.
``STOP_INCOMPLETE`` is never reported as a clean ``Stopped``; retained registry
ownership is left available for ``stop_all`` to retry and escaped descriptors
surface as explicit failures. DB ``pid``/``pgid`` values are never signalled.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import os
from collections import deque
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.db.findings_upsert import upsert_findings
from app.models.enums import ExecutionMode, FindingType, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.orchestrator.events import EventBus
from app.orchestrator.process_manager import (
    ProcessActionResult,
    ProcessManager,
    ProcessOutcome,
)
from app.orchestrator.state_machine import (
    InvalidTransitionError,
    TaskStateMachine,
)
from app.scanners.base import BaseScanner
from app.schemas.analytics import StepStatusEvent, TaskStatusEvent
from app.schemas.finding import FindingCreate, FindingRead
from app.schemas.scanner import ToolExecutionConfig

logger = logging.getLogger(__name__)

HTTP_ASSET_PORTS: tuple[int, ...] = (80, 443, 8000, 8080, 8443)
_TOOL_ORDER: tuple[ToolName, ...] = (
    ToolName.SUBFINDER,
    ToolName.NMAP,
    ToolName.DIRSEARCH,
    ToolName.NUCLEI,
)
_TERMINAL_TASK_STATUSES = frozenset(
    {TaskStatus.COMPLETED, TaskStatus.STOPPED, TaskStatus.FAILED}
)
_ACTIVE_STEP_STATUSES = frozenset(
    {TaskStatus.RUNNING, TaskStatus.PAUSING, TaskStatus.PAUSED}
)
_READER_POLL_SECONDS = 0.02
_MAX_BATCH_INTERVAL_SECONDS = 0.2
_STDERR_TAIL_LINES = 50

ScannerResolver = Callable[[ToolName], BaseScanner]


class TaskRunnerError(RuntimeError):
    """Base class for explicit runner contract violations."""


class TaskNotFoundError(TaskRunnerError):
    """Raised by operations that require an existing task."""


class InvalidTaskOperationError(TaskRunnerError):
    """Raised when an operation cannot be applied to the current state."""


class RunnerOutcome(StrEnum):
    """Typed outcome of a public runner operation."""

    OK = "ok"
    INVALID_STATE = "invalid_state"
    NOT_FOUND = "not_found"
    STOP_INCOMPLETE = "stop_incomplete"
    RECOVERY_REQUIRED = "recovery_required"


@dataclass(frozen=True, slots=True)
class CommittedFindingBatch:
    """Findings that are already committed and ready for live publication."""

    task_id: UUID
    step_id: UUID
    project_id: UUID
    findings: tuple[FindingRead, ...]

    @property
    def finding_count(self) -> int:
        return len(self.findings)


@dataclass(frozen=True, slots=True)
class ChartDirtyUpdate:
    """Committed finding change that must dirty task/project/global charts.

    Row 2.7 marks the task and project scopes, invalidates the global dashboard
    view, and coalesces the work in ``ThrottledChartCoordinator``.
    """

    task_id: UUID
    project_id: UUID
    finding_count: int
    global_invalidation: bool = True


@dataclass(frozen=True, slots=True)
class TerminalPublication:
    """Terminal task payload published after all final commits.

    Row 2.7 uses this to await task/project final chart renders (and global
    invalidation) before emitting ``charts-updated``.
    """

    task_id: UUID
    project_id: UUID
    status: TaskStatus
    step_statuses: tuple[TaskStatus, ...]
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


class RunnerSink(Protocol):
    """Injected post-commit publication boundary owned by row 2.7 wiring."""

    async def findings_committed(self, batch: CommittedFindingBatch) -> None:
        """Publish committed findings; all rows passed here are persisted."""

    async def charts_dirty(self, update: ChartDirtyUpdate) -> None:
        """Mark task/project charts dirty and invalidate global charts."""

    async def task_status_committed(self, event: TaskStatusEvent) -> None:
        """Publish a task status that is already committed."""

    async def step_status_committed(self, event: StepStatusEvent) -> None:
        """Publish a step status that is already committed."""

    async def terminal_committed(self, publication: TerminalPublication) -> None:
        """Drive final chart rendering after the terminal state commit."""


class NullRunnerSink:
    """Default no-op sink so the runner works without unbuilt runtime wiring."""

    async def findings_committed(self, batch: CommittedFindingBatch) -> None:
        del batch

    async def charts_dirty(self, update: ChartDirtyUpdate) -> None:
        del update

    async def task_status_committed(self, event: TaskStatusEvent) -> None:
        del event

    async def step_status_committed(self, event: StepStatusEvent) -> None:
        del event

    async def terminal_committed(self, publication: TerminalPublication) -> None:
        del publication


class CommitPublicationBoundary:
    """Serialize short display commits/publications with snapshot reads.

    Row 2.7 acquires ``guard(task_id)`` around its consistent snapshot read and
    cursor capture. The runner acquires the same guard around each short commit
    and the publications that follow it. The guard is never held by the runner
    while waiting on a subprocess pipe, signal or reader.
    """

    def __init__(self) -> None:
        self._locks: dict[UUID, asyncio.Lock] = {}

    def lock_for(self, task_id: UUID) -> asyncio.Lock:
        """Return the persistent per-task boundary lock."""
        lock = self._locks.get(task_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[task_id] = lock
        return lock

    @asynccontextmanager
    async def guard(self, task_id: UUID) -> AsyncIterator[None]:
        """Hold the task's commit/publication boundary for one short step."""
        async with self.lock_for(task_id):
            yield


@dataclass(frozen=True, slots=True)
class RunnerOperationResult:
    """Public result of a lifecycle or operator operation."""

    task_id: UUID
    outcome: RunnerOutcome
    task_status: TaskStatus | None = None
    step_id: UUID | None = None
    step_status: TaskStatus | None = None
    detail: str | None = None

    @property
    def accepted(self) -> bool:
        return self.outcome is RunnerOutcome.OK


@dataclass(slots=True)
class _StepRecord:
    step_id: UUID
    task_id: UUID
    tool_name: ToolName
    step_order: int
    input_targets: list[str]
    status: TaskStatus
    pid: int | None
    pgid: int | None
    checkpoint_data: dict[str, Any]
    error_message: str | None = None


@dataclass(slots=True)
class _TaskRecord:
    task_id: UUID
    project_id: UUID
    template_id: UUID | None
    name: str
    targets: list[str]
    execution_mode: ExecutionMode
    chain_discovered_assets: bool
    resolved_config: dict[str, Any]
    status: TaskStatus
    error_message: str | None
    steps: tuple[_StepRecord, ...]


@dataclass(slots=True)
class _StepRuntime:
    step_id: UUID
    task_id: UUID
    tool_name: ToolName
    step_order: int
    status: TaskStatus
    input_targets: list[str]
    completed_targets: list[str]
    remaining_targets: list[str]
    lines_processed: int
    tool_resume_path: str | None
    checkpoint_extra: dict[str, Any]
    resume_event: asyncio.Event = field(default_factory=asyncio.Event)
    buffer_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    checkpoint_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pending_findings: list[FindingCreate] = field(default_factory=list)
    stderr_tail: deque[str] = field(
        default_factory=lambda: deque(maxlen=_STDERR_TAIL_LINES)
    )
    scanner: BaseScanner | None = None
    proc: asyncio.subprocess.Process | None = None
    pgid: int | None = None
    reader_task: asyncio.Task[None] | None = None
    stderr_task: asyncio.Task[None] | None = None
    step_task: asyncio.Task[None] | None = None
    reader_error: str | None = None
    persistence_error: str | None = None
    publication_error: str | None = None
    terminal_publication_error: str | None = None
    publication_error_serial: int = 0
    exit_code: int | None = None
    started_once: bool = False
    chunk_interrupted: bool = False
    stop_requested: bool = False
    stop_intent_persisted: bool = False

    def checkpoint_payload(self) -> dict[str, Any]:
        payload = dict(self.checkpoint_extra)
        payload["completed_targets"] = list(self.completed_targets)
        payload["remaining_targets"] = list(self.remaining_targets)
        payload["lines_processed"] = self.lines_processed
        if self.tool_resume_path:
            payload["tool_resume_path"] = self.tool_resume_path
        if self.stop_intent_persisted:
            payload["operator_intent"] = "stop"
        return payload


@dataclass(slots=True)
class _TaskRuntime:
    task_id: UUID
    project_id: UUID
    execution_mode: ExecutionMode
    chain_discovered_assets: bool
    targets: list[str]
    resolved_config: ToolExecutionConfig
    run_task: asyncio.Task[None] | None = None
    resume_event: asyncio.Event = field(default_factory=asyncio.Event)
    gate_event: asyncio.Event = field(default_factory=asyncio.Event)
    stop_requested: bool = False
    terminal_published: bool = False
    publication_error: str | None = None
    terminal_publication_error: str | None = None


@dataclass(frozen=True, slots=True)
class _StatusCommit:
    step_status: TaskStatus | None
    step_changed: bool
    task_status: TaskStatus | None
    task_changed: bool


@dataclass(frozen=True, slots=True)
class _ChunkResult:
    exit_code: int | None
    drain_failed: bool


class TaskRunner:
    """Coordinate task/step lifecycle, processes, readers and finding batches."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        process_manager: ProcessManager | None = None,
        sink: RunnerSink | None = None,
        commit_boundary: CommitPublicationBoundary | None = None,
        scanner_resolver: ScannerResolver | None = None,
        event_bus: EventBus | None = None,
        batch_commit_ms: int | None = None,
        max_parallel_steps: int | None = None,
        reader_drain_seconds: float | None = None,
    ) -> None:
        from app.config import get_settings

        settings = get_settings()
        self._session_factory = (
            session_factory if session_factory is not None else _default_session_factory()
        )
        self._manager = process_manager if process_manager is not None else ProcessManager()
        self._sink: RunnerSink = sink if sink is not None else NullRunnerSink()
        self._commit_boundary = (
            commit_boundary
            if commit_boundary is not None
            else CommitPublicationBoundary()
        )
        self._scanner_resolver = (
            scanner_resolver if scanner_resolver is not None else _default_scanner_resolver()
        )
        self._event_bus = event_bus
        batch_interval = (
            settings.BATCH_COMMIT_MS if batch_commit_ms is None else batch_commit_ms
        ) / 1000.0
        if batch_interval <= 0:
            raise ValueError("batch_commit_ms must be positive")
        # Leave time for PostgreSQL and event-loop scheduling within the live commit budget.
        self._batch_interval = min(batch_interval, _MAX_BATCH_INTERVAL_SECONDS)
        self._max_parallel_steps = (
            settings.MAX_PARALLEL_STEPS
            if max_parallel_steps is None
            else max_parallel_steps
        )
        if self._max_parallel_steps < 1:
            raise ValueError("max_parallel_steps must be at least 1")
        self._reader_drain_seconds = (
            settings.STOP_GRACE_SECONDS
            if reader_drain_seconds is None
            else reader_drain_seconds
        )
        if self._reader_drain_seconds <= 0:
            raise ValueError("reader_drain_seconds must be positive")
        self._tasks: dict[UUID, _TaskRuntime] = {}
        self._step_runtimes: dict[UUID, _StepRuntime] = {}
        self._task_locks: dict[UUID, asyncio.Lock] = {}
        self._step_locks: dict[UUID, asyncio.Lock] = {}
        self._task_publication_errors: dict[UUID, str] = {}
        self._task_terminal_publication_errors: dict[UUID, str] = {}
        self._terminal_published_tasks: set[UUID] = set()
        self._task_cursors: dict[UUID, int] = {}
        self._task_data_revisions: dict[UUID, int] = {}

    # ------------------------------------------------------------------
    # Public locks and diagnostics
    # ------------------------------------------------------------------
    @property
    def process_manager(self) -> ProcessManager:
        """Return the injected signal/registry adapter."""
        return self._manager

    @property
    def commit_boundary(self) -> CommitPublicationBoundary:
        """Return the shared commit/publication boundary for row 2.7."""
        return self._commit_boundary

    @property
    def event_bus(self) -> EventBus | None:
        """Return the optional in-process bus supplied by runtime wiring."""
        return self._event_bus

    def task_lock(self, task_id: UUID) -> asyncio.Lock:
        """Return the persistent task lock used by operator/force-delete paths.

        Lock order is task -> step -> finding buffer. Do not call public runner
        operations while holding this lock; use it only to freeze a task's
        identity/state or to serialize an external delete decision.
        """
        lock = self._task_locks.get(task_id)
        if lock is None:
            lock = asyncio.Lock()
            self._task_locks[task_id] = lock
        return lock

    def step_lock(self, step_id: UUID) -> asyncio.Lock:
        """Return the persistent step lock; always acquire after the task lock."""
        lock = self._step_locks.get(step_id)
        if lock is None:
            lock = asyncio.Lock()
            self._step_locks[step_id] = lock
        return lock

    def _next_task_cursor(self, task_id: UUID) -> int:
        """Allocate the next per-task display cursor while under the boundary guard."""
        cursor = self._task_cursors.get(task_id, 0) + 1
        self._task_cursors[task_id] = cursor
        return cursor

    def _current_data_revision(self, task_id: UUID) -> int:
        """Return the task's committed display data revision under the boundary guard."""
        return self._task_data_revisions.get(task_id, 0)

    def _bump_data_revision(self, task_id: UUID) -> int:
        """Advance the task's display data revision after a committed finding batch."""
        revision = self._current_data_revision(task_id) + 1
        self._task_data_revisions[task_id] = revision
        return revision

    def _task_status_event(
        self,
        task_id: UUID,
        status: TaskStatus,
        allowed_actions: list[str],
    ) -> TaskStatusEvent:
        """Build a cursor-bearing task status delta under the boundary guard."""
        return TaskStatusEvent(
            event="task-status",
            task_id=task_id,
            cursor=self._next_task_cursor(task_id),
            timestamp=datetime.now(UTC),
            current_data_revision=self._current_data_revision(task_id),
            status=status,
            allowed_actions=allowed_actions,
            can_export=status in TERMINAL_EXPORT_STATUSES,
        )

    def _step_status_event(
        self,
        task_id: UUID,
        step_id: UUID,
        tool_name: ToolName,
        status: TaskStatus,
        allowed_actions: list[str],
    ) -> StepStatusEvent:
        """Build a cursor-bearing step status delta under the boundary guard."""
        return StepStatusEvent(
            event="step-status",
            task_id=task_id,
            cursor=self._next_task_cursor(task_id),
            timestamp=datetime.now(UTC),
            current_data_revision=self._current_data_revision(task_id),
            step_id=step_id,
            tool_name=tool_name,
            status=status,
            allowed_actions=allowed_actions,
        )

    def active_task_ids(self) -> tuple[UUID, ...]:
        """Return task IDs whose runner-owned finalization task is still live."""
        return tuple(
            task_id
            for task_id, runtime in self._tasks.items()
            if runtime.run_task is not None and not runtime.run_task.done()
        )

    def task_publication_error(self, task_id: UUID) -> str | None:
        """Return an unresolved publication error for ``task_id``, if any."""
        return self._task_publication_error(task_id)

    def _log(
        self,
        event: str,
        *,
        task_id: UUID | str | None,
        step_id: UUID | str | None = None,
        **extra: object,
    ) -> None:
        logger.info(
            "%s task_id=%s step_id=%s",
            event,
            task_id,
            step_id,
            extra={
                "event": event,
                "task_id": None if task_id is None else str(task_id),
                "step_id": None if step_id is None else str(step_id),
                **extra,
            },
        )

    @staticmethod
    def _result(
        task_id: UUID,
        outcome: RunnerOutcome,
        task_status: TaskStatus | None,
        *,
        step_id: UUID | None = None,
        step_status: TaskStatus | None = None,
        detail: str | None = None,
    ) -> RunnerOperationResult:
        return RunnerOperationResult(
            task_id=task_id,
            outcome=outcome,
            task_status=task_status,
            step_id=step_id,
            step_status=step_status,
            detail=detail,
        )

    # ------------------------------------------------------------------
    # Public operations
    # ------------------------------------------------------------------
    async def start_task(self, task_id: UUID) -> RunnerOperationResult:
        """Alias for :meth:`launch_task`."""
        return await self.launch_task(task_id)

    async def launch_task(self, task_id: UUID) -> RunnerOperationResult:
        """Start a Pending task, creating canonical steps when none exist."""
        async with self.task_lock(task_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            if record.status is not TaskStatus.PENDING:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    record.status,
                    detail="launch requires a Pending task",
                )
            if not record.steps:
                try:
                    await self._ensure_steps(record)
                except (ValueError, InvalidTaskOperationError) as exc:
                    outcome = await self._commit_task_only_locked(
                        task_id,
                        TaskStatus.FAILED,
                        error_message=str(exc),
                        allow_pending_bridge=True,
                    )
                    return self._result(
                        task_id,
                        RunnerOutcome.INVALID_STATE,
                        outcome.task_status,
                        detail=str(exc),
                    )
                record = await self._load_task(task_id)
                if record is None:
                    return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            try:
                runtime = self._ensure_task_runtime(record)
            except ValueError as exc:
                outcome = await self._commit_task_only_locked(
                    task_id,
                    TaskStatus.FAILED,
                    error_message=str(exc),
                    allow_pending_bridge=True,
                )
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    outcome.task_status,
                    detail=str(exc),
                )
            runtime.stop_requested = False
            runtime.resume_event.set()
            runtime.gate_event.set()
            try:
                outcome = await self._commit_task_only_locked(
                    task_id, TaskStatus.RUNNING
                )
            except Exception:
                if runtime.publication_error is not None:
                    with suppress(Exception):
                        await self._commit_task_only_locked(
                            task_id,
                            TaskStatus.FAILED,
                            error_message=runtime.publication_error,
                            allow_pending_bridge=True,
                        )
                raise
            if outcome.task_status is not TaskStatus.RUNNING:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    outcome.task_status,
                    detail="task could not enter Running",
                )
            runtime.run_task = asyncio.create_task(
                self._run_scheduler(task_id), name=f"task-runner-{task_id}"
            )
            self._log("runner.task_launched", task_id=task_id)
            return self._result(task_id, RunnerOutcome.OK, TaskStatus.RUNNING)

    async def pause_task(self, task_id: UUID) -> RunnerOperationResult:
        """Pause every active child step and persist the task Paused boundary."""
        async with self.task_lock(task_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            if record.status is TaskStatus.PAUSED:
                return self._result(task_id, RunnerOutcome.OK, TaskStatus.PAUSED)
            if record.status is TaskStatus.PAUSING:
                return self._result(task_id, RunnerOutcome.OK, TaskStatus.PAUSING)
            if record.status is not TaskStatus.RUNNING:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    record.status,
                    detail="pause requires a Running task",
                )
            runtime = self._tasks.get(task_id)
            if runtime is not None:
                runtime.resume_event.clear()
                runtime.gate_event.set()
            pausing = await self._commit_task_only_locked(
                task_id, TaskStatus.PAUSING
            )
            if pausing.task_status is not TaskStatus.PAUSING:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    pausing.task_status,
                    detail="task could not enter Pausing",
                )
            failure: str | None = None
            for step in record.steps:
                if step.status not in _ACTIVE_STEP_STATUSES:
                    continue
                async with self.step_lock(step.step_id):
                    step_runtime = self._ensure_step_runtime(step, record)
                    result = await self._pause_step_locked(
                        step_runtime, step, task_level=True
                    )
                if result.outcome is not RunnerOutcome.OK:
                    failure = result.detail or "step pause failed"
            fresh = await self._load_task(task_id)
            if fresh is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            statuses = tuple(step.status for step in fresh.steps)
            if statuses and all(
                status is TaskStatus.COMPLETED for status in statuses
            ):
                target = TaskStatus.COMPLETED
            elif failure is not None:
                target = TaskStatus.FAILED
            else:
                target = TaskStatus.PAUSED
            outcome = await self._commit_task_only_locked(
                task_id,
                target,
                error_message=failure,
                allow_paused_bridge=True,
            )
            if runtime is not None:
                runtime.resume_event.clear()
                runtime.gate_event.set()
            self._log(
                "runner.task_pause_finished",
                task_id=task_id,
                target_status=target.value,
            )
            if outcome.task_status is TaskStatus.FAILED:
                return self._result(
                    task_id,
                    RunnerOutcome.RECOVERY_REQUIRED,
                    outcome.task_status,
                    detail=failure,
                )
            return self._result(task_id, RunnerOutcome.OK, outcome.task_status)

    async def stop_task(self, task_id: UUID) -> RunnerOperationResult:
        """Stop active children, drain readers/findings, then publish terminal."""
        async with self.task_lock(task_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            if record.status is TaskStatus.STOPPED:
                publication_error = self._task_publication_error(task_id)
                if publication_error is not None:
                    return self._result(
                        task_id,
                        RunnerOutcome.STOP_INCOMPLETE,
                        TaskStatus.STOPPED,
                        detail=publication_error,
                    )
                return self._result(task_id, RunnerOutcome.OK, TaskStatus.STOPPED)
            if record.status is TaskStatus.COMPLETED:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    record.status,
                    detail="Completed tasks cannot be stopped",
                )
            if record.status is TaskStatus.FAILED:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    record.status,
                    detail="Failed tasks cannot be stopped",
                )
            if record.status is TaskStatus.PENDING:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    record.status,
                    detail="Pending tasks cannot be stopped",
                )
            runtime = self._tasks.get(task_id)
            if runtime is None:
                runtime = self._rebuild_task_runtime(record)
            runtime.stop_requested = True
            runtime.resume_event.set()
            runtime.gate_event.set()
            failures: list[str] = []
            for step in record.steps:
                if step.status in {
                    TaskStatus.COMPLETED,
                    TaskStatus.FAILED,
                    TaskStatus.STOPPED,
                    TaskStatus.PENDING,
                }:
                    continue
                async with self.step_lock(step.step_id):
                    step_runtime = self._ensure_step_runtime(step, record)
                    try:
                        result = await self._stop_step_locked(
                            step_runtime, step, task_level=True
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        detail_text = (
                            self._task_publication_error(task_id)
                            or f"{step.tool_name.value} stop failed: {exc}"
                        )
                        with suppress(Exception):
                            await self._stop_owned_group(step_runtime)
                        with suppress(Exception):
                            await self._drain_reader_bounded(step_runtime)
                        with suppress(Exception):
                            await self._wait_process_bounded(step_runtime)
                        self._log(
                            "runner.stop_step_failed",
                            task_id=task_id,
                            step_id=step.step_id,
                            finding_count=0,
                            error=detail_text,
                        )
                        failures.append(detail_text)
                        continue
                if result.outcome is not RunnerOutcome.OK:
                    failures.append(
                        result.detail
                        or f"{step.tool_name.value} stop did not complete"
                    )
            unresolved_error = self._task_publication_error(task_id)
            if unresolved_error is not None and not any(
                unresolved_error in failure for failure in failures
            ):
                failures.append(unresolved_error)
            fresh = await self._load_task(task_id)
            if fresh is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            statuses = tuple(step.status for step in fresh.steps)
            if statuses and all(
                status is TaskStatus.COMPLETED for status in statuses
            ):
                target = TaskStatus.COMPLETED
            elif failures:
                target = TaskStatus.FAILED
            else:
                target = TaskStatus.STOPPED
            detail = "; ".join(failures) if failures else None
            try:
                outcome = await self._commit_task_only_locked(
                    task_id,
                    target,
                    error_message=detail,
                    allow_paused_bridge=True,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                publication_error = (
                    self._task_publication_error(task_id)
                    or f"task stop publication failed: {exc}"
                )
                if not any(
                    publication_error in failure for failure in failures
                ):
                    failures.append(publication_error)
                detail = "; ".join(failures)
                persisted = await self._load_task(task_id)
                persisted_status = (
                    persisted.status if persisted is not None else None
                )
                if persisted_status in {
                    TaskStatus.FAILED,
                    TaskStatus.STOPPED,
                }:
                    with suppress(Exception):
                        await self._commit_task_only_locked(
                            task_id,
                            persisted_status,
                            task_fields={"error_message": detail},
                        )
                outcome = _StatusCommit(
                    None, False, persisted_status, False
                )
            self._log(
                "runner.task_stop_finished",
                task_id=task_id,
                target_status=(outcome.task_status or target).value,
                failure_count=len(failures),
            )
        await self._await_run_task(task_id)
        if failures:
            return self._result(
                task_id,
                RunnerOutcome.STOP_INCOMPLETE,
                outcome.task_status,
                detail=detail,
            )
        return self._result(task_id, RunnerOutcome.OK, outcome.task_status)

    async def resume_task(self, task_id: UUID) -> RunnerOperationResult:
        """Resume a Paused warm task or continue a Stopped task from checkpoints."""
        async with self.task_lock(task_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            if record.status not in {TaskStatus.PAUSED, TaskStatus.STOPPED}:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    record.status,
                    detail="resume requires a Paused or Stopped task",
                )
            runtime = self._tasks.get(task_id)
            live_scheduler = (
                runtime is not None
                and runtime.run_task is not None
                and not runtime.run_task.done()
            )
            if not live_scheduler:
                runtime = self._rebuild_task_runtime(record)
                for step in record.steps:
                    if step.status is TaskStatus.COMPLETED:
                        continue
                    step_runtime = self._ensure_step_runtime(step, record)
                    step_runtime.stop_requested = False
                    self._refresh_runtime_from_checkpoint(step_runtime, step)
                self._reset_terminal_publication_state_for_resume(
                    task_id, runtime
                )
                runtime.stop_requested = False
                runtime.resume_event.set()
                runtime.gate_event.set()
                outcome = await self._commit_task_only_locked(
                    task_id, TaskStatus.RUNNING
                )
                if outcome.task_status is not TaskStatus.RUNNING:
                    return self._result(
                        task_id,
                        RunnerOutcome.INVALID_STATE,
                        outcome.task_status,
                        detail="task could not re-enter Running",
                    )
                runtime.run_task = asyncio.create_task(
                    self._run_scheduler(task_id), name=f"task-runner-{task_id}"
                )
                self._log("runner.task_resumed", task_id=task_id)
                return self._result(
                    task_id, RunnerOutcome.OK, TaskStatus.RUNNING
                )
            assert runtime is not None
            self._reset_terminal_publication_state_for_resume(
                task_id, runtime
            )
            runtime.stop_requested = False
            runtime.resume_event.set()
            runtime.gate_event.set()
            outcome = await self._commit_task_only_locked(
                task_id, TaskStatus.RUNNING
            )
            if outcome.task_status is not TaskStatus.RUNNING:
                return self._result(
                    task_id,
                    RunnerOutcome.INVALID_STATE,
                    outcome.task_status,
                    detail="task could not re-enter Running",
                )
            failure: str | None = None
            for step in record.steps:
                if step.status not in {TaskStatus.PAUSED, TaskStatus.STOPPED}:
                    continue
                async with self.step_lock(step.step_id):
                    step_runtime = self._ensure_step_runtime(step, record)
                    result = await self._resume_step_locked(
                        step_runtime, step, task_level=True
                    )
                if result.outcome is not RunnerOutcome.OK:
                    failure = result.detail or "step resume failed"
            if failure is not None:
                await self._commit_task_only_locked(
                    task_id,
                    TaskStatus.FAILED,
                    error_message=failure,
                    allow_paused_bridge=False,
                )
                return self._result(
                    task_id,
                    RunnerOutcome.RECOVERY_REQUIRED,
                    TaskStatus.FAILED,
                    detail=failure,
                )
            self._log("runner.task_resumed", task_id=task_id)
            return self._result(task_id, RunnerOutcome.OK, TaskStatus.RUNNING)

    async def pause_step(
        self, task_id: UUID, step_id: UUID
    ) -> RunnerOperationResult:
        """Pause one Running/Pausing step and preserve its warm process."""
        async with self.task_lock(task_id), self.step_lock(step_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            step = self._find_step(record, step_id)
            if step is None:
                return self._result(
                    task_id,
                    RunnerOutcome.NOT_FOUND,
                    record.status,
                    step_id=step_id,
                )
            runtime = self._ensure_step_runtime(step, record)
            result = await self._pause_step_locked(
                runtime, step, task_level=False
            )
            return result

    async def stop_step(
        self, task_id: UUID, step_id: UUID
    ) -> RunnerOperationResult:
        """Stop one step, drain its reader/findings, then roll up the task."""
        async with self.task_lock(task_id), self.step_lock(step_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            step = self._find_step(record, step_id)
            if step is None:
                return self._result(
                    task_id,
                    RunnerOutcome.NOT_FOUND,
                    record.status,
                    step_id=step_id,
                )
            runtime = self._ensure_step_runtime(step, record)
            result = await self._stop_step_locked(
                runtime, step, task_level=False
            )
            return result

    async def resume_step(
        self, task_id: UUID, step_id: UUID
    ) -> RunnerOperationResult:
        """Warm-resume or checkpoint-recover one Paused/Stopped step."""
        async with self.task_lock(task_id), self.step_lock(step_id):
            record = await self._load_task(task_id)
            if record is None:
                return self._result(task_id, RunnerOutcome.NOT_FOUND, None)
            step = self._find_step(record, step_id)
            if step is None:
                return self._result(
                    task_id,
                    RunnerOutcome.NOT_FOUND,
                    record.status,
                    step_id=step_id,
                )
            runtime = self._ensure_step_runtime(step, record)
            result = await self._resume_step_locked(
                runtime, step, task_level=False
            )
            if result.outcome is RunnerOutcome.OK:
                self._ensure_scheduler_locked(task_id, record)
            return result

    async def restart_task(self, task_id: UUID) -> UUID:
        """Create a fresh Pending task from the original frozen configuration."""
        async with self.task_lock(task_id):
            record = await self._load_task(task_id)
            if record is None:
                raise TaskNotFoundError(f"task {task_id} does not exist")
            if record.status not in {
                TaskStatus.COMPLETED,
                TaskStatus.FAILED,
                TaskStatus.STOPPED,
                TaskStatus.PENDING,
            }:
                raise InvalidTaskOperationError(
                    f"task {task_id} is {record.status.value}; restart requires a "
                    "terminal or halted task"
                )
            config = ToolExecutionConfig.model_validate(record.resolved_config)
            new_task = ScanTask(
                project_id=record.project_id,
                template_id=record.template_id,
                name=record.name,
                targets=list(record.targets),
                execution_mode=record.execution_mode,
                chain_discovered_assets=record.chain_discovered_assets,
                resolved_config=copy.deepcopy(record.resolved_config),
                status=TaskStatus.PENDING,
            )
            async with self._session_factory() as session, session.begin():
                session.add(new_task)
                await session.flush()
                step_order = 0
                for tool in _TOOL_ORDER:
                    if not config.for_tool(tool).enabled:
                        continue
                    session.add(
                        TaskStep(
                            task_id=new_task.id,
                            tool_name=tool,
                            step_order=step_order,
                            input_targets=list(record.targets),
                            status=TaskStatus.PENDING,
                            checkpoint_data={},
                        )
                    )
                    step_order += 1
                if step_order == 0:
                    raise InvalidTaskOperationError(
                        "restart configuration has no enabled tools"
                    )
            self._log(
                "runner.task_restarted",
                task_id=task_id,
                new_task_id=new_task.id,
            )
            return new_task.id

    async def reconcile_orphaned_tasks(self) -> tuple[UUID, ...]:
        """Reconcile Running/Pausing rows to Paused without signalling stale IDs."""
        now = datetime.now(UTC)
        async with self._session_factory() as session, session.begin():
            task_ids = tuple(
                (
                    await session.execute(
                        select(ScanTask.id)
                        .where(
                            ScanTask.status.in_(
                                [TaskStatus.RUNNING, TaskStatus.PAUSING]
                            )
                        )
                        .order_by(ScanTask.id)
                        .with_for_update()
                    )
                )
                .scalars()
                .all()
            )
            if not task_ids:
                return ()
            affected_steps = tuple(
                (
                    await session.execute(
                        select(
                            TaskStep.id,
                            TaskStep.task_id,
                            TaskStep.tool_name,
                        ).where(
                            TaskStep.task_id.in_(task_ids),
                            TaskStep.status.in_(
                                [TaskStatus.RUNNING, TaskStatus.PAUSING]
                            ),
                        )
                    )
                ).all()
            )
            await session.execute(
                update(ScanTask)
                .where(ScanTask.id.in_(task_ids))
                .values(status=TaskStatus.PAUSED, paused_at=now)
            )
            await session.execute(
                update(TaskStep)
                .where(
                    TaskStep.task_id.in_(task_ids),
                    TaskStep.status.in_(
                        [TaskStatus.RUNNING, TaskStatus.PAUSING]
                    ),
                )
                .values(status=TaskStatus.PAUSED, pid=None, pgid=None)
            )
            await session.execute(
                update(TaskStep)
                .where(
                    TaskStep.task_id.in_(task_ids),
                    TaskStep.status == TaskStatus.PAUSED,
                )
                .values(pid=None, pgid=None)
            )
        snapshots = {}
        for orphan_id in task_ids:
            snapshot = await self._load_task(orphan_id)
            if snapshot is not None:
                snapshots[orphan_id] = snapshot
        for orphan_id, snapshot in snapshots.items():
            await self._publish_task_status_event(
                orphan_id,
                snapshot.status,
                tuple(step.status for step in snapshot.steps),
            )
        for step_id, step_task_id, tool_name in affected_steps:
            async with self._commit_boundary.guard(step_task_id):
                await self._sink.step_status_committed(
                    self._step_status_event(
                        step_task_id,
                        step_id,
                        tool_name,
                        TaskStatus.PAUSED,
                        self._step_allowed_actions(TaskStatus.PAUSED),
                    )
                )
        self._log(
            "runner.orphans_reconciled",
            task_id=None,
            reconciled_count=len(task_ids),
        )
        return task_ids

    async def stop_all(self) -> tuple[RunnerOperationResult, ...]:
        """Stop every active task, retry retained groups, and await finalization."""
        results: list[RunnerOperationResult] = []
        for task_id in self.active_task_ids():
            try:
                results.append(await self.stop_task(task_id))
            except Exception:
                logger.exception(
                    "runner stop_all task failure",
                    extra={
                        "event": "runner.stop_all_task_failed",
                        "task_id": str(task_id),
                        "step_id": None,
                    },
                )
        for step_id in self._manager.registered_step_ids():
            try:
                outcome = await self._manager.stop_step(step_id)
            except Exception:
                logger.exception(
                    "runner stop_all retained teardown failure",
                    extra={
                        "event": "runner.stop_all_retry_failed",
                        "task_id": None,
                        "step_id": str(step_id),
                    },
                )
                continue
            if outcome.clean_stop:
                await self._manager.unregister_process(step_id)
        await self.wait_all()
        return tuple(results)

    def _task_publication_error(self, task_id: UUID) -> str | None:
        runtime = self._tasks.get(task_id)
        if runtime is not None and runtime.publication_error is not None:
            return runtime.publication_error
        stored = self._task_publication_errors.get(task_id)
        if stored is not None:
            return stored
        for step_runtime in self._step_runtimes.values():
            if (
                step_runtime.task_id == task_id
                and step_runtime.publication_error is not None
            ):
                return step_runtime.publication_error
        return None

    def _unresolved_publication_errors(self) -> list[str]:
        task_ids = list(self._tasks)
        for step_runtime in self._step_runtimes.values():
            if step_runtime.task_id not in task_ids:
                task_ids.append(step_runtime.task_id)
        for task_id in self._task_publication_errors:
            if task_id not in task_ids:
                task_ids.append(task_id)
        errors: list[str] = []
        for task_id in task_ids:
            error = self._task_publication_error(task_id)
            if error is not None and error not in errors:
                errors.append(error)
        return errors

    def _record_task_publication_error(
        self,
        task_id: UUID,
        message: str,
        *,
        step_id: UUID | None = None,
    ) -> None:
        runtime = self._tasks.get(task_id)
        if runtime is not None and runtime.publication_error is None:
            runtime.publication_error = message
        if task_id not in self._task_publication_errors:
            self._task_publication_errors[task_id] = message
        if step_id is not None:
            step_runtime = self._step_runtimes.get(step_id)
            if (
                step_runtime is not None
                and step_runtime.publication_error is None
            ):
                step_runtime.publication_error = message
            return
        for step_runtime in self._step_runtimes.values():
            if (
                step_runtime.task_id == task_id
                and step_runtime.publication_error is None
            ):
                step_runtime.publication_error = message

    async def wait_task(
        self, task_id: UUID, *, timeout_seconds: float | None = None
    ) -> None:
        """Wait for the runner-owned finalization task for ``task_id``."""
        runtime = self._tasks.get(task_id)
        if runtime is not None and runtime.run_task is not None:
            if timeout_seconds is None:
                await asyncio.shield(runtime.run_task)
            else:
                await asyncio.wait_for(
                    asyncio.shield(runtime.run_task), timeout=timeout_seconds
                )
        publication_error = self._task_publication_error(task_id)
        if publication_error is not None:
            raise TaskRunnerError(publication_error)

    async def wait_all(self, *, timeout_seconds: float | None = None) -> None:
        """Wait for every runner-owned finalization task."""
        run_tasks = [
            runtime.run_task
            for runtime in self._tasks.values()
            if runtime.run_task is not None and not runtime.run_task.done()
        ]
        if run_tasks:
            gather = asyncio.gather(*run_tasks, return_exceptions=True)
            if timeout_seconds is None:
                await asyncio.shield(gather)
            else:
                with suppress(TimeoutError):
                    await asyncio.wait_for(
                        asyncio.shield(gather), timeout=timeout_seconds
                    )
        unresolved = self._unresolved_publication_errors()
        if unresolved:
            raise TaskRunnerError(unresolved[0])

    async def _await_run_task(self, task_id: UUID) -> None:
        runtime = self._tasks.get(task_id)
        if runtime is None or runtime.run_task is None:
            return
        with suppress(TimeoutError):
            await asyncio.wait_for(
                asyncio.shield(runtime.run_task),
                timeout=self._reader_drain_seconds * 2.0,
            )

    # ------------------------------------------------------------------
    # Record loading and runtime construction
    # ------------------------------------------------------------------
    async def _load_task(self, task_id: UUID) -> _TaskRecord | None:
        async with self._session_factory() as session:
            task = await session.get(ScanTask, task_id)
            if task is None:
                return None
            steps = tuple(
                (
                    await session.execute(
                        select(TaskStep)
                        .where(TaskStep.task_id == task_id)
                        .order_by(TaskStep.step_order, TaskStep.id)
                    )
                )
                .scalars()
                .all()
            )
            return _TaskRecord(
                task_id=task.id,
                project_id=task.project_id,
                template_id=task.template_id,
                name=task.name,
                targets=list(task.targets),
                execution_mode=task.execution_mode,
                chain_discovered_assets=task.chain_discovered_assets,
                resolved_config=copy.deepcopy(task.resolved_config),
                status=task.status,
                error_message=task.error_message,
                steps=tuple(self._step_record(step) for step in steps),
            )

    @staticmethod
    def _step_record(step: TaskStep) -> _StepRecord:
        return _StepRecord(
            step_id=step.id,
            task_id=step.task_id,
            tool_name=step.tool_name,
            step_order=step.step_order,
            input_targets=list(step.input_targets),
            status=step.status,
            pid=step.pid,
            pgid=step.pgid,
            checkpoint_data=copy.deepcopy(step.checkpoint_data or {}),
            error_message=step.error_message,
        )

    @staticmethod
    def _find_step(record: _TaskRecord, step_id: UUID) -> _StepRecord | None:
        for step in record.steps:
            if step.step_id == step_id:
                return step
        return None

    async def _load_step(self, step_id: UUID) -> _StepRecord | None:
        async with self._session_factory() as session:
            step = await session.get(TaskStep, step_id)
            if step is None:
                return None
            return self._step_record(step)

    def _ensure_task_runtime(self, record: _TaskRecord) -> _TaskRuntime:
        runtime = self._tasks.get(record.task_id)
        if runtime is None:
            runtime = self._rebuild_task_runtime(record)
        return runtime

    def _rebuild_task_runtime(self, record: _TaskRecord) -> _TaskRuntime:
        runtime = _TaskRuntime(
            task_id=record.task_id,
            project_id=record.project_id,
            execution_mode=record.execution_mode,
            chain_discovered_assets=record.chain_discovered_assets,
            targets=list(record.targets),
            resolved_config=ToolExecutionConfig.model_validate(
                record.resolved_config
            ),
        )
        runtime.resume_event.set()
        runtime.gate_event.set()
        self._tasks[record.task_id] = runtime
        for step in record.steps:
            self._ensure_step_runtime(step, record)
        return runtime

    def _ensure_step_runtime(
        self, step: _StepRecord, record: _TaskRecord
    ) -> _StepRuntime:
        runtime = self._step_runtimes.get(step.step_id)
        if runtime is None:
            runtime = self._make_step_runtime(step)
            self._step_runtimes[step.step_id] = runtime
        else:
            runtime.status = step.status
            runtime.input_targets = list(step.input_targets)
        return runtime

    @staticmethod
    def _make_step_runtime(step: _StepRecord) -> _StepRuntime:
        data = copy.deepcopy(step.checkpoint_data or {})
        completed = [
            value
            for value in data.get("completed_targets", [])
            if isinstance(value, str)
        ]
        raw_remaining = data.get("remaining_targets")
        if isinstance(raw_remaining, list):
            remaining = [value for value in raw_remaining if isinstance(value, str)]
        else:
            remaining = [
                target for target in step.input_targets if target not in completed
            ]
        lines_processed = data.get("lines_processed", 0)
        tool_resume_path = data.get("tool_resume_path")
        extra = {
            key: value
            for key, value in data.items()
            if key
            not in {
                "completed_targets",
                "remaining_targets",
                "lines_processed",
                "tool_resume_path",
                "operator_intent",
            }
        }
        runtime = _StepRuntime(
            step_id=step.step_id,
            task_id=step.task_id,
            tool_name=step.tool_name,
            step_order=step.step_order,
            status=step.status,
            input_targets=list(step.input_targets),
            completed_targets=completed,
            remaining_targets=_dedupe(remaining),
            lines_processed=(
                lines_processed if isinstance(lines_processed, int) else 0
            ),
            tool_resume_path=(
                tool_resume_path if isinstance(tool_resume_path, str) else None
            ),
            checkpoint_extra=extra,
        )
        runtime.resume_event.set()
        return runtime

    def _reset_terminal_publication_state_for_resume(
        self, task_id: UUID, runtime: _TaskRuntime | None
    ) -> None:
        stored_terminal = self._task_terminal_publication_errors.pop(
            task_id, None
        )
        runtime_terminal = (
            runtime.terminal_publication_error
            if runtime is not None
            else None
        )
        terminal_error = runtime_terminal or stored_terminal
        if runtime is not None:
            if (
                terminal_error is not None
                and runtime.publication_error == terminal_error
            ):
                runtime.publication_error = None
            runtime.terminal_publication_error = None
            runtime.terminal_published = False
        self._terminal_published_tasks.discard(task_id)
        if (
            terminal_error is not None
            and self._task_publication_errors.get(task_id) == terminal_error
        ):
            self._task_publication_errors.pop(task_id, None)
        for step_runtime in self._step_runtimes.values():
            if step_runtime.task_id != task_id:
                continue
            step_terminal = step_runtime.terminal_publication_error
            error_to_clear = step_terminal or terminal_error
            if step_terminal is not None:
                step_runtime.terminal_publication_error = None
            if (
                error_to_clear is not None
                and step_runtime.publication_error == error_to_clear
            ):
                step_runtime.publication_error = None
            if (
                error_to_clear is not None
                and self._task_publication_errors.get(task_id)
                == error_to_clear
            ):
                self._task_publication_errors.pop(task_id, None)

    @staticmethod
    def _refresh_runtime_from_checkpoint(
        runtime: _StepRuntime, step: _StepRecord
    ) -> None:
        refreshed = TaskRunner._make_step_runtime(step)
        runtime.status = step.status
        runtime.input_targets = refreshed.input_targets
        runtime.completed_targets = refreshed.completed_targets
        runtime.remaining_targets = refreshed.remaining_targets
        runtime.lines_processed = refreshed.lines_processed
        runtime.tool_resume_path = refreshed.tool_resume_path
        runtime.checkpoint_extra = refreshed.checkpoint_extra
        runtime.proc = None
        runtime.pgid = None
        runtime.reader_task = None
        runtime.stderr_task = None
        runtime.reader_error = None
        runtime.exit_code = None
        runtime.started_once = False
        runtime.chunk_interrupted = False
        runtime.stop_requested = False
        runtime.stop_intent_persisted = False

    async def _ensure_steps(self, record: _TaskRecord) -> None:
        config = ToolExecutionConfig.model_validate(record.resolved_config)
        enabled = [tool for tool in _TOOL_ORDER if config.for_tool(tool).enabled]
        if not enabled:
            raise InvalidTaskOperationError("configuration has no enabled tools")
        async with self._session_factory() as session, session.begin():
            existing = (
                await session.execute(
                    select(TaskStep.id).where(
                        TaskStep.task_id == record.task_id
                    )
                )
            ).first()
            if existing is not None:
                return
            for order, tool in enumerate(enabled):
                session.add(
                    TaskStep(
                        task_id=record.task_id,
                        tool_name=tool,
                        step_order=order,
                        input_targets=list(record.targets),
                        status=TaskStatus.PENDING,
                        checkpoint_data={},
                    )
                )

    # ------------------------------------------------------------------
    # Runner gates and scheduler
    # ------------------------------------------------------------------
    @staticmethod
    def _notify_gates(runtime: _TaskRuntime) -> None:
        runtime.gate_event.set()

    async def _wait_task_runnable(self, runtime: _TaskRuntime) -> bool:
        while True:
            if runtime.stop_requested:
                return False
            if runtime.resume_event.is_set():
                return True
            runtime.gate_event.clear()
            if runtime.stop_requested or runtime.resume_event.is_set():
                continue
            await runtime.gate_event.wait()

    async def _wait_step_runnable(
        self, runtime: _TaskRuntime, step_runtime: _StepRuntime
    ) -> bool:
        while True:
            if runtime.stop_requested or step_runtime.stop_requested:
                return False
            if step_runtime.status in {
                TaskStatus.COMPLETED,
                TaskStatus.FAILED,
            }:
                return False
            if (
                runtime.resume_event.is_set()
                and step_runtime.resume_event.is_set()
            ):
                return True
            runtime.gate_event.clear()
            if (
                runtime.stop_requested
                or step_runtime.stop_requested
                or (
                    runtime.resume_event.is_set()
                    and step_runtime.resume_event.is_set()
                )
            ):
                continue
            await runtime.gate_event.wait()

    async def _run_scheduler(self, task_id: UUID) -> None:
        runtime = self._tasks.get(task_id)
        if runtime is None:
            return
        try:
            if runtime.execution_mode is ExecutionMode.PARALLEL:
                await self._run_parallel(runtime)
            else:
                await self._run_sequential(runtime)
            await self._finalize_task(task_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception(
                "task runner scheduler failed",
                extra={
                    "event": "runner.scheduler_failed",
                    "task_id": str(task_id),
                    "step_id": None,
                },
            )
            await self._fail_task(task_id, f"runner scheduler error: {exc}")

    async def _run_sequential(self, runtime: _TaskRuntime) -> None:
        record = await self._load_task(runtime.task_id)
        if record is None:
            return
        for step in record.steps:
            step_runtime = self._ensure_step_runtime(step, record)
            if step_runtime.status is TaskStatus.COMPLETED:
                continue
            if not await self._wait_task_runnable(runtime):
                return
            while True:
                step_task = self._ensure_step_task(runtime, step_runtime)
                await step_task
                if runtime.stop_requested:
                    return
                if step_runtime.status is TaskStatus.PAUSED:
                    if not await self._wait_step_runnable(
                        runtime, step_runtime
                    ):
                        return
                    continue
                break
            if step_runtime.status in {TaskStatus.FAILED, TaskStatus.STOPPED}:
                return
            if not await self._wait_task_runnable(runtime):
                return

    async def _run_parallel(self, runtime: _TaskRuntime) -> None:
        record = await self._load_task(runtime.task_id)
        if record is None:
            return
        semaphore = asyncio.Semaphore(self._max_parallel_steps)
        tasks: list[asyncio.Task[None]] = []
        for step in record.steps:
            step_runtime = self._ensure_step_runtime(step, record)
            if step_runtime.status is TaskStatus.COMPLETED:
                continue
            task = self._ensure_step_task(
                runtime, step_runtime, semaphore=semaphore
            )
            tasks.append(task)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _ensure_step_task(
        self,
        task_runtime: _TaskRuntime,
        step_runtime: _StepRuntime,
        *,
        semaphore: asyncio.Semaphore | None = None,
    ) -> asyncio.Task[None]:
        if step_runtime.step_task is not None and not step_runtime.step_task.done():
            return step_runtime.step_task
        if semaphore is None:
            step_runtime.step_task = asyncio.create_task(
                self._run_step(task_runtime, step_runtime),
                name=f"task-step-{step_runtime.step_id}",
            )
        else:

            async def run_guarded() -> None:
                async with semaphore:
                    await self._run_step(task_runtime, step_runtime)

            step_runtime.step_task = asyncio.create_task(
                run_guarded(), name=f"task-step-{step_runtime.step_id}"
            )
        return step_runtime.step_task

    def _ensure_scheduler_locked(
        self, task_id: UUID, record: _TaskRecord
    ) -> None:
        runtime = self._tasks.get(task_id)
        if runtime is None:
            runtime = self._rebuild_task_runtime(record)
        if runtime.run_task is None or runtime.run_task.done():
            runtime.stop_requested = False
            runtime.resume_event.set()
            runtime.gate_event.set()
            runtime.run_task = asyncio.create_task(
                self._run_scheduler(task_id), name=f"task-runner-{task_id}"
            )

    # ------------------------------------------------------------------
    # Step execution
    # ------------------------------------------------------------------
    async def _run_step(
        self, task_runtime: _TaskRuntime, runtime: _StepRuntime
    ) -> None:
        try:
            async with self.task_lock(runtime.task_id), self.step_lock(runtime.step_id):
                record = await self._load_step(runtime.step_id)
                if record is None or record.status is TaskStatus.COMPLETED:
                    return
                runtime.status = record.status
                if runtime.status is TaskStatus.PENDING:
                    task_record = await self._load_task(runtime.task_id)
                    if task_record is None:
                        return
                    inputs = await self._resolve_step_inputs(runtime, task_record)
                    runtime.input_targets = inputs
                    runtime.completed_targets = []
                    runtime.remaining_targets = _dedupe(inputs)
                    runtime.lines_processed = 0
                    await self._persist_checkpoint(runtime, input_targets=inputs)
                else:
                    self._refresh_runtime_from_checkpoint(runtime, record)
            if runtime.scanner is None:
                runtime.scanner = self._scanner_resolver(runtime.tool_name)
            scanner = runtime.scanner
            while True:
                if not await self._wait_step_runnable(task_runtime, runtime):
                    return
                if not runtime.remaining_targets:
                    async with (
                        self.task_lock(runtime.task_id),
                        self.step_lock(runtime.step_id),
                    ):
                        if self._step_can_advance(task_runtime, runtime):
                            await self._complete_step_locked(runtime)
                            return
                    continue
                target = runtime.remaining_targets[0]
                if not await self._spawn_chunk(runtime, scanner, target):
                    if not (task_runtime.resume_event.is_set() and runtime.resume_event.is_set()):
                        continue
                    return
                chunk = await self._collect_chunk(runtime)
                async with (
                    self.task_lock(runtime.task_id),
                    self.step_lock(runtime.step_id),
                ):
                    if task_runtime.stop_requested or runtime.stop_requested:
                        return
                    resume_path = getattr(scanner, "tool_resume_path", None)
                    if isinstance(resume_path, str) and resume_path:
                        runtime.tool_resume_path = resume_path
                    if runtime.chunk_interrupted or not self._step_can_advance(
                        task_runtime, runtime
                    ):
                        await self._persist_checkpoint(runtime)
                        continue
                    if (
                        chunk.exit_code == 0
                        and not chunk.drain_failed
                        and not runtime.reader_error
                        and runtime.persistence_error is None
                        and runtime.publication_error is None
                    ):
                        self._mark_target_completed(runtime, target)
                        await self._persist_checkpoint(runtime)
                        if not runtime.remaining_targets:
                            await self._complete_step_locked(runtime)
                            return
                        continue
                    if chunk.drain_failed:
                        message = "final reader drain did not observe EOF before the bound"
                    elif runtime.reader_error:
                        message = runtime.reader_error
                    elif runtime.persistence_error:
                        message = runtime.persistence_error
                    elif runtime.publication_error:
                        message = runtime.publication_error
                    else:
                        stderr = " | ".join(runtime.stderr_tail)
                        message = f"{runtime.tool_name.value} exited with code {chunk.exit_code}"
                        if stderr:
                            message += f": {stderr}"
                    await self._fail_step_locked(runtime, message)
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception(
                "task step runner failed",
                extra={
                    "event": "runner.step_failed",
                    "task_id": str(runtime.task_id),
                    "step_id": str(runtime.step_id),
                },
            )
            async with self.task_lock(runtime.task_id), self.step_lock(runtime.step_id):
                current = await self._load_step(runtime.step_id)
                if current is None:
                    return
                if current.status in {
                    TaskStatus.COMPLETED,
                    TaskStatus.FAILED,
                    TaskStatus.STOPPED,
                }:
                    runtime.status = current.status
                    return
                if self._step_can_advance(task_runtime, runtime):
                    await self._fail_step_locked(runtime, f"runner step error: {exc}")

    @staticmethod
    def _step_can_advance(task: _TaskRuntime, step: _StepRuntime) -> bool:
        return (
            not task.stop_requested
            and not step.stop_requested
            and task.resume_event.is_set()
            and step.resume_event.is_set()
        )

    async def _spawn_chunk(
        self,
        runtime: _StepRuntime,
        scanner: BaseScanner,
        target: str,
    ) -> bool:
        task_record = None
        async with self.task_lock(runtime.task_id), self.step_lock(runtime.step_id):
            record = await self._load_step(runtime.step_id)
            task_record = await self._load_task(runtime.task_id)
            if record is None or task_record is None:
                return False
            runtime.status = record.status
            task_runtime = self._tasks.get(runtime.task_id)
            if task_runtime is None or not self._step_can_advance(task_runtime, runtime):
                return False
            if record.status in {
                TaskStatus.COMPLETED,
                TaskStatus.FAILED,
            }:
                return False
            config = task_record.resolved_config
            execution_config = ToolExecutionConfig.model_validate(config)
            normalized = scanner.normalize_targets([target])
            scanner.validate_options(execution_config)
            command = scanner.build_command(
                normalized, execution_config, target_file=None
            )
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=scanner.build_env(),
                limit=scanner.stream_limit,
                start_new_session=True,
            )
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                pgid = proc.pid
            if proc.stdout is None or proc.stderr is None:
                proc.kill()
                raise RuntimeError(
                    f"{runtime.tool_name.value} started without stdout/stderr pipes"
                )
            runtime.proc = proc
            runtime.pgid = pgid
            runtime.started_once = True
            runtime.chunk_interrupted = False
            runtime.reader_error = None
            runtime.exit_code = None
            runtime.stderr_tail.clear()
            runtime.reader_task = asyncio.create_task(
                self._read_stdout(runtime, scanner, proc),
                name=f"task-reader-{runtime.step_id}",
            )
            runtime.stderr_task = asyncio.create_task(
                self._drain_stderr(runtime, proc),
                name=f"task-stderr-{runtime.step_id}",
            )
            with suppress(ValueError):
                await self._manager.register_process(
                    runtime.step_id,
                    proc,
                    pgid,
                    reader_task=runtime.reader_task,
                )
            outcome = await self._commit_step_task_locked(
                runtime,
                TaskStatus.RUNNING,
                step_fields={
                    "pid": proc.pid,
                    "pgid": pgid,
                    "exit_code": None,
                    "error_message": None,
                },
            )
            if outcome.step_status is not None:
                runtime.status = outcome.step_status
            del task_record
            return True

    async def _read_stdout(
        self,
        runtime: _StepRuntime,
        scanner: BaseScanner,
        proc: asyncio.subprocess.Process,
    ) -> None:
        stdout = proc.stdout
        if stdout is None:
            return
        loop = asyncio.get_running_loop()
        next_flush = loop.time() + self._batch_interval
        read_task = asyncio.create_task(stdout.readline())
        try:
            while True:
                timeout = max(0.0, next_flush - loop.time())
                done, _ = await asyncio.wait({read_task}, timeout=timeout)
                if not done:
                    await self._save_step_progress(runtime)
                    next_flush = loop.time() + self._batch_interval
                    continue
                raw = read_task.result()
                if not raw:
                    break
                runtime.lines_processed += 1
                text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                try:
                    findings = scanner.parse_line(text, str(runtime.step_id))
                except Exception:
                    logger.exception(
                        "scanner parse_line failed",
                        extra={
                            "event": "runner.parse_line_failed",
                            "task_id": str(runtime.task_id),
                            "step_id": str(runtime.step_id),
                            "finding_count": 0,
                        },
                    )
                    findings = []
                if findings:
                    async with runtime.buffer_lock:
                        runtime.pending_findings.extend(findings)
                if loop.time() >= next_flush:
                    await self._save_step_progress(runtime)
                    next_flush = loop.time() + self._batch_interval
                read_task = asyncio.create_task(stdout.readline())
        except asyncio.CancelledError:
            raise
        except ValueError as exc:
            runtime.reader_error = (
                f"{runtime.tool_name.value} stdout exceeded its stream limit: {exc}"
            )
        except Exception as exc:
            runtime.reader_error = (
                f"{runtime.tool_name.value} stdout reader failed: {exc}"
            )
        finally:
            if not read_task.done():
                read_task.cancel()
                await asyncio.gather(read_task, return_exceptions=True)
            await self._save_step_progress(runtime)

    async def _drain_stderr(
        self,
        runtime: _StepRuntime,
        proc: asyncio.subprocess.Process,
    ) -> None:
        stderr = proc.stderr
        if stderr is None:
            return
        try:
            while True:
                raw = await stderr.readline()
                if not raw:
                    return
                runtime.stderr_tail.append(
                    raw.decode("utf-8", errors="replace").rstrip("\r\n")
                )
        except asyncio.CancelledError:
            raise
        except ValueError as exc:
            runtime.reader_error = (
                f"{runtime.tool_name.value} stderr exceeded its stream limit: {exc}"
            )
        except Exception as exc:
            if runtime.reader_error is None:
                runtime.reader_error = (
                    f"{runtime.tool_name.value} stderr reader failed: {exc}"
                )

    async def _collect_chunk(self, runtime: _StepRuntime) -> _ChunkResult:
        loop = asyncio.get_running_loop()
        reader = runtime.reader_task
        proc = runtime.proc
        drain_failed = False
        exit_deadline: float | None = None
        if reader is not None:
            while not reader.done():
                if proc is not None and proc.returncode is not None:
                    if exit_deadline is None:
                        exit_deadline = loop.time() + self._reader_drain_seconds
                    elif loop.time() >= exit_deadline:
                        drain_failed = True
                        reader.cancel()
                        with suppress(Exception):
                            await asyncio.wait_for(
                                asyncio.gather(
                                    reader, return_exceptions=True
                                ),
                                timeout=self._reader_drain_seconds,
                            )
                        if proc is not None:
                            self._close_pipes(proc)
                        break
                await asyncio.wait({reader}, timeout=_READER_POLL_SECONDS)
        if reader is not None and not reader.done():
            drain_failed = True
            reader.cancel()
            with suppress(Exception):
                await asyncio.wait_for(
                    asyncio.gather(reader, return_exceptions=True),
                    timeout=self._reader_drain_seconds,
                )
            if proc is not None:
                self._close_pipes(proc)
        if (
            reader is not None
            and reader.done()
            and runtime.reader_error is not None
            and proc is not None
            and proc.returncode is None
        ):
            await self._stop_owned_group(runtime)
        if proc is not None:
            if proc.returncode is None:
                await proc.wait()
            else:
                with suppress(TimeoutError):
                    await asyncio.wait_for(
                        proc.wait(), timeout=self._reader_drain_seconds
                    )
            runtime.exit_code = proc.returncode
            if proc.returncode is None:
                drain_failed = True
        stderr_task = runtime.stderr_task
        if stderr_task is not None and not stderr_task.done():
            with suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.shield(stderr_task),
                    timeout=self._reader_drain_seconds,
                )
            if not stderr_task.done():
                stderr_task.cancel()
                await asyncio.gather(stderr_task, return_exceptions=True)
        if proc is not None and runtime.exit_code == 0:
            await self._manager.unregister_process(runtime.step_id, proc)
        return _ChunkResult(
            exit_code=runtime.exit_code, drain_failed=drain_failed
        )

    @staticmethod
    def _close_pipes(proc: asyncio.subprocess.Process) -> None:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is None:
                continue
            with suppress(AssertionError, RuntimeError):
                pipe.feed_eof()
            transport = getattr(pipe, "_transport", None)
            if transport is not None:
                transport.close()

    async def _stop_owned_group(self, runtime: _StepRuntime) -> None:
        proc = runtime.proc
        active = self._manager.get_active_process(runtime.step_id)
        if active is None or active.proc is not proc:
            return
        try:
            outcome = await self._manager.stop_step(runtime.step_id)
        except Exception:
            logger.exception(
                "runner owned group teardown failed",
                extra={
                    "event": "runner.group_cleanup_failed",
                    "task_id": str(runtime.task_id),
                    "step_id": str(runtime.step_id),
                },
            )
            return
        if outcome.clean_stop:
            await self._manager.unregister_process(runtime.step_id, proc)

    @staticmethod
    def _mark_target_completed(runtime: _StepRuntime, target: str) -> None:
        if target not in runtime.completed_targets:
            runtime.completed_targets.append(target)
        with suppress(ValueError):
            runtime.remaining_targets.remove(target)

    # ------------------------------------------------------------------
    # Findings batching and publication
    # ------------------------------------------------------------------
    async def _flush_step(self, runtime: _StepRuntime) -> int:
        async with runtime.buffer_lock:
            batch = runtime.pending_findings
            runtime.pending_findings = []
        if not batch:
            return 0
        keys = list(dict.fromkeys(item.dedup_key for item in batch))
        committed: list[FindingRead] = []
        persisted = False
        try:
            async with self._commit_boundary.guard(runtime.task_id):
                async with self._session_factory() as session:
                    task = await session.get(ScanTask, runtime.task_id)
                    if task is None:
                        raise LookupError(
                            f"task {runtime.task_id} no longer exists; "
                            "finding batch detached"
                        )
                    project_id = task.project_id
                    await upsert_findings(
                        session,
                        runtime.task_id,
                        runtime.step_id,
                        project_id,
                        batch,
                    )
                    for start in range(0, len(keys), 500):
                        chunk = keys[start : start + 500]
                        rows = (
                            (
                                await session.execute(
                                    select(Finding)
                                    .where(
                                        Finding.task_id == runtime.task_id,
                                        Finding.dedup_key.in_(chunk),
                                    )
                                    .order_by(Finding.discovered_at, Finding.id)
                                )
                            )
                            .scalars()
                            .all()
                        )
                        committed.extend(
                            FindingRead.model_validate(row) for row in rows
                        )
                persisted = True
                self._bump_data_revision(runtime.task_id)
                if committed:
                    await self._sink.findings_committed(
                        CommittedFindingBatch(
                            task_id=runtime.task_id,
                            step_id=runtime.step_id,
                            project_id=project_id,
                            findings=tuple(committed),
                        )
                    )
                await self._sink.charts_dirty(
                    ChartDirtyUpdate(
                        task_id=runtime.task_id,
                        project_id=project_id,
                        finding_count=len(committed),
                    )
                )
        except BaseException as exc:
            if not persisted:
                async with runtime.buffer_lock:
                    runtime.pending_findings = (
                        batch + runtime.pending_findings
                    )
                if isinstance(exc, Exception) and runtime.persistence_error is None:
                    runtime.persistence_error = (
                        f"{runtime.tool_name.value} finding persistence failed: {exc}"
                    )
            elif isinstance(exc, Exception):
                runtime.publication_error = (
                    f"{runtime.tool_name.value} finding publication failed: {exc}"
                )
                runtime.publication_error_serial += 1
            raise
        self._log(
            "runner.findings_commit",
            task_id=runtime.task_id,
            step_id=runtime.step_id,
            finding_count=len(committed),
        )
        return len(committed)

    async def _flush_step_recording(
        self, runtime: _StepRuntime
    ) -> str | None:
        """Flush findings, recording failures on the runtime instead of raising.

        ``_flush_step`` records whether the failure happened while persisting
        findings or after their commit while publishing to sinks.
        """
        publication_serial = runtime.publication_error_serial
        try:
            await self._flush_step(runtime)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if (
                runtime.publication_error_serial == publication_serial
                and runtime.persistence_error is None
            ):
                runtime.persistence_error = (
                    f"{runtime.tool_name.value} finding persistence failed: {exc}"
                )
            logger.exception(
                "runner.finding_batch_failed",
                extra={
                    "event": "runner.finding_batch_failed",
                    "task_id": str(runtime.task_id),
                    "step_id": str(runtime.step_id),
                    "finding_count": 0,
                },
            )
            return str(exc)
        return None

    async def _persist_checkpoint_recording(
        self, runtime: _StepRuntime
    ) -> str | None:
        """Persist the checkpoint, recording a persistence failure honestly."""
        try:
            await self._persist_checkpoint(runtime)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if runtime.persistence_error is None:
                runtime.persistence_error = (
                    f"{runtime.tool_name.value} checkpoint persistence failed: {exc}"
                )
            logger.exception(
                "runner.checkpoint_persist_failed",
                extra={
                    "event": "runner.checkpoint_persist_failed",
                    "task_id": str(runtime.task_id),
                    "step_id": str(runtime.step_id),
                    "finding_count": 0,
                },
            )
            return str(exc)
        return None

    async def _save_step_progress(self, runtime: _StepRuntime) -> None:
        """Flush buffered findings and persist checkpoint progress mid-stream.

        This helper runs from the reader task, so it never holds task/step
        locks across its short commits. Persistence and publication failures
        are recorded on the runtime so the step cannot advance to Completed
        with unpersisted progress.
        """
        await self._flush_step_recording(runtime)
        await self._persist_checkpoint_recording(runtime)

    async def _persist_checkpoint(
        self,
        runtime: _StepRuntime,
        *,
        input_targets: list[str] | None = None,
    ) -> None:
        async with runtime.checkpoint_lock:
            payload = runtime.checkpoint_payload()
            async with (
                self._commit_boundary.guard(runtime.task_id),
                self._session_factory() as session,
                session.begin(),
            ):
                step = await session.get(
                    TaskStep, runtime.step_id, with_for_update=True
                )
                if step is None:
                    return
                step.checkpoint_data = payload
                if input_targets is not None:
                    step.input_targets = list(input_targets)

    async def _resolve_step_inputs(
        self, runtime: _StepRuntime, record: _TaskRecord
    ) -> list[str]:
        if record.execution_mode is ExecutionMode.PARALLEL:
            return _dedupe(record.targets)
        if not record.chain_discovered_assets:
            return _dedupe(record.targets)
        if runtime.step_order == 0 or runtime.tool_name is ToolName.SUBFINDER:
            return _dedupe(record.targets)
        async with self._session_factory() as session:
            if runtime.tool_name is ToolName.NMAP:
                subdomain_rows = (
                    (
                        await session.execute(
                            select(Finding.target)
                            .where(
                                Finding.task_id == runtime.task_id,
                                Finding.finding_type == FindingType.SUBDOMAIN,
                            )
                            .distinct()
                            .order_by(Finding.target)
                        )
                    )
                    .scalars()
                    .all()
                )
                assets = _dedupe(
                    [value for value in subdomain_rows if value]
                )
            else:
                port_rows = (
                    await session.execute(
                        select(Finding.target, Finding.port)
                        .where(
                            Finding.task_id == runtime.task_id,
                            Finding.finding_type == FindingType.PORT,
                            Finding.port.in_(HTTP_ASSET_PORTS),
                        )
                        .distinct()
                        .order_by(Finding.target, Finding.port)
                    )
                ).all()
                urls: list[str] = []
                for asset_target, asset_port in port_rows:
                    if (
                        not isinstance(asset_port, int)
                        or asset_port not in HTTP_ASSET_PORTS
                    ):
                        continue
                    urls.append(self._http_url(asset_target, asset_port))
                assets = _dedupe(urls)
        return assets or _dedupe(record.targets)

    @staticmethod
    def _http_url(host: str, port: int) -> str:
        authority = host
        if ":" in host and not host.startswith("["):
            authority = f"[{host}]"
        scheme = "https" if port == 443 else "http"
        if port in {80, 443}:
            return f"{scheme}://{authority}"
        return f"{scheme}://{authority}:{port}"

    # ------------------------------------------------------------------
    # Status commits
    # ------------------------------------------------------------------
    async def _complete_step_locked(self, runtime: _StepRuntime) -> None:
        outcome = await self._commit_step_task_locked(
            runtime,
            TaskStatus.COMPLETED,
            step_fields={
                "pid": None,
                "pgid": None,
                "exit_code": runtime.exit_code,
            },
        )
        if outcome.step_status is not None:
            runtime.status = outcome.step_status
        self._log(
            "runner.step_completed",
            task_id=runtime.task_id,
            step_id=runtime.step_id,
            finding_count=0,
        )

    async def _fail_step_locked(self, runtime: _StepRuntime, message: str) -> None:
        # Bounded finalization before the Failed commit/publication: stop the
        # owned group, drain the runner-owned reader, commit its findings and
        # persist the checkpoint. A failure here never skips partial data.
        current = await self._load_step(runtime.step_id)
        if current is not None and current.status in {
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
            TaskStatus.STOPPED,
        }:
            runtime.status = current.status
            return
        await self._stop_owned_group(runtime)
        await self._drain_reader_bounded(runtime)
        await self._wait_process_bounded(runtime)
        await self._drain_stderr_bounded(runtime)
        finalization_errors: list[str] = []
        flush_error = await self._flush_step_recording(runtime)
        if flush_error is not None:
            finalization_errors.append(flush_error)
        checkpoint_error = await self._persist_checkpoint_recording(runtime)
        if checkpoint_error is not None:
            finalization_errors.append(checkpoint_error)
        if finalization_errors:
            message = f"{message}; {'; '.join(finalization_errors)}"
        outcome = await self._commit_step_task_locked(
            runtime,
            TaskStatus.FAILED,
            step_fields={
                "pid": None,
                "pgid": None,
                "exit_code": runtime.exit_code,
                "error_message": message,
            },
            allow_pending_bridge=True,
            allow_paused_bridge=True,
        )
        if outcome.step_status is not None:
            runtime.status = outcome.step_status
        self._log(
            "runner.step_failed",
            task_id=runtime.task_id,
            step_id=runtime.step_id,
            finding_count=0,
            error=message,
        )

    async def _fail_task(self, task_id: UUID, message: str) -> None:
        record = await self._load_task(task_id)
        if record is None:
            return
        for step in record.steps:
            if step.status in _ACTIVE_STEP_STATUSES:
                runtime = self._ensure_step_runtime(step, record)
                await self._stop_owned_group(runtime)
                await self._drain_reader_bounded(runtime)
                await self._wait_process_bounded(runtime)
                await self._drain_stderr_bounded(runtime)
                flush_error = await self._flush_step_recording(runtime)
                checkpoint_error = await self._persist_checkpoint_recording(
                    runtime
                )
                for error in (flush_error, checkpoint_error):
                    if error is not None:
                        message = f"{message}; {error}"
        async with self.task_lock(task_id):
            fresh = await self._load_task(task_id)
            if fresh is None:
                return
            for step in fresh.steps:
                if step.status in _ACTIVE_STEP_STATUSES:
                    runtime = self._ensure_step_runtime(step, fresh)
                    await self._commit_step_task_locked(
                        runtime,
                        TaskStatus.FAILED,
                        step_fields={
                            "pid": None,
                            "pgid": None,
                            "error_message": message,
                        },
                        include_task=False,
                        allow_pending_bridge=True,
                        allow_paused_bridge=True,
                    )
            await self._commit_task_only_locked(
                task_id,
                TaskStatus.FAILED,
                error_message=message,
                allow_pending_bridge=True,
                allow_paused_bridge=True,
            )
        self._log(
            "runner.task_failed",
            task_id=task_id,
            finding_count=0,
            error=message,
        )

    async def _finalize_task(self, task_id: UUID) -> None:
        async with self.task_lock(task_id):
            record = await self._load_task(task_id)
            if record is None:
                return
            runtime = self._tasks.get(task_id)
            if runtime is not None and runtime.stop_requested:
                return
            if record.status in {
                TaskStatus.PAUSED,
                TaskStatus.PAUSING,
                TaskStatus.STOPPED,
                TaskStatus.COMPLETED,
                TaskStatus.FAILED,
            }:
                return
            statuses = tuple(step.status for step in record.steps)
            if not statuses:
                return
            if any(
                status
                in {
                    TaskStatus.RUNNING,
                    TaskStatus.PAUSING,
                    TaskStatus.PAUSED,
                }
                for status in statuses
            ):
                rollup = TaskStateMachine.rollup(statuses)
                if rollup is TaskStatus.PAUSED:
                    await self._commit_task_only_locked(
                        task_id, TaskStatus.PAUSED
                    )
                return
            if any(status is TaskStatus.PENDING for status in statuses) and not any(
                status in {TaskStatus.FAILED, TaskStatus.STOPPED}
                for status in statuses
            ):
                return
            target = TaskStateMachine.rollup(statuses)
            if target in _TERMINAL_TASK_STATUSES:
                await self._commit_task_only_locked(task_id, target)
            elif target is TaskStatus.PAUSED:
                await self._commit_task_only_locked(task_id, TaskStatus.PAUSED)

    async def _pause_step_locked(
        self,
        runtime: _StepRuntime,
        step: _StepRecord,
        *,
        task_level: bool,
    ) -> RunnerOperationResult:
        if step.status is TaskStatus.PAUSED:
            runtime.resume_event.clear()
            return self._result(
                step.task_id,
                RunnerOutcome.OK,
                None,
                step_id=step.step_id,
                step_status=TaskStatus.PAUSED,
            )
        if step.status not in {TaskStatus.RUNNING, TaskStatus.PAUSING}:
            return self._result(
                step.task_id,
                RunnerOutcome.INVALID_STATE,
                None,
                step_id=step.step_id,
                step_status=step.status,
                detail="pause requires a Running step",
            )
        runtime.resume_event.clear()
        task_runtime = self._tasks.get(step.task_id)
        if task_runtime is not None:
            self._notify_gates(task_runtime)
        pausing = await self._commit_step_task_locked(
            runtime,
            TaskStatus.PAUSING,
            include_task=False,
        )
        if pausing.step_status is not TaskStatus.PAUSING:
            return self._result(
                step.task_id,
                RunnerOutcome.INVALID_STATE,
                None,
                step_id=step.step_id,
                step_status=pausing.step_status,
                detail="step could not enter Pausing",
            )
        await self._flush_step(runtime)
        await self._persist_checkpoint(runtime)
        live_proc = (
            runtime.proc is not None and runtime.proc.returncode is None
        )
        manager_result: ProcessActionResult | None = None

        async def flush_buffers() -> None:
            await self._flush_step(runtime)

        if live_proc:
            manager_result = await self._manager.pause_step(
                step.step_id,
                flush=flush_buffers,
            )
        warm = (
            manager_result is not None
            and manager_result.outcome is ProcessOutcome.PAUSED
        )
        if manager_result is None or manager_result.outcome is ProcessOutcome.PAUSED:
            target = TaskStatus.PAUSED
            detail = None
        elif manager_result.outcome is ProcessOutcome.ALREADY_EXITED:
            target = TaskStatus.PAUSED
            detail = "process exited before SIGSTOP; paused at boundary"
        elif manager_result.recovery_required:
            active = self._manager.get_active_process(step.step_id)
            if active is not None and active.proc.returncode is None:
                await self._commit_step_task_locked(
                    runtime,
                    TaskStatus.FAILED,
                    step_fields={
                        "error_message": "pause requires recovery but a live "
                        "unowned process remains",
                    },
                    include_task=not task_level,
                    allow_paused_bridge=True,
                )
                return self._result(
                    step.task_id,
                    RunnerOutcome.RECOVERY_REQUIRED,
                    None,
                    step_id=step.step_id,
                    step_status=TaskStatus.FAILED,
                    detail="live unowned process cannot be safely paused",
                )
            target = TaskStatus.PAUSED
            detail = "no owned process; paused at boundary"
        else:
            await self._commit_step_task_locked(
                runtime,
                TaskStatus.FAILED,
                step_fields={
                    "error_message": f"pause failed: {manager_result.outcome.value}",
                },
                include_task=not task_level,
            )
            return self._result(
                step.task_id,
                RunnerOutcome.STOP_INCOMPLETE,
                None,
                step_id=step.step_id,
                step_status=TaskStatus.FAILED,
                detail=f"pause failed: {manager_result.outcome.value}",
            )
        runtime.status = target
        if not warm:
            runtime.chunk_interrupted = True
        runtime.resume_event.clear()
        await self._persist_checkpoint(runtime)
        outcome = await self._commit_step_task_locked(
            runtime,
            target,
            step_fields={
                "pid": runtime.proc.pid if warm and runtime.proc else None,
                "pgid": runtime.pgid if warm else None,
            },
            include_task=not task_level,
        )
        self._log(
            "runner.step_paused",
            task_id=step.task_id,
            step_id=step.step_id,
            finding_count=0,
            detail=detail,
        )
        return self._result(
            step.task_id,
            RunnerOutcome.OK,
            outcome.task_status,
            step_id=step.step_id,
            step_status=outcome.step_status,
            detail=detail,
        )

    async def _resume_step_locked(
        self,
        runtime: _StepRuntime,
        step: _StepRecord,
        *,
        task_level: bool,
    ) -> RunnerOperationResult:
        if step.status is TaskStatus.COMPLETED:
            return self._result(
                step.task_id,
                RunnerOutcome.OK,
                None,
                step_id=step.step_id,
                step_status=TaskStatus.COMPLETED,
            )
        if step.status not in {TaskStatus.PAUSED, TaskStatus.STOPPED}:
            return self._result(
                step.task_id,
                RunnerOutcome.INVALID_STATE,
                None,
                step_id=step.step_id,
                step_status=step.status,
                detail="resume requires a Paused or Stopped step",
            )
        runtime.stop_requested = False
        task_runtime = self._tasks.get(step.task_id)
        self._reset_terminal_publication_state_for_resume(
            step.task_id, task_runtime
        )
        warm = False
        if (
            runtime.proc is not None
            and runtime.proc.returncode is None
            and step.pgid is not None
        ):
            result = await self._manager.resume_step(
                step.step_id, step.pgid
            )
            if result.outcome is ProcessOutcome.RESUMED:
                warm = True
            elif result.recovery_required:
                active = self._manager.get_active_process(step.step_id)
                if active is not None and active.proc.returncode is None:
                    await self._commit_step_task_locked(
                        runtime,
                        TaskStatus.FAILED,
                        step_fields={
                            "error_message": "resume requires recovery but a live "
                            "unowned process remains",
                        },
                        include_task=not task_level,
                        allow_paused_bridge=True,
                    )
                    return self._result(
                        step.task_id,
                        RunnerOutcome.RECOVERY_REQUIRED,
                        None,
                        step_id=step.step_id,
                        step_status=TaskStatus.FAILED,
                        detail="live unowned process cannot be safely resumed",
                    )
        if not warm:
            # A collector may still be draining the old process. Its success
            # cannot advance the checkpoint after a cold resume.
            runtime.chunk_interrupted = True
        runtime.resume_event.set()
        runtime.status = TaskStatus.RUNNING
        if task_runtime is not None:
            self._notify_gates(task_runtime)
        outcome = await self._commit_step_task_locked(
            runtime,
            TaskStatus.RUNNING,
            step_fields={
                "pid": runtime.proc.pid if warm and runtime.proc else None,
                "pgid": step.pgid if warm else None,
                "finished_at": None,
                "error_message": None,
            },
            include_task=not task_level,
        )
        if not warm and (
            runtime.step_task is None or runtime.step_task.done()
        ):
            task_record = await self._require_task_record(step.task_id)
            self._ensure_scheduler_locked(step.task_id, task_record)
            self._ensure_step_task(self._tasks[step.task_id], runtime)
        self._log(
            "runner.step_resumed",
            task_id=step.task_id,
            step_id=step.step_id,
            finding_count=0,
            warm=warm,
        )
        return self._result(
            step.task_id,
            RunnerOutcome.OK,
            outcome.task_status,
            step_id=step.step_id,
            step_status=outcome.step_status,
        )

    async def _require_task_record(self, task_id: UUID) -> _TaskRecord:
        record = await self._load_task(task_id)
        if record is None:
            raise TaskNotFoundError(f"task {task_id} does not exist")
        return record

    def _step_unresolved_errors(self, runtime: _StepRuntime) -> list[str]:
        unresolved: list[str] = []
        for error in (
            runtime.persistence_error,
            runtime.publication_error,
            runtime.reader_error,
            self._task_publication_error(runtime.task_id),
        ):
            if error is not None and error not in unresolved:
                unresolved.append(error)
        return unresolved

    async def _stop_step_locked(
        self,
        runtime: _StepRuntime,
        step: _StepRecord,
        *,
        task_level: bool,
    ) -> RunnerOperationResult:
        if step.status in {
            TaskStatus.STOPPED,
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
        }:
            unresolved = self._step_unresolved_errors(runtime)
            if unresolved:
                return self._result(
                    step.task_id,
                    RunnerOutcome.STOP_INCOMPLETE,
                    None,
                    step_id=step.step_id,
                    step_status=step.status,
                    detail="; ".join(unresolved),
                )
            return self._result(
                step.task_id,
                RunnerOutcome.OK,
                None,
                step_id=step.step_id,
                step_status=step.status,
            )
        if step.status is TaskStatus.PENDING:
            if task_level:
                return self._result(
                    step.task_id,
                    RunnerOutcome.OK,
                    None,
                    step_id=step.step_id,
                    step_status=step.status,
                )
            return self._result(
                step.task_id,
                RunnerOutcome.INVALID_STATE,
                None,
                step_id=step.step_id,
                step_status=step.status,
                detail="Pending steps cannot be stopped",
            )
        runtime.stop_requested = True
        runtime.resume_event.set()
        task_runtime = self._tasks.get(step.task_id)
        if task_runtime is not None:
            self._notify_gates(task_runtime)
        runtime.stop_intent_persisted = True
        stop_errors: list[str] = []
        checkpoint_error = await self._persist_checkpoint_recording(runtime)
        if checkpoint_error is not None:
            stop_errors.append(checkpoint_error)
        flush_error = await self._flush_step_recording(runtime)
        if flush_error is not None:
            stop_errors.append(flush_error)
        manager_result: ProcessActionResult | None = None
        active = self._manager.get_active_process(step.step_id)
        owned = active is not None and active.proc is runtime.proc
        live_proc = (
            runtime.proc is not None and runtime.proc.returncode is None
        )
        if owned:
            manager_result = await self._manager.stop_step(step.step_id)
        cleanup_failed = False
        unowned_persisted_process = (
            not runtime.started_once
            and step.pid is not None
            and not owned
        )
        if unowned_persisted_process or (active is not None and not owned):
            cleanup_failed = True
        if live_proc and manager_result is None:
            cleanup_failed = True
        if manager_result is not None:
            if manager_result.outcome is ProcessOutcome.STOP_INCOMPLETE:
                cleanup_failed = True
            elif manager_result.recovery_required:
                if (
                    runtime.proc is not None
                    and runtime.proc.returncode is None
                ):
                    cleanup_failed = True
            elif not manager_result.clean_stop and (
                manager_result.outcome is not ProcessOutcome.ALREADY_EXITED
            ):
                cleanup_failed = True
        drain_failed = await self._drain_reader_bounded(runtime)
        exit_code = await self._wait_process_bounded(runtime)
        await self._drain_stderr_bounded(runtime)
        flush_error = await self._flush_step_recording(runtime)
        if flush_error is not None:
            stop_errors.append(flush_error)
        runtime.stop_intent_persisted = False
        checkpoint_error = await self._persist_checkpoint_recording(runtime)
        if checkpoint_error is not None:
            stop_errors.append(checkpoint_error)
        if runtime.proc is not None and runtime.proc.returncode is None:
            cleanup_failed = True
        unresolved_errors = self._step_unresolved_errors(runtime)
        clean = (
            not cleanup_failed
            and not drain_failed
            and not unresolved_errors
        )
        if clean:
            target = TaskStatus.STOPPED
            detail = None
            fields: dict[str, Any] = {
                "pid": None,
                "pgid": None,
                "exit_code": exit_code,
                "error_message": None,
            }
            if runtime.proc is not None:
                await self._manager.unregister_process(
                    step.step_id, runtime.proc
                )
        else:
            target = TaskStatus.FAILED
            detail_parts: list[str] = []
            if cleanup_failed:
                if manager_result is not None:
                    reason = manager_result.failure_reason
                    detail_parts.append(
                        "process teardown incomplete"
                        + (f": {reason.value}" if reason is not None else "")
                    )
                else:
                    detail_parts.append("process ownership could not be verified")
            if drain_failed:
                detail_parts.append(
                    "final reader drain did not observe EOF before the bound"
                )
            detail_parts.extend(unresolved_errors)
            for error in stop_errors:
                if not error or any(
                    error in part for part in detail_parts
                ):
                    continue
                detail_parts.append(
                    f"{runtime.tool_name.value} stop persistence failed: {error}"
                )
            detail = "; ".join(detail_parts)
            physically_clean = not cleanup_failed and not drain_failed
            fields = {
                "pid": (
                    None
                    if physically_clean
                    else (
                        runtime.proc.pid if runtime.proc is not None else None
                    )
                ),
                "pgid": None if physically_clean else runtime.pgid,
                "exit_code": exit_code,
                "error_message": detail,
            }
        try:
            outcome = await self._commit_step_task_locked(
                runtime,
                target,
                step_fields=fields,
                include_task=not task_level,
                allow_pending_bridge=True,
                allow_paused_bridge=True,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            publication_error = (
                runtime.publication_error
                or self._task_publication_error(step.task_id)
                or f"{runtime.tool_name.value} stop status "
                f"publication failed: {exc}"
            )
            if detail is None:
                detail = publication_error
            elif publication_error not in detail:
                detail = f"{detail}; {publication_error}"
            current = await self._load_step(step.step_id)
            persisted_status = (
                current.status
                if current is not None
                else (runtime.status or target)
            )
            runtime.status = persisted_status
            if (
                persisted_status in {
                    TaskStatus.STOPPED,
                    TaskStatus.FAILED,
                }
                and current is not None
                and current.error_message is None
            ):
                with suppress(Exception):
                    await self._commit_step_task_locked(
                        runtime,
                        persisted_status,
                        step_fields={"error_message": detail},
                        include_task=False,
                    )
            self._log(
                "runner.step_stopped",
                task_id=step.task_id,
                step_id=step.step_id,
                finding_count=0,
                target_status=persisted_status.value,
                detail=detail,
            )
            return self._result(
                step.task_id,
                RunnerOutcome.STOP_INCOMPLETE,
                None,
                step_id=step.step_id,
                step_status=persisted_status,
                detail=detail,
            )
        runtime.status = outcome.step_status or target
        self._log(
            "runner.step_stopped",
            task_id=step.task_id,
            step_id=step.step_id,
            finding_count=0,
            target_status=target.value,
            detail=detail,
        )
        return self._result(
            step.task_id,
            RunnerOutcome.OK if clean else RunnerOutcome.STOP_INCOMPLETE,
            outcome.task_status,
            step_id=step.step_id,
            step_status=outcome.step_status,
            detail=detail,
        )

    async def _drain_reader_bounded(self, runtime: _StepRuntime) -> bool:
        reader = runtime.reader_task
        if reader is None:
            return False
        if not reader.done():
            done, _ = await asyncio.wait(
                {reader}, timeout=self._reader_drain_seconds
            )
            if not done:
                reader.cancel()
                with suppress(Exception):
                    await asyncio.wait_for(
                        asyncio.gather(reader, return_exceptions=True),
                        timeout=self._reader_drain_seconds,
                    )
                if runtime.proc is not None:
                    self._close_pipes(runtime.proc)
                return True
        await asyncio.gather(reader, return_exceptions=True)
        return False

    async def _wait_process_bounded(
        self, runtime: _StepRuntime
    ) -> int | None:
        proc = runtime.proc
        if proc is None:
            return None
        if proc.returncode is None:
            with suppress(TimeoutError):
                await asyncio.wait_for(
                    proc.wait(), timeout=self._reader_drain_seconds
                )
        if proc.returncode is None:
            self._close_pipes(proc)
        runtime.exit_code = proc.returncode
        return proc.returncode

    async def _drain_stderr_bounded(self, runtime: _StepRuntime) -> None:
        task = runtime.stderr_task
        if task is None or task.done():
            if task is not None:
                await asyncio.gather(task, return_exceptions=True)
            return
        with suppress(TimeoutError):
            await asyncio.wait_for(
                asyncio.shield(task), timeout=self._reader_drain_seconds
            )
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    # ------------------------------------------------------------------
    # Atomic status persistence and publication
    # ------------------------------------------------------------------
    @staticmethod
    def _step_allowed_actions(status: TaskStatus) -> list[str]:
        return TaskStateMachine.allowed_actions(status, [status])

    @staticmethod
    def _apply_transition(
        source: TaskStatus,
        target: TaskStatus,
        *,
        task_id: UUID | None,
        step_id: UUID | None,
    ) -> TaskStatus | None:
        if source is target:
            return source
        try:
            TaskStateMachine.transition(
                source, target, task_id=task_id, step_id=step_id
            )
            return target
        except InvalidTransitionError:
            logger.warning(
                "runner transition ignored",
                extra={
                    "event": "runner.transition_ignored",
                    "task_id": None if task_id is None else str(task_id),
                    "step_id": None if step_id is None else str(step_id),
                    "from_status": source.value,
                    "to_status": target.value,
                },
            )
            return None

    @staticmethod
    def _task_transition_fields(
        task: ScanTask, target: TaskStatus, error_message: str | None
    ) -> None:
        now = datetime.now(UTC)
        if target is TaskStatus.RUNNING:
            if task.started_at is None:
                task.started_at = now
            task.paused_at = None
            task.completed_at = None
            task.error_message = None
        elif target in {TaskStatus.PAUSING, TaskStatus.PAUSED}:
            task.paused_at = now
        elif target in _TERMINAL_TASK_STATUSES:
            task.completed_at = now
            if error_message is not None:
                task.error_message = error_message

    @staticmethod
    def _step_transition_fields(
        step: TaskStep, target: TaskStatus, error_message: str | None
    ) -> None:
        now = datetime.now(UTC)
        if target is TaskStatus.RUNNING:
            if step.started_at is None:
                step.started_at = now
            step.finished_at = None
            step.exit_code = None
            step.error_message = None
        elif target in _TERMINAL_TASK_STATUSES:
            step.finished_at = now
            step.pid = None
            step.pgid = None
            if error_message is not None:
                step.error_message = error_message

    @staticmethod
    def _apply_status_fields(
        row: ScanTask | TaskStep,
        fields: Mapping[str, Any] | None,
        *,
        allow_error_message: bool,
    ) -> None:
        if not fields:
            return
        for key, value in fields.items():
            if key == "error_message" and not allow_error_message:
                continue
            setattr(row, key, value)

    async def _commit_task_only_locked(
        self,
        task_id: UUID,
        target: TaskStatus,
        *,
        error_message: str | None = None,
        task_fields: Mapping[str, Any] | None = None,
        allow_pending_bridge: bool = False,
        allow_paused_bridge: bool = False,
    ) -> _StatusCommit:
        event: TaskStatusEvent | None = None
        terminal: TerminalPublication | None = None
        final_status: TaskStatus | None = None
        project_id: UUID | None = None
        changed = False
        async with self._commit_boundary.guard(task_id):
            async with self._session_factory() as session:
                async with session.begin():
                    task = await session.get(
                        ScanTask, task_id, with_for_update=True
                    )
                    if task is None:
                        return _StatusCommit(None, False, None, False)
                    final_status = task.status
                    patch_allowed = True
                    if task.status is not target:
                        applied = self._apply_transition(
                            task.status,
                            target,
                            task_id=task_id,
                            step_id=None,
                        )
                        if applied is None and target is TaskStatus.FAILED:
                            applied = self._apply_configured_bridge(
                                task.status,
                                target,
                                allow_pending=allow_pending_bridge,
                                allow_paused=allow_paused_bridge,
                                task_id=task_id,
                                step_id=None,
                            )
                        if applied is not None:
                            task.status = applied
                            self._task_transition_fields(
                                task, applied, error_message
                            )
                            final_status = applied
                            changed = True
                        else:
                            patch_allowed = False
                    status_rows = (
                        (
                            await session.execute(
                                select(TaskStep.status).where(
                                    TaskStep.task_id == task_id
                                )
                            )
                        )
                        .scalars()
                        .all()
                    )
                    step_statuses = tuple(status_rows)
                    project_id = task.project_id
                    self._apply_status_fields(
                        task,
                        task_fields,
                        allow_error_message=patch_allowed,
                    )
                if changed and final_status is not None:
                    event = self._task_status_event(
                        task_id,
                        final_status,
                        TaskStateMachine.allowed_actions(
                            final_status, step_statuses
                        ),
                    )
                    if (
                        project_id is not None
                        and final_status in _TERMINAL_TASK_STATUSES
                    ):
                        terminal = TerminalPublication(
                            task_id=task_id,
                            project_id=project_id,
                            status=final_status,
                            step_statuses=step_statuses,
                        )
            if event is not None:
                try:
                    await self._sink.task_status_committed(event)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    message = f"task status publication failed: {exc}"
                    self._record_task_publication_error(task_id, message)
                    logger.exception(
                        "runner.task_status_publication_failed",
                        extra={
                            "event": "runner.task_status_publication_failed",
                            "task_id": str(task_id),
                            "step_id": None,
                            "finding_count": 0,
                        },
                    )
                    raise
            if terminal is not None:
                await self._publish_terminal(terminal)
        return _StatusCommit(None, False, final_status, changed)

    def _apply_configured_bridge(
        self,
        source: TaskStatus,
        target: TaskStatus,
        *,
        allow_pending: bool,
        allow_paused: bool,
        task_id: UUID | None,
        step_id: UUID | None,
    ) -> TaskStatus | None:
        bridges: list[tuple[TaskStatus, TaskStatus]] = []
        if allow_pending:
            bridges.append((TaskStatus.PENDING, TaskStatus.RUNNING))
        if allow_paused:
            bridges.append((TaskStatus.PAUSED, TaskStatus.RUNNING))
        for bridge_from, bridge_to in bridges:
            if source is not bridge_from:
                continue
            try:
                TaskStateMachine.transition(
                    source, bridge_to, task_id=task_id, step_id=step_id
                )
                TaskStateMachine.transition(
                    bridge_to, target, task_id=task_id, step_id=step_id
                )
            except InvalidTransitionError:
                continue
            return target
        return None

    async def _commit_step_task_locked(
        self,
        runtime: _StepRuntime,
        target: TaskStatus,
        *,
        step_fields: Mapping[str, Any] | None = None,
        include_task: bool = True,
        task_target: TaskStatus | None = None,
        task_fields: Mapping[str, Any] | None = None,
        allow_pending_bridge: bool = False,
        allow_paused_bridge: bool = False,
    ) -> _StatusCommit:
        step_event: StepStatusEvent | None = None
        task_event: TaskStatusEvent | None = None
        terminal: TerminalPublication | None = None
        final_step_status: TaskStatus | None = None
        final_task_status: TaskStatus | None = None
        step_changed = False
        task_changed = False
        async with self._commit_boundary.guard(runtime.task_id):
            async with self._session_factory() as session:
                async with session.begin():
                    step = await session.get(
                        TaskStep, runtime.step_id, with_for_update=True
                    )
                    if step is None:
                        return _StatusCommit(None, False, None, False)
                    final_step_status = step.status
                    step_patch_allowed = True
                    if step.status is not target:
                        applied = self._apply_transition(
                            step.status,
                            target,
                            task_id=runtime.task_id,
                            step_id=runtime.step_id,
                        )
                        if (
                            applied is None
                            and target is TaskStatus.FAILED
                            and (allow_pending_bridge or allow_paused_bridge)
                        ):
                            applied = self._apply_configured_bridge(
                                step.status,
                                target,
                                allow_pending=allow_pending_bridge,
                                allow_paused=allow_paused_bridge,
                                task_id=runtime.task_id,
                                step_id=runtime.step_id,
                            )
                        if applied is not None:
                            step.status = applied
                            self._step_transition_fields(
                                step,
                                applied,
                                (
                                    str(step_fields.get("error_message"))
                                    if step_fields
                                    and step_fields.get("error_message") is not None
                                    else None
                                ),
                            )
                            final_step_status = applied
                            step_changed = True
                        else:
                            step_patch_allowed = False
                    self._apply_status_fields(
                        step,
                        step_fields,
                        allow_error_message=step_patch_allowed,
                    )
                    task = await session.get(
                        ScanTask, runtime.task_id, with_for_update=True
                    )
                    if task is not None:
                        final_task_status = task.status
                        if include_task:
                            status_rows = (
                                (
                                    await session.execute(
                                        select(TaskStep.status).where(
                                            TaskStep.task_id
                                            == runtime.task_id
                                        )
                                    )
                                )
                                .scalars()
                                .all()
                            )
                            statuses = tuple(status_rows)
                            desired = (
                                task_target
                                if task_target is not None
                                else TaskStateMachine.rollup(statuses)
                            )
                            if (
                                task.status is TaskStatus.PAUSING
                                and desired
                                not in {
                                    TaskStatus.PAUSED,
                                    TaskStatus.COMPLETED,
                                    TaskStatus.STOPPED,
                                    TaskStatus.FAILED,
                                }
                            ):
                                desired = TaskStatus.PAUSED
                            task_patch_allowed = True
                            if desired is not TaskStatus.PENDING and (
                                task.status is not desired
                            ):
                                applied_task = self._apply_transition(
                                    task.status,
                                    desired,
                                    task_id=runtime.task_id,
                                    step_id=None,
                                )
                                if (
                                    applied_task is None
                                    and desired is TaskStatus.FAILED
                                    and (
                                        allow_pending_bridge
                                        or allow_paused_bridge
                                    )
                                ):
                                    applied_task = self._apply_configured_bridge(
                                        task.status,
                                        desired,
                                        allow_pending=allow_pending_bridge,
                                        allow_paused=allow_paused_bridge,
                                        task_id=runtime.task_id,
                                        step_id=None,
                                    )
                                if applied_task is not None:
                                    task.status = applied_task
                                    self._task_transition_fields(
                                        task,
                                        applied_task,
                                        (
                                            str(task_fields.get("error_message"))
                                            if task_fields
                                            and task_fields.get("error_message")
                                            is not None
                                            else None
                                        ),
                                    )
                                    final_task_status = applied_task
                                    task_changed = True
                                else:
                                    task_patch_allowed = False
                            self._apply_status_fields(
                                task,
                                task_fields,
                                allow_error_message=task_patch_allowed,
                            )
                        project_id = task.project_id
                        task_step_rows = (
                            (
                                await session.execute(
                                    select(TaskStep.status).where(
                                        TaskStep.task_id == runtime.task_id
                                    )
                                )
                            )
                            .scalars()
                            .all()
                        )
                        step_statuses = tuple(task_step_rows)
                    else:
                        project_id = None
                        step_statuses = ()
                if step_changed and final_step_status is not None:
                    step_event = self._step_status_event(
                        runtime.task_id,
                        runtime.step_id,
                        runtime.tool_name,
                        final_step_status,
                        self._step_allowed_actions(final_step_status),
                    )
                if task_changed and final_task_status is not None:
                    task_event = self._task_status_event(
                        runtime.task_id,
                        final_task_status,
                        TaskStateMachine.allowed_actions(
                            final_task_status, step_statuses
                        ),
                    )
                    if (
                        project_id is not None
                        and final_task_status in _TERMINAL_TASK_STATUSES
                    ):
                        terminal = TerminalPublication(
                            task_id=runtime.task_id,
                            project_id=project_id,
                            status=final_task_status,
                            step_statuses=step_statuses,
                        )
            if step_event is not None:
                try:
                    await self._sink.step_status_committed(step_event)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    message = (
                        f"{runtime.tool_name.value} step status "
                        f"publication failed: {exc}"
                    )
                    self._record_task_publication_error(
                        runtime.task_id,
                        message,
                        step_id=runtime.step_id,
                    )
                    logger.exception(
                        "runner.step_status_publication_failed",
                        extra={
                            "event": "runner.step_status_publication_failed",
                            "task_id": str(runtime.task_id),
                            "step_id": str(runtime.step_id),
                            "finding_count": 0,
                        },
                    )
                    raise
            if task_event is not None:
                try:
                    await self._sink.task_status_committed(task_event)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    message = f"task status publication failed: {exc}"
                    self._record_task_publication_error(
                        runtime.task_id,
                        message,
                        step_id=runtime.step_id,
                    )
                    logger.exception(
                        "runner.task_status_publication_failed",
                        extra={
                            "event": "runner.task_status_publication_failed",
                            "task_id": str(runtime.task_id),
                            "step_id": str(runtime.step_id),
                            "finding_count": 0,
                        },
                    )
                    raise
            if terminal is not None:
                await self._publish_terminal(terminal)
        return _StatusCommit(
            final_step_status, step_changed, final_task_status, task_changed
        )

    async def _publish_task_status_event(
        self, task_id: UUID, status: TaskStatus, step_statuses: tuple[TaskStatus, ...]
    ) -> None:
        try:
            async with self._commit_boundary.guard(task_id):
                await self._sink.task_status_committed(
                    self._task_status_event(
                        task_id,
                        status,
                        TaskStateMachine.allowed_actions(
                            status, step_statuses
                        ),
                    )
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            message = f"task status publication failed: {exc}"
            self._record_task_publication_error(task_id, message)
            logger.exception(
                "runner.task_status_publication_failed",
                extra={
                    "event": "runner.task_status_publication_failed",
                    "task_id": str(task_id),
                    "step_id": None,
                    "finding_count": 0,
                },
            )
            raise

    async def _publish_terminal(self, publication: TerminalPublication) -> None:
        task_id = publication.task_id
        runtime = self._tasks.get(task_id)
        if runtime is not None:
            if runtime.terminal_published:
                return
        elif task_id in self._terminal_published_tasks:
            return
        try:
            await self._sink.terminal_committed(publication)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            message = f"terminal publication failed: {exc}"
            previous_terminal = (
                runtime.terminal_publication_error
                if runtime is not None
                else None
            )
            if previous_terminal is None:
                previous_terminal = self._task_terminal_publication_errors.get(
                    task_id
                )
            stored_publication = self._task_publication_errors.get(task_id)
            if stored_publication is None or (
                previous_terminal is not None
                and stored_publication == previous_terminal
            ):
                self._task_publication_errors[task_id] = message
            if runtime is not None:
                if runtime.publication_error is None or (
                    previous_terminal is not None
                    and runtime.publication_error == previous_terminal
                ):
                    runtime.publication_error = message
                runtime.terminal_publication_error = message
            self._task_terminal_publication_errors[task_id] = message
            for step_runtime in self._step_runtimes.values():
                if step_runtime.task_id != task_id:
                    continue
                if step_runtime.publication_error is None or (
                    previous_terminal is not None
                    and step_runtime.publication_error == previous_terminal
                ):
                    step_runtime.publication_error = message
                step_runtime.terminal_publication_error = message
            logger.exception(
                "runner.terminal_publication_failed",
                extra={
                    "event": "runner.terminal_publication_failed",
                    "task_id": str(task_id),
                    "step_id": None,
                    "finding_count": 0,
                },
            )
            raise
        if runtime is not None:
            runtime.terminal_published = True
        else:
            self._terminal_published_tasks.add(task_id)
        terminal_error = (
            runtime.terminal_publication_error
            if runtime is not None
            else None
        )
        if terminal_error is None:
            terminal_error = self._task_terminal_publication_errors.get(task_id)
        if runtime is not None:
            runtime.terminal_publication_error = None
        self._task_terminal_publication_errors.pop(task_id, None)
        if terminal_error is not None:
            if (
                runtime is not None
                and runtime.publication_error == terminal_error
            ):
                runtime.publication_error = None
            if self._task_publication_errors.get(task_id) == terminal_error:
                self._task_publication_errors.pop(task_id, None)
            for step_runtime in self._step_runtimes.values():
                if step_runtime.task_id != task_id:
                    continue
                if step_runtime.publication_error == terminal_error:
                    step_runtime.publication_error = None
                step_runtime.terminal_publication_error = None


def _default_session_factory() -> async_sessionmaker[AsyncSession]:
    from app.db.session import async_session_maker

    return async_session_maker


def _default_scanner_resolver() -> ScannerResolver:
    def resolve(tool_name: ToolName) -> BaseScanner:
        from app.scanners.registry import ScannerRegistry

        return ScannerRegistry.get(tool_name.value)()

    return resolve


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


__all__ = [
    "HTTP_ASSET_PORTS",
    "ChartDirtyUpdate",
    "CommitPublicationBoundary",
    "CommittedFindingBatch",
    "InvalidTaskOperationError",
    "NullRunnerSink",
    "RunnerOperationResult",
    "RunnerOutcome",
    "RunnerSink",
    "ScannerResolver",
    "TaskNotFoundError",
    "TaskRunner",
    "TaskRunnerError",
    "TerminalPublication",
]
