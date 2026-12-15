"""Terminal-only task/project reports over one consistent read-only snapshot.

Resource ownership
------------------
`ExportService` accepts an ``async_sessionmaker`` and owns every session it opens.
`ExportService.prepare()` opens a fresh PostgreSQL transaction with
``REPEATABLE READ`` and ``READ ONLY``, checks terminal-only eligibility, and only
then returns an `ExportDownload`. The download owns that session, its
server-side cursor and its transaction until the response or caller closes it.

A FastAPI/Starlette router MUST call `ExportService.prepare()` before building
response headers, so an ineligible scope can still become HTTP 409, and MUST
return the prepared download through `ExportDownload.as_response()` (the same
contract as `ExportStreamingResponse(download)`)::

    download = await export_service.prepare(scope_type, scope_id, export_format)
    return download.as_response()

`ExportStreamingResponse` is the supported HTTP ownership boundary. Its ASGI
``__call__`` finalizes the download in a ``finally`` block for normal
completion, a failure while sending response start headers, a mid-body send
failure, request cancellation, and the pre-ASGI-2.4 disconnect path. It closes
the body iterator and then calls `ExportDownload.aclose()`. Do not wrap
``download.iter_chunks()`` in a plain ``StreamingResponse``: Starlette does not
close an async body iterator when ``send`` raises, so the cursor, transaction
and pooled connection would leak until garbage collection.

`ExportDownload.iter_chunks()` also finalizes the cursor, transaction and
pooled connection in its own ``finally`` block when the iterator is closed,
cancelled or garbage-collected. `ExportDownload.aclose()` is idempotent and
cancellation-safe, so an HTTP disconnect does not drain the remaining rows.
Rows are fetched from the server-side cursor in bounded ``yield_per`` chunks,
so the ORM never materializes the complete result before the first row is
yielded. The REPEATABLE READ snapshot, ``(discovered_at DESC, id DESC)``
ordering and `FindingRead` schema are unchanged.

The JSON envelope is ``{"scope_type": ..., "scope_id": ..., "findings": [...]}``
and every finding object is the exact JSON form of
`app.schemas.finding.FindingRead`. CSV always emits the `CSV_COLUMNS` header and
uses RFC 4180 quoting and CRLF record separators. Every CSV cell that begins
with ``=``, ``+``, ``-``, ``@``, a tab or a carriage return is prefixed with an
apostrophe to neutralize spreadsheet formula injection.
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import json
import logging
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final
from uuid import UUID

import anyio
from sqlalchemy import Select, select, text
from sqlalchemy.ext.asyncio import AsyncResult, AsyncSession, async_sessionmaker
from starlette.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from app.models.enums import TaskStatus
from app.models.finding import Finding
from app.models.project import Project
from app.models.task import ScanTask
from app.schemas.finding import FindingRead

__all__ = [
    "CSV_COLUMNS",
    "EXPORT_FETCH_CHUNK_SIZE",
    "TERMINAL_EXPORT_STATUSES",
    "ExportDownload",
    "ExportEligibility",
    "ExportError",
    "ExportFormat",
    "ExportIneligibleError",
    "ExportScope",
    "ExportScopeNotFoundError",
    "ExportService",
    "ExportStreamingResponse",
]

logger = logging.getLogger(__name__)

TERMINAL_EXPORT_STATUSES: Final[frozenset[TaskStatus]] = frozenset(
    {TaskStatus.COMPLETED, TaskStatus.STOPPED, TaskStatus.FAILED}
)

# Rows fetched from the server-side cursor per ORM batch. `AsyncSession.stream()`
# alone still materializes every remaining ORM object through `fetchall()`;
# `yield_per` bounds both the DBAPI fetch and ORM object construction.
EXPORT_FETCH_CHUNK_SIZE: Final[int] = 64

# Exact `FindingRead` fields, covering every approved spec field including
# `details` and `raw_line`. CSV keeps this stable column order.
CSV_COLUMNS: Final[tuple[str, ...]] = (
    "id",
    "task_id",
    "project_id",
    "step_id",
    "tool_name",
    "finding_type",
    "target",
    "title",
    "severity",
    "port",
    "protocol",
    "url",
    "status_code",
    "details",
    "raw_line",
    "dedup_key",
    "discovered_at",
)

_SNAPSHOT_SQL = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
_FORMULA_PREFIXES: Final[frozenset[str]] = frozenset({"=", "+", "-", "@", "\t", "\r"})
_TASK_STATUS_ORDER: Final[dict[TaskStatus, int]] = {
    status: index for index, status in enumerate(TaskStatus)
}


class ExportScope(StrEnum):
    """Supported report scopes."""

    TASK = "task"
    PROJECT = "project"


class ExportFormat(StrEnum):
    """Supported report serialization formats."""

    JSON = "json"
    CSV = "csv"


@dataclass(frozen=True, slots=True)
class ExportEligibility:
    """Terminal-only gate result for one task or project scope.

    ``statuses`` holds every distinct status observed in the snapshot. A task
    scope always has exactly one status; a project scope has one entry per
    distinct child status, ordered by the canonical lifecycle order. A project
    without child tasks has an empty tuple and is eligible.
    """

    scope_type: ExportScope
    scope_id: UUID
    statuses: tuple[TaskStatus, ...] = ()

    @property
    def eligible(self) -> bool:
        """Return whether every observed status is terminal for export."""
        return all(status in TERMINAL_EXPORT_STATUSES for status in self.statuses)

    @property
    def nonterminal_statuses(self) -> tuple[TaskStatus, ...]:
        """Return the statuses that block this export, if any."""
        return tuple(
            status for status in self.statuses if status not in TERMINAL_EXPORT_STATUSES
        )


class ExportError(Exception):
    """Base class for typed export failures a REST router can map to HTTP."""


class ExportScopeNotFoundError(ExportError):
    """The requested task or project does not exist."""

    def __init__(self, scope_type: ExportScope, scope_id: UUID) -> None:
        super().__init__(f"{scope_type.value} scope {scope_id} was not found")
        self.scope_type = scope_type
        self.scope_id = scope_id


class ExportIneligibleError(ExportError):
    """The scope is not terminal and therefore cannot be exported."""

    def __init__(self, eligibility: ExportEligibility) -> None:
        statuses = ", ".join(status.value for status in eligibility.nonterminal_statuses)
        super().__init__(
            f"{eligibility.scope_type.value} scope {eligibility.scope_id} is not "
            f"exportable while nonterminal statuses remain: {statuses or 'unknown'}"
        )
        self.eligibility = eligibility


def _coerce_scope(scope_type: ExportScope | str) -> ExportScope:
    return scope_type if isinstance(scope_type, ExportScope) else ExportScope(scope_type)


def _coerce_format(export_format: ExportFormat | str) -> ExportFormat:
    return (
        export_format
        if isinstance(export_format, ExportFormat)
        else ExportFormat(export_format)
    )


def _statement_for(scope_type: ExportScope, scope_id: UUID) -> Select[Finding]:
    condition = (
        Finding.task_id == scope_id
        if scope_type is ExportScope.TASK
        else Finding.project_id == scope_id
    )
    return (
        select(Finding)
        .where(condition)
        .order_by(Finding.discovered_at.desc(), Finding.id.desc())
    )


async def _read_eligibility(
    session: AsyncSession, scope_type: ExportScope, scope_id: UUID
) -> ExportEligibility:
    if scope_type is ExportScope.TASK:
        raw_status = (
            await session.execute(select(ScanTask.status).where(ScanTask.id == scope_id))
        ).scalar_one_or_none()
        if raw_status is None:
            raise ExportScopeNotFoundError(scope_type, scope_id)
        return ExportEligibility(scope_type, scope_id, (TaskStatus(raw_status),))

    project_id = (
        await session.execute(select(Project.id).where(Project.id == scope_id))
    ).scalar_one_or_none()
    if project_id is None:
        raise ExportScopeNotFoundError(scope_type, scope_id)

    raw_statuses = (
        await session.execute(select(ScanTask.status).where(ScanTask.project_id == scope_id))
    ).scalars().all()
    observed = {TaskStatus(value) for value in raw_statuses}
    statuses = tuple(sorted(observed, key=_TASK_STATUS_ORDER.__getitem__))
    return ExportEligibility(scope_type, scope_id, statuses)


async def _discard_session(session: AsyncSession) -> None:
    """Best-effort rollback and close that never masks the caller's failure."""
    try:
        await session.rollback()
    except Exception:
        logger.warning("Failed to roll back an export snapshot session", exc_info=True)
    finally:
        try:
            await session.close()
        except Exception:
            logger.warning("Failed to close an export snapshot session", exc_info=True)


def _finding_payload(finding: Finding) -> dict[str, Any]:
    """Serialize one ORM finding without dropping any approved field."""
    return FindingRead.model_validate(finding).model_dump(mode="json")


def _neutralize_formula(value: str) -> str:
    if value and value[0] in _FORMULA_PREFIXES:
        return "'" + value
    return value


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        rendered = "true" if value else "false"
    elif isinstance(value, dict | list):
        rendered = json.dumps(
            value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        )
    else:
        rendered = str(value)
    return _neutralize_formula(rendered)


def _csv_row(values: Sequence[Any]) -> bytes:
    buffer = io.StringIO(newline="")
    csv.writer(buffer, lineterminator="\r\n").writerow(values)
    return buffer.getvalue().encode("utf-8")


class ExportDownload:
    """A prepared report that owns its snapshot session, cursor and transaction.

    Construct instances through `ExportService.prepare()`; the service is the
    only component that knows the eligibility snapshot. Use either
    ``async with download:`` or call `aclose()` when the consumer stops early.
    """

    def __init__(
        self,
        *,
        session: AsyncSession,
        statement: Select[Finding],
        eligibility: ExportEligibility,
        export_format: ExportFormat,
    ) -> None:
        self._session = session
        self._statement = statement
        self._eligibility = eligibility
        self._export_format = export_format
        self._result: AsyncResult[Any] | None = None
        self._close_task: asyncio.Task[None] | None = None
        self._started = False
        self._closed = False
        self._items_written = 0

    @property
    def scope_type(self) -> ExportScope:
        return self._eligibility.scope_type

    @property
    def scope_id(self) -> UUID:
        return self._eligibility.scope_id

    @property
    def export_format(self) -> ExportFormat:
        return self._export_format

    @property
    def eligibility(self) -> ExportEligibility:
        return self._eligibility

    @property
    def content_type(self) -> str:
        if self._export_format is ExportFormat.JSON:
            return "application/json; charset=utf-8"
        return "text/csv; charset=utf-8"

    @property
    def filename(self) -> str:
        return f"{self.scope_type.value}-{self.scope_id}.{self._export_format.value}"

    @property
    def headers(self) -> dict[str, str]:
        """Response headers for ``StreamingResponse`` after eligibility passed."""
        return {"Content-Disposition": f'attachment; filename="{self.filename}"'}

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def items_written(self) -> int:
        """Number of finding rows already serialized for the consumer."""
        return self._items_written

    def as_response(self) -> ExportStreamingResponse:
        """Return the supported ASGI response that owns this download.

        Call only after `ExportService.prepare()` has enforced eligibility. The
        response finalizes the body iterator, cursor, transaction and pooled
        connection when the ASGI request unwinds for any reason.
        """
        return ExportStreamingResponse(self)

    async def __aenter__(self) -> ExportDownload:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def iter_chunks(self) -> AsyncGenerator[bytes, None]:
        """Yield encoded report chunks, finalizing the snapshot on exit.

        The iterator may be consumed only once. Closing it early (explicitly,
        through task cancellation, or through async-generator finalization)
        closes the server-side cursor, rolls back the read-only transaction and
        returns the pooled connection without reading the remaining rows.
        """
        if self._started:
            raise RuntimeError("ExportDownload.iter_chunks() may only be consumed once")
        if self._closed:
            raise RuntimeError("ExportDownload is already closed")
        self._started = True
        try:
            result = await self._session.stream(
                self._statement.execution_options(
                    yield_per=EXPORT_FETCH_CHUNK_SIZE
                )
            )
            self._result = result
            if self._export_format is ExportFormat.JSON:
                async for chunk in self._json_chunks(result):
                    yield chunk
            else:
                async for chunk in self._csv_chunks(result):
                    yield chunk
        finally:
            await self.aclose()

    async def aclose(self) -> None:
        """Finalize the cursor, transaction and session exactly once.

        The finalizer runs in its own task and is never cancelled by a caller
        await. Real cleanup completion is awaited before any caller
        cancellation is re-raised, so a cancelled request cannot unwind while
        its cursor, transaction or pooled connection still leaks.
        """
        if self._closed:
            return
        if self._close_task is None:
            self._close_task = asyncio.create_task(self._finalize())
        await _await_cleanup_task(self._close_task)

    async def _finalize(self) -> None:
        result, self._result = self._result, None
        if result is not None:
            try:
                await result.close()
            except Exception:
                logger.warning("Failed to close an export result cursor", exc_info=True)
        try:
            await self._session.rollback()
        except Exception:
            logger.warning("Failed to roll back an export snapshot", exc_info=True)
        finally:
            try:
                await self._session.close()
            except Exception:
                logger.warning("Failed to close an export snapshot session", exc_info=True)
            self._closed = True

    async def _json_chunks(self, result: AsyncResult[Any]) -> AsyncIterator[bytes]:
        envelope = json.dumps(
            {
                "scope_type": self.scope_type.value,
                "scope_id": str(self.scope_id),
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        yield (envelope[:-1] + ',"findings":[').encode("utf-8")
        first = True
        async for finding in result.scalars():
            payload = _finding_payload(finding)
            encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            self._items_written += 1
            yield (b"" if first else b",") + encoded.encode("utf-8")
            first = False
        yield b"]}"

    async def _csv_chunks(self, result: AsyncResult[Any]) -> AsyncIterator[bytes]:
        yield _csv_row(CSV_COLUMNS)
        async for finding in result.scalars():
            payload = _finding_payload(finding)
            self._items_written += 1
            yield _csv_row([_csv_cell(payload[column]) for column in CSV_COLUMNS])


async def _await_cleanup_task(task: asyncio.Task[None]) -> None:
    """Wait for a cleanup task to finish despite cancellation of the caller.

    An AnyIO shield scope blocks the level-triggered cancellation an ASGI
    server re-delivers at every await, while the loop below absorbs repeated
    native ``asyncio.Task.cancel()`` calls, including while the cleanup task
    itself is paused on a barrier. The cleanup task is never cancelled. Real
    completion is the boundary; a cancellation observed while waiting is
    re-raised afterwards, so request cancellation is not swallowed. The caught
    cancellation is recorded before the completion check, so a finalizer that
    finishes in the same loop turn cannot swallow it.
    """
    cancellation: asyncio.CancelledError | None = None
    with anyio.CancelScope(shield=True):
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError as exc:
                # Record the caller cancellation before inspecting completion.
                # When the finalizer completes in this same loop turn,
                # `task.done()` is already true; the cancellation still has to
                # be re-raised after cleanup rather than treated as a clean
                # completion. `task.done()` then only decides whether the
                # re-await loop can stop.
                if cancellation is None:
                    cancellation = exc
                if task.done():
                    break
            except BaseException:
                if cancellation is None:
                    raise
                break
    if cancellation is not None:
        # A cleanup failure must not replace the cancellation that is already
        # unwinding the request; the finalizer logs its own failures.
        with contextlib.suppress(BaseException):
            task.result()
        raise cancellation
    task.result()


async def _close_cancellation_safe(awaitable: Awaitable[None]) -> None:
    """Let cleanup finish even when the surrounding request task is cancelled."""
    await _await_cleanup_task(asyncio.ensure_future(awaitable))


class ExportStreamingResponse(StreamingResponse):
    """ASGI response that owns an `ExportDownload` for its entire lifetime.

    Build it with ``download.as_response()`` or ``ExportStreamingResponse(download)``
    after `ExportService.prepare()` has enforced eligibility and before headers
    are written. This is the only supported HTTP adapter for prepared exports.

    Cleanup runs in a ``finally`` block around the complete ASGI call, so it
    also covers a failure while sending response start headers (before the body
    generator starts), a mid-body send failure, request cancellation and the
    legacy pre-ASGI-2.4 disconnect path. It closes the body iterator first and
    then finalizes the download; remaining rows are never drained.
    """

    def __init__(self, download: ExportDownload) -> None:
        self.download = download
        super().__init__(
            content=download.iter_chunks(),
            media_type=download.content_type,
            headers=download.headers,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._release()

    async def _release(self) -> None:
        """Close the body iterator and download without masking the ASGI outcome."""
        try:
            aclose = getattr(self.body_iterator, "aclose", None)
            if aclose is not None:
                try:
                    await _close_cancellation_safe(aclose())
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.warning(
                        "Failed to close an export response body iterator",
                        exc_info=True,
                    )
        finally:
            try:
                await _close_cancellation_safe(self.download.aclose())
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning("Failed to close an export download", exc_info=True)


class ExportService:
    """Prepare snapshot-consistent task/project reports.

    The injected session factory must create sessions on the application's
    PostgreSQL engine. The service never accepts a caller-owned session because
    the snapshot must stay open across eligibility checks and row streaming.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def check_eligibility(
        self, scope_type: ExportScope | str, scope_id: UUID
    ) -> ExportEligibility:
        """Return the terminal-only gate result from one read-only snapshot.

        This short-lived check supports display flags. Export endpoints must use
        `prepare()` so eligibility and rows come from the same snapshot.
        """
        scope = _coerce_scope(scope_type)
        session = self._session_factory()
        try:
            await session.execute(_SNAPSHOT_SQL)
            return await _read_eligibility(session, scope, scope_id)
        finally:
            await _discard_session(session)

    async def prepare(
        self,
        scope_type: ExportScope | str,
        scope_id: UUID,
        export_format: ExportFormat | str,
    ) -> ExportDownload:
        """Open the snapshot, enforce eligibility, and return a closable report.

        Raises `ExportScopeNotFoundError` for an unknown scope and
        `ExportIneligibleError` for a nonterminal task or a project with any
        nonterminal child. Both are raised before response headers are written.
        """
        scope = _coerce_scope(scope_type)
        report_format = _coerce_format(export_format)
        session = self._session_factory()
        try:
            await session.execute(_SNAPSHOT_SQL)
            eligibility = await _read_eligibility(session, scope, scope_id)
            if not eligibility.eligible:
                raise ExportIneligibleError(eligibility)
        except BaseException:
            await _discard_session(session)
            raise
        return ExportDownload(
            session=session,
            statement=_statement_for(scope, scope_id),
            eligibility=eligibility,
            export_format=report_format,
        )
