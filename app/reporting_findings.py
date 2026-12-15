"""Read-only paginated stored-finding queries for reporting views.

The shared query serves both the global dashboard findings list and the
task-scoped findings page/HTMX partial. It reads persisted ``findings`` rows
through the caller's ``AsyncSession`` only: statements disable implicit
autoflush, and the helper never writes, flushes, commits, or rolls back.

Scope, caller responsibilities, and page semantics:

* By default, ``task_id=None`` reads findings across all projects and tasks.
  A UUID restricts the read to findings belonging to that exact task. Callers
  can apply a narrower SQL scope and own any task-existence check.
* ``tool`` and ``severity`` match exactly. ``q`` matches a case-insensitive
  literal substring of ``title`` or ``target``; LIKE wildcards in the query
  text are escaped so ``%``, ``_``, and ``\\`` match literally.
* Filters combine with AND. Ordering is ``(discovered_at DESC, id DESC)``,
  which is total because ``id`` is unique, so repeated reads of an unchanged
  dataset have deterministic order and page boundaries.
* A page beyond the final page returns an empty ``items`` list with the
  requested ``page`` and unchanged ``total``/``pages`` metadata. The computed
  offset is only sent to PostgreSQL when it is less than ``total``, keeping
  arbitrarily large requested pages safe without integer overflow.
* The count and item statements are separate reads; concurrent commits between
  them can make page metadata and items observe different committed states.
  Callers needing one read boundary must provide their own transaction/snapshot
  around both statements, as the later reporting handlers decide.
"""

from __future__ import annotations

from typing import Final
from uuid import UUID

from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.models.finding import Finding
from app.models.step import TaskStep
from app.schemas.finding import FindingFilterParams, FindingRead, PaginatedFindings

__all__ = [
    "DEFAULT_PAGE_SIZE",
    "MAX_PAGE_SIZE",
    "executed_task_findings_scope",
    "query_findings_page",
]

DEFAULT_PAGE_SIZE: Final[int] = 50
MAX_PAGE_SIZE: Final[int] = 200
_LIKE_ESCAPE: Final[str] = "\\"


def executed_task_findings_scope(
    task_id: UUID, project_id: UUID | InstrumentedAttribute[UUID]
) -> ColumnElement[bool]:
    """Require matching ownership and persisted evidence that the step launched.

    The runner records ``started_at`` after launch and keeps it at teardown.
    A saved process ID/group or exit code also records an invocation. A status,
    finish timestamp, or checkpoint alone can be recorded without a launch.
    """
    executed_steps = select(TaskStep.id).where(
        TaskStep.task_id == task_id,
        or_(
            TaskStep.started_at.is_not(None),
            TaskStep.pid > 0,
            TaskStep.pgid > 0,
            TaskStep.exit_code.is_not(None),
        ),
    )
    return (
        (Finding.task_id == task_id)
        & (Finding.project_id == project_id)
        & Finding.step_id.in_(executed_steps)
    )


def _escape_like(value: str) -> str:
    """Escape PostgreSQL LIKE metacharacters so query text matches literally."""
    return (
        value.replace(_LIKE_ESCAPE, _LIKE_ESCAPE * 2)
        .replace("%", f"{_LIKE_ESCAPE}%")
        .replace("_", f"{_LIKE_ESCAPE}_")
    )


def _validated_filters(filters: FindingFilterParams | None) -> FindingFilterParams:
    """Return a bounded, validated copy of the caller's filter parameters."""
    if filters is None:
        return FindingFilterParams()
    return FindingFilterParams.model_validate(filters.model_dump())


def _conditions(task_id: UUID | None, filters: FindingFilterParams) -> list[ColumnElement[bool]]:
    conditions: list[ColumnElement[bool]] = []
    if task_id is not None:
        conditions.append(Finding.task_id == task_id)
    if filters.tool is not None:
        conditions.append(Finding.tool_name == filters.tool)
    if filters.severity is not None:
        conditions.append(Finding.severity == filters.severity)
    if filters.q is not None:
        pattern = f"%{_escape_like(filters.q)}%"
        conditions.append(
            or_(
                Finding.title.ilike(pattern, escape=_LIKE_ESCAPE),
                Finding.target.ilike(pattern, escape=_LIKE_ESCAPE),
            )
        )
    return conditions


async def query_findings_page(
    session: AsyncSession,
    filters: FindingFilterParams | None = None,
    *,
    task_id: UUID | None = None,
    scope: ColumnElement[bool] | None = None,
) -> PaginatedFindings:
    """Return one deterministic stored-findings page for the requested scope.

    A concrete ``task_id`` limits results by task ID. An explicit ``scope``
    can constrain both the count and the rows further. The page contains
    complete ``FindingRead`` rows and filtered pagination metadata.
    """
    params = _validated_filters(filters)
    if params.q is not None and "\x00" in params.q:
        # PostgreSQL text values cannot contain NUL, so this literal query can
        # never match a stored title or target and must not reach the driver.
        return PaginatedFindings(
            items=[],
            total=0,
            page=params.page,
            page_size=params.page_size,
            pages=0,
        )

    conditions = _conditions(task_id, params)
    if scope is not None:
        conditions.append(scope)
    count_statement = (
        select(func.count(Finding.id)).where(*conditions).execution_options(autoflush=False)
    )
    total = int((await session.scalar(count_statement)) or 0)
    pages = (total + params.page_size - 1) // params.page_size
    offset = (params.page - 1) * params.page_size
    items: list[FindingRead] = []

    if offset < total:
        rows = (
            await session.execute(
                select(
                    Finding.id,
                    Finding.task_id,
                    Finding.project_id,
                    Finding.step_id,
                    Finding.tool_name,
                    Finding.finding_type,
                    Finding.target,
                    Finding.title,
                    Finding.severity,
                    Finding.port,
                    Finding.protocol,
                    Finding.url,
                    Finding.status_code,
                    Finding.details,
                    Finding.raw_line,
                    Finding.dedup_key,
                    Finding.discovered_at,
                )
                .where(*conditions)
                .order_by(Finding.discovered_at.desc(), Finding.id.desc())
                .offset(offset)
                .limit(params.page_size)
                .execution_options(autoflush=False)
            )
        ).all()
        items = [FindingRead.model_validate(dict(row._mapping)) for row in rows]

    return PaginatedFindings(
        items=items,
        total=total,
        page=params.page,
        page_size=params.page_size,
        pages=pages,
    )
