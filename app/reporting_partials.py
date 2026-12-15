"""Read-only task findings HTMX partial over stored finding rows.

The route is standalone until the production template gate is satisfied. It
reuses the accepted read-only stored-finding query helper to return one
deterministic page for an existing persisted task, rendered from an injected
``Jinja2Templates`` dependency with a flattened typed context.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BeforeValidator
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request
from starlette.templating import Jinja2Templates

from app.db.session import get_db
from app.models.enums import Severity, ToolName
from app.models.task import ScanTask
from app.reporting_findings import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    executed_task_findings_scope,
    query_findings_page,
)
from app.schemas.finding import FindingFilterParams, PaginatedFindings
from app.schemas.ui import FindingsTableViewModel

__all__ = [
    "TEMPLATES_DIR",
    "TEMPLATE_NAME",
    "get_findings_filters",
    "get_templates",
    "router",
]

TEMPLATES_DIR: Final[Path] = Path(__file__).resolve().parent / "templates"
TEMPLATE_NAME: Final[str] = "partials/findings_table.html"
_SET_TRANSACTION_SQL: Final[str] = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"

router = APIRouter(tags=["partials"])


def _blank_to_none(value: object) -> object:
    """Normalize blank form values while leaving non-strings to Pydantic."""
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return value


def get_templates() -> Jinja2Templates:
    """Return templates rooted at ``app/templates`` with HTML autoescaping."""
    environment = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    return Jinja2Templates(env=environment)


def get_findings_filters(
    tool: Annotated[ToolName | None, BeforeValidator(_blank_to_none), Query()] = None,
    severity: Annotated[Severity | None, BeforeValidator(_blank_to_none), Query()] = None,
    q: Annotated[str | None, BeforeValidator(_blank_to_none), Query()] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int | None, Query(ge=1, le=MAX_PAGE_SIZE)] = None,
) -> FindingFilterParams:
    """Validate query parameters, normalizing blank optional form values to None."""
    return FindingFilterParams(
        tool=tool,
        severity=severity,
        q=q,
        page=page,
        page_size=DEFAULT_PAGE_SIZE if page_size is None else page_size,
    )


async def _read_task_findings_page(
    session: AsyncSession,
    task_id: UUID,
    filters: FindingFilterParams,
) -> PaginatedFindings:
    """Read one task findings page in one read-only repeatable-read transaction.

    The transaction is ended with a rollback before this helper returns, which
    releases the PostgreSQL snapshot and connection before template rendering
    and response sending. Autoflush is disabled for the whole read because
    installed SQLAlchemy always autoflushes Core statements; statements also
    carry ``autoflush=False`` explicitly, and rolling back never flushes.
    """
    try:
        with session.no_autoflush:
            await session.execute(text(_SET_TRANSACTION_SQL).execution_options(autoflush=False))
            project_id = await session.scalar(
                select(ScanTask.project_id)
                .where(ScanTask.id == task_id)
                .execution_options(autoflush=False)
            )
            if project_id is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Task not found",
                )
            return await query_findings_page(
                session, filters, scope=executed_task_findings_scope(task_id, project_id)
            )
    finally:
        await session.rollback()


@router.get("/partials/tasks/{task_id}/findings", response_class=HTMLResponse)
async def task_findings_partial(
    request: Request,
    task_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    templates: Annotated[Jinja2Templates, Depends(get_templates)],
    filters: Annotated[FindingFilterParams, Depends(get_findings_filters)],
) -> HTMLResponse:
    """Render one filtered, paginated task findings table partial."""
    findings_page = await _read_task_findings_page(session, task_id, filters)
    view_model = FindingsTableViewModel(
        task_id=task_id,
        findings_page=findings_page,
        filters=filters,
    )
    context: dict[str, Any] = {
        "task_id": view_model.task_id,
        "findings_page": view_model.findings_page,
        "filters": view_model.filters,
        "request": request,
    }
    return templates.TemplateResponse(
        request=request,
        name=TEMPLATE_NAME,
        context=context,
    )
