"""Terminal-only JSON and CSV export routes over stored findings."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status

from app.analytics.exporter import (
    ExportFormat,
    ExportIneligibleError,
    ExportScope,
    ExportScopeNotFoundError,
    ExportService,
)
from app.db import session as db_session

router = APIRouter(tags=["exports"])

_NOT_FOUND_DETAIL: dict[ExportScope, str] = {
    ExportScope.TASK: "Task not found",
    ExportScope.PROJECT: "Project not found",
}


def get_export_service() -> ExportService:
    """Build the export service from the application session factory.

    Tests override this dependency with a service bound to the isolated test
    database, matching the existing reporting route dependency overrides.
    """
    return ExportService(db_session.async_session_maker)


async def _prepare_export(
    service: ExportService,
    scope_type: ExportScope,
    scope_id: UUID,
    export_format: ExportFormat,
) -> Response:
    """Run eligibility and snapshot preparation before any response headers."""
    try:
        download = await service.prepare(scope_type, scope_id, export_format)
    except ExportScopeNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=_NOT_FOUND_DETAIL[exc.scope_type],
        ) from None
    except ExportIneligibleError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from None
    return download.as_response()


@router.get("/api/tasks/{task_id}/export")
async def export_task(
    task_id: UUID,
    export_format: Annotated[ExportFormat, Query(alias="format")],
    service: Annotated[ExportService, Depends(get_export_service)],
) -> Response:
    """Stream one terminal task's stored findings as JSON or CSV."""
    return await _prepare_export(service, ExportScope.TASK, task_id, export_format)


@router.get("/api/projects/{project_id}/export")
async def export_project(
    project_id: UUID,
    export_format: Annotated[ExportFormat, Query(alias="format")],
    service: Annotated[ExportService, Depends(get_export_service)],
) -> Response:
    """Stream one terminal project's stored findings as JSON or CSV."""
    return await _prepare_export(service, ExportScope.PROJECT, project_id, export_format)
