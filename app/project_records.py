"""Standalone typed CRUD for passive Project records.

The router owns stored project metadata only. It never creates or controls
scan tasks, configures scanners, executes discovered assets, or contacts
targets. ``targets`` values are stored verbatim as inert text, and
``authorized_confirmed`` is display-only: requests cannot enable it through
this API and updates preserve the stored value.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Annotated, Self, cast
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import ConfigDict, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.enums import TaskStatus
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.orchestrator.runner import RunnerOutcome
from app.runtime import (
    AppRuntime,
    invalidate_chart_scopes,
    remove_chart_cache_directory,
)
from app.schemas.project import ProjectCreate, ProjectRead, ProjectUpdate

router = APIRouter(prefix="/api/projects", tags=["projects"])

_PROJECT_NOT_FOUND = "Project not found"
_AUTHORIZATION_ERROR = "authorized_confirmed cannot be enabled through this API"
_ACTIVE_TASK_STATUSES = frozenset(
    {
        TaskStatus.PENDING,
        TaskStatus.RUNNING,
        TaskStatus.PAUSING,
        TaskStatus.PAUSED,
    }
)
_STOPPABLE_TASK_STATUSES = frozenset(
    {
        TaskStatus.RUNNING,
        TaskStatus.PAUSING,
        TaskStatus.PAUSED,
    }
)
_TERMINAL_TASK_STATUSES = frozenset(
    {
        TaskStatus.STOPPED,
        TaskStatus.COMPLETED,
        TaskStatus.FAILED,
    }
)
_FORCE_DELETE_ATTEMPTS = 5
_FORCE_DELETE_RETRY_DELAY_SECONDS = 0.05


def _validate_project_text(
    name: str | None, description: str | None, targets: list[str] | None
) -> None:
    if any(
        value is not None and "\x00" in value for value in (name, description, *(targets or ()))
    ):
        raise ValueError("project text cannot contain null characters")


class ProjectRecordCreate(ProjectCreate):
    """Strict project creation payload with display-only authorization."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _validate_create_fields(self) -> Self:
        if self.authorized_confirmed:
            raise ValueError(_AUTHORIZATION_ERROR)
        _validate_project_text(self.name, self.description, self.targets)
        return self


class ProjectRecordUpdate(ProjectUpdate):
    """Strict partial update payload that preserves stored authorization."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _validate_update_fields(self) -> Self:
        provided = self.model_fields_set
        if "name" in provided and self.name is None:
            raise ValueError("name cannot be null")
        if "targets" in provided and self.targets is None:
            raise ValueError("targets cannot be null")
        if self.authorized_confirmed:
            raise ValueError(_AUTHORIZATION_ERROR)
        _validate_project_text(self.name, self.description, self.targets)
        return self


def _project_not_found() -> HTTPException:
    """Build the uniform unknown-project response."""
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=_PROJECT_NOT_FOUND,
    )


@router.get("", response_model=list[ProjectRead])
async def list_project_records(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[ProjectRead]:
    """List stored project records in deterministic name/id order."""
    statement = (
        select(Project)
        .order_by(Project.name.asc(), Project.id.asc())
        .execution_options(autoflush=False)
    )
    projects = (await session.scalars(statement)).all()
    return [ProjectRead.model_validate(project) for project in projects]


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
async def create_project_record(
    payload: ProjectRecordCreate,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ProjectRead:
    """Store one passive project record with authorization forced off."""
    project = Project(
        name=payload.name,
        description=payload.description,
        # Store the supplied targets as inert JSONB text.
        targets=list(payload.targets),
        authorized_confirmed=False,
    )
    session.add(project)
    await session.flush()
    await session.refresh(project)
    await session.commit()
    return ProjectRead.model_validate(project)


@router.get("/{project_id}", response_model=ProjectRead)
async def get_project_record(
    project_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ProjectRead:
    """Read one stored project record or return 404."""
    statement = select(Project).where(Project.id == project_id).execution_options(autoflush=False)
    project = await session.scalar(statement)
    if project is None:
        raise _project_not_found()
    return ProjectRead.model_validate(project)


@router.patch("/{project_id}", response_model=ProjectRead)
async def update_project_record(
    project_id: UUID,
    payload: ProjectRecordUpdate,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ProjectRead:
    """Update mutable stored metadata while preserving authorization."""
    statement = (
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(autoflush=False)
    )
    project = await session.scalar(statement)
    if project is None:
        await session.rollback()
        raise _project_not_found()

    provided = payload.model_fields_set
    if "name" in provided and payload.name is not None:
        project.name = payload.name
    if "description" in provided:
        project.description = payload.description
    if "targets" in provided and payload.targets is not None:
        project.targets = list(payload.targets)
    # ``authorized_confirmed`` is display-only: never assign the stored value.

    await session.flush()
    await session.refresh(project)
    await session.commit()
    return ProjectRead.model_validate(project)


def _runtime_for_request(request: Request) -> AppRuntime | None:
    runtime = getattr(request.app.state, "runtime", None)
    return cast("AppRuntime | None", runtime)


async def _project_task_rows(
    session: AsyncSession,
    project_id: UUID,
    *,
    lock: bool = False,
) -> list[tuple[UUID, TaskStatus]]:
    statement = (
        select(ScanTask.id, ScanTask.status)
        .where(ScanTask.project_id == project_id)
        .order_by(ScanTask.id.asc())
        .execution_options(autoflush=False)
    )
    if lock:
        statement = statement.with_for_update()
    rows = (await session.execute(statement)).all()
    return [(row[0], row[1]) for row in rows]


async def _project_step_rows(
    session: AsyncSession,
    project_id: UUID,
) -> list[tuple[UUID, UUID]]:
    statement = (
        select(TaskStep.id, TaskStep.task_id)
        .join(ScanTask, TaskStep.task_id == ScanTask.id)
        .where(ScanTask.project_id == project_id)
        .execution_options(autoflush=False)
    )
    rows = (await session.execute(statement)).all()
    return [(row[0], row[1]) for row in rows]


async def _active_project_task_ids(
    session: AsyncSession,
    project_id: UUID,
    runtime: AppRuntime | None,
) -> set[UUID]:
    task_rows = await _project_task_rows(session, project_id)
    active_ids = {
        task_id for task_id, task_status in task_rows if task_status in _ACTIVE_TASK_STATUSES
    }
    if runtime is None:
        return active_ids
    known_task_ids = {task_id for task_id, _ in task_rows}
    step_rows = await _project_step_rows(session, project_id)
    registered_steps = set(runtime.runner.process_manager.registered_step_ids())
    active_ids.update(
        task_id
        for step_id, task_id in step_rows
        if step_id in registered_steps and task_id in known_task_ids
    )
    active_ids.update(set(runtime.runner.active_task_ids()) & known_task_ids)
    return active_ids


async def _force_blocking_task_ids(
    session: AsyncSession,
    project_id: UUID,
    task_rows: list[tuple[UUID, TaskStatus]],
    runtime: AppRuntime | None,
) -> set[UUID]:
    if runtime is None:
        return {
            task_id for task_id, task_status in task_rows if task_status in _ACTIVE_TASK_STATUSES
        }
    blocking = {
        task_id for task_id, task_status in task_rows if task_status in _STOPPABLE_TASK_STATUSES
    }
    known_task_ids = {task_id for task_id, _ in task_rows}
    step_rows = await _project_step_rows(session, project_id)
    registered_steps = set(runtime.runner.process_manager.registered_step_ids())
    blocking.update(
        task_id
        for step_id, task_id in step_rows
        if step_id in registered_steps and task_id in known_task_ids
    )
    blocking.update(set(runtime.runner.active_task_ids()) & known_task_ids)
    return blocking


def _raise_for_project_publication_errors(
    runtime: AppRuntime,
    task_ids: Sequence[UUID],
) -> None:
    for task_id in task_ids:
        error = runtime.runner.task_publication_error(task_id)
        if error is not None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=error,
            )


async def _stop_active_project_tasks(
    runtime: AppRuntime,
    session: AsyncSession,
    project_id: UUID,
) -> None:
    task_rows = await _project_task_rows(session, project_id)
    await session.rollback()
    stoppable_ids = sorted(
        (task_id for task_id, task_status in task_rows if task_status in _STOPPABLE_TASK_STATUSES),
        key=str,
    )
    for task_id in stoppable_ids:
        try:
            result = await runtime.runner.stop_task(task_id)
        except Exception as exc:
            detail = str(exc) or "Task stop failed"
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=detail,
            ) from exc
        if result.outcome is RunnerOutcome.OK:
            continue
        if result.outcome is RunnerOutcome.NOT_FOUND:
            continue
        if (
            result.outcome is RunnerOutcome.INVALID_STATE
            and result.task_status in _TERMINAL_TASK_STATUSES
        ):
            continue
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=result.detail or "Task stop failed",
        )


async def _cleanup_project_processes(
    runtime: AppRuntime,
    session: AsyncSession,
    project_id: UUID,
) -> None:
    for _attempt in range(2):
        step_rows = await _project_step_rows(session, project_id)
        registered_steps = set(runtime.runner.process_manager.registered_step_ids())
        live_step_ids = [step_id for step_id, _task_id in step_rows if step_id in registered_steps]
        if not live_step_ids:
            return
        for step_id in live_step_ids:
            try:
                outcome = await runtime.runner.process_manager.stop_step(step_id)
            except Exception as exc:
                detail = str(exc) or "Task process cleanup failed"
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail=detail,
                ) from exc
            if outcome.clean_stop:
                await runtime.runner.process_manager.unregister_process(step_id)
    step_rows = await _project_step_rows(session, project_id)
    registered_steps = set(runtime.runner.process_manager.registered_step_ids())
    if any(step_id in registered_steps for step_id, _task_id in step_rows):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Project still has live task processes",
        )


async def _invalidate_project_delete(
    runtime: AppRuntime | None,
    task_ids: list[UUID],
    project_id: UUID,
) -> None:
    if runtime is None:
        return
    await invalidate_chart_scopes(runtime, [("global", None)])
    for task_id in task_ids:
        runtime.task_feed.invalidate_task(task_id)
        remove_chart_cache_directory(runtime, "task", task_id)
    remove_chart_cache_directory(runtime, "project", project_id)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project_record(
    project_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    force: bool = False,
) -> Response:
    """Delete a project and its child records, guarding active scan work."""
    runtime = _runtime_for_request(request)
    if not force:
        statement = (
            select(Project)
            .where(Project.id == project_id)
            .with_for_update()
            .execution_options(autoflush=False)
        )
        project = await session.scalar(statement)
        if project is None:
            await session.rollback()
            raise _project_not_found()

        locked_tasks = await _project_task_rows(session, project_id, lock=True)
        task_ids = [task_id for task_id, _status in locked_tasks]
        active_ids = {
            task_id for task_id, task_status in locked_tasks if task_status in _ACTIVE_TASK_STATUSES
        }
        if runtime is not None:
            step_rows = await _project_step_rows(session, project_id)
            registered_steps = set(runtime.runner.process_manager.registered_step_ids())
            known_task_ids = set(task_ids)
            active_ids.update(
                task_id
                for step_id, task_id in step_rows
                if step_id in registered_steps and task_id in known_task_ids
            )
            active_ids.update(set(runtime.runner.active_task_ids()) & known_task_ids)
        if active_ids:
            await session.rollback()
            return JSONResponse(
                status_code=status.HTTP_409_CONFLICT,
                content={
                    "detail": "Project has active work",
                    "active_task_count": len(active_ids),
                    "active_task_ids": sorted(str(task_id) for task_id in active_ids),
                },
            )

        await session.delete(project)
        await session.commit()
        await _invalidate_project_delete(runtime, task_ids, project_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    for attempt in range(_FORCE_DELETE_ATTEMPTS):
        if session.in_transaction():
            await session.rollback()
        existing_project_id = await session.scalar(
            select(Project.id).where(Project.id == project_id).execution_options(autoflush=False)
        )
        if existing_project_id is None:
            await session.rollback()
            raise _project_not_found()
        await session.rollback()
        preflight_tasks = await _project_task_rows(session, project_id)
        preflight_task_ids = [task_id for task_id, _status in preflight_tasks]
        await session.rollback()

        if runtime is None:
            active_ids = await _active_project_task_ids(session, project_id, None)
            await session.rollback()
            if active_ids:
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="Cannot force delete active project without runtime",
                )
        else:
            _raise_for_project_publication_errors(runtime, preflight_task_ids)
            await _stop_active_project_tasks(runtime, session, project_id)
            if session.in_transaction():
                await session.rollback()
            await _cleanup_project_processes(runtime, session, project_id)
            if session.in_transaction():
                await session.rollback()

        project = await session.scalar(
            select(Project)
            .where(Project.id == project_id)
            .with_for_update()
            .execution_options(autoflush=False)
        )
        if project is None:
            await session.rollback()
            raise _project_not_found()
        locked_tasks = await _project_task_rows(session, project_id, lock=True)
        task_ids = [task_id for task_id, _status in locked_tasks]
        if runtime is not None:
            for task_id in task_ids:
                publication_error = runtime.runner.task_publication_error(task_id)
                if publication_error is not None:
                    await session.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                        detail=publication_error,
                    )
        blocking_ids = await _force_blocking_task_ids(session, project_id, locked_tasks, runtime)
        if blocking_ids:
            await session.rollback()
            if attempt + 1 < _FORCE_DELETE_ATTEMPTS:
                await asyncio.sleep(_FORCE_DELETE_RETRY_DELAY_SECONDS)
                continue
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Project delete could not complete because active work remained",
            )

        await session.delete(project)
        await session.commit()
        await _invalidate_project_delete(runtime, task_ids, project_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Project delete could not complete because active work remained",
    )
