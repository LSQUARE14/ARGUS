"""Task creation, listing, editing, deletion and lifecycle control endpoints."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Annotated, Self
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_runtime
from app.models.enums import ExecutionMode, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.orchestrator.runner import (
    InvalidTaskOperationError,
    RunnerOperationResult,
    RunnerOutcome,
    TaskNotFoundError,
)
from app.runtime import (
    AppRuntime,
    invalidate_chart_scopes,
    remove_chart_cache_directory,
)
from app.schemas.scanner import ToolExecutionConfig
from app.schemas.task import TaskRead, TaskSummary

router = APIRouter(prefix="/api/projects", tags=["tasks"])
controls_router = APIRouter(prefix="/api/tasks", tags=["tasks"])

_TOOL_ORDER: tuple[ToolName, ...] = (
    ToolName.SUBFINDER,
    ToolName.NMAP,
    ToolName.DIRSEARCH,
    ToolName.NUCLEI,
)
_ACTIVE_TASK_STATUSES = frozenset(
    {
        TaskStatus.PENDING,
        TaskStatus.RUNNING,
        TaskStatus.PAUSING,
        TaskStatus.PAUSED,
    }
)
_EDIT_BLOCKING_STATUSES = frozenset(
    {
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


@dataclass(frozen=True)
class _ForceDeleteTaskState:
    status: TaskStatus
    runner_active: bool
    has_live_process: bool
    publication_error: str | None


class TaskCreateRequest(BaseModel):
    """Strict minimal task-creation payload."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    template_id: UUID
    targets: list[str] = Field(min_length=1)
    execution_mode: ExecutionMode = ExecutionMode.SEQUENTIAL
    chain_discovered_assets: bool = True

    @model_validator(mode="after")
    def _validate_text(self) -> Self:
        if "\x00" in self.name:
            raise ValueError("task name cannot contain null characters")
        if any("\x00" in target for target in self.targets):
            raise ValueError("task targets cannot contain null characters")
        return self


class TaskUpdateRequest(BaseModel):
    """Strict partial task update payload."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    template_id: UUID | None = None
    targets: list[str] | None = Field(default=None, min_length=1)
    execution_mode: ExecutionMode | None = None
    chain_discovered_assets: bool | None = None

    @model_validator(mode="after")
    def _validate_update_fields(self) -> Self:
        provided = self.model_fields_set
        for field_name in provided:
            if getattr(self, field_name) is None:
                raise ValueError(f"{field_name} cannot be null")
        if self.name is not None and "\x00" in self.name:
            raise ValueError("task name cannot contain null characters")
        if self.targets is not None and any("\x00" in target for target in self.targets):
            raise ValueError("task targets cannot contain null characters")
        return self


def _task_summary(
    task: ScanTask,
    resolved_config: ToolExecutionConfig,
    findings_count: int,
) -> TaskSummary:
    return TaskSummary(
        id=task.id,
        project_id=task.project_id,
        template_id=task.template_id,
        name=task.name,
        targets=list(task.targets),
        execution_mode=task.execution_mode,
        chain_discovered_assets=task.chain_discovered_assets,
        resolved_config=resolved_config,
        status=task.status,
        started_at=task.started_at,
        paused_at=task.paused_at,
        completed_at=task.completed_at,
        error_message=task.error_message,
        created_at=task.created_at,
        updated_at=task.updated_at,
        findings_count=findings_count,
    )


def _task_read(
    task: ScanTask,
    resolved_config: ToolExecutionConfig,
    findings_count: int,
) -> TaskRead:
    return TaskRead(
        id=task.id,
        project_id=task.project_id,
        template_id=task.template_id,
        name=task.name,
        targets=list(task.targets),
        execution_mode=task.execution_mode,
        chain_discovered_assets=task.chain_discovered_assets,
        resolved_config=resolved_config,
        status=task.status,
        started_at=task.started_at,
        paused_at=task.paused_at,
        completed_at=task.completed_at,
        error_message=task.error_message,
        created_at=task.created_at,
        updated_at=task.updated_at,
        findings_count=findings_count,
    )


async def _mark_task_failed(runtime: AppRuntime, task_id: UUID, detail: str) -> None:
    """Best-effort Failed transition after a launch failure."""
    try:
        async with runtime.session_factory() as session:
            task = await session.get(ScanTask, task_id)
            if task is not None:
                task.status = TaskStatus.FAILED
                task.error_message = detail
                await session.commit()
    except Exception:
        pass


@router.post(
    "/{project_id}/tasks",
    response_model=TaskRead,
    status_code=status.HTTP_201_CREATED,
)
async def create_task(
    project_id: UUID,
    payload: TaskCreateRequest,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Freeze a task configuration and launch it immediately."""
    async with runtime.session_factory() as session:
        # Serialize task creation with project deletion's final FOR UPDATE check.
        project = await session.scalar(
            select(Project)
            .where(Project.id == project_id)
            .with_for_update()
            .execution_options(autoflush=False)
        )
        if project is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Project not found",
            )

        template = await session.scalar(
            select(ScanTemplate)
            .where(ScanTemplate.id == payload.template_id)
            .with_for_update()
            .execution_options(autoflush=False)
        )
        if template is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Template not found",
            )

        config = ToolExecutionConfig.model_validate(template.tool_configs)
        enabled = [tool for tool in _TOOL_ORDER if config.for_tool(tool).enabled]
        if not enabled:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="configuration has no enabled tools",
            )

        try:
            task = ScanTask(
                project_id=project.id,
                template_id=template.id,
                name=payload.name,
                targets=list(payload.targets),
                execution_mode=payload.execution_mode,
                chain_discovered_assets=payload.chain_discovered_assets,
                resolved_config=config.model_dump(mode="json"),
                status=TaskStatus.PENDING,
            )
            session.add(task)
            await session.flush()
            await session.refresh(task)
            task_id = task.id
            for step_order, tool in enumerate(enabled):
                session.add(
                    TaskStep(
                        task_id=task.id,
                        tool_name=tool,
                        step_order=step_order,
                        input_targets=list(payload.targets),
                        status=TaskStatus.PENDING,
                        checkpoint_data={},
                    )
                )
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Template not found",
            ) from exc

    try:
        result = await runtime.runner.launch_task(task_id)
    except Exception as exc:
        detail = str(exc) or "Task launch failed"
        await _mark_task_failed(runtime, task_id, detail)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        ) from exc

    if result.outcome is not RunnerOutcome.OK:
        detail = result.detail or "Task launch failed"
        await _mark_task_failed(runtime, task_id, detail)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )

    async with runtime.session_factory() as session:
        loaded = await session.get(ScanTask, task_id)
        if loaded is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Task not found after launch",
            )
        findings_count = int(
            (await session.scalar(select(func.count(Finding.id)).where(Finding.task_id == task_id)))
            or 0
        )
        return _task_read(loaded, config, findings_count)


async def _project_task_summaries(
    runtime: AppRuntime,
    project_id: UUID,
) -> list[TaskSummary]:
    async with runtime.session_factory() as session:
        project_exists = await session.scalar(
            select(Project.id).where(Project.id == project_id).execution_options(autoflush=False)
        )
        if project_exists is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Project not found",
            )
        findings_count = (
            select(func.count(Finding.id))
            .where(Finding.task_id == ScanTask.id)
            .correlate(ScanTask)
            .scalar_subquery()
            .label("findings_count")
        )
        statement = (
            select(
                ScanTask.id,
                ScanTask.project_id,
                ScanTask.template_id,
                ScanTask.name,
                ScanTask.targets,
                ScanTask.execution_mode,
                ScanTask.chain_discovered_assets,
                ScanTask.resolved_config,
                ScanTask.status,
                ScanTask.started_at,
                ScanTask.paused_at,
                ScanTask.completed_at,
                ScanTask.error_message,
                ScanTask.created_at,
                ScanTask.updated_at,
                findings_count,
            )
            .where(ScanTask.project_id == project_id)
            .order_by(ScanTask.created_at.desc(), ScanTask.id.desc())
            .execution_options(autoflush=False)
        )
        rows = (await session.execute(statement)).mappings().all()
        return [TaskSummary.model_validate(row) for row in rows]


@router.get("/{project_id}/tasks", response_model=list[TaskSummary])
async def list_project_tasks(
    project_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> list[TaskSummary]:
    """List stored tasks for a project, newest first."""
    return await _project_task_summaries(runtime, project_id)


async def _load_task_read(runtime: AppRuntime, task_id: UUID) -> TaskRead:
    """Load a task with its resolved config and findings count, or raise 404."""
    async with runtime.session_factory() as session:
        task = await session.get(ScanTask, task_id)
        if task is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Task not found",
            )
        findings_count = int(
            (await session.scalar(select(func.count(Finding.id)).where(Finding.task_id == task_id)))
            or 0
        )
        config = ToolExecutionConfig.model_validate(task.resolved_config)
        return _task_read(task, config, findings_count)


def _raise_for_outcome(result: RunnerOperationResult) -> None:
    """Map a non-OK runner outcome to the matching HTTP error."""
    if result.outcome is RunnerOutcome.OK:
        return
    if result.outcome is RunnerOutcome.NOT_FOUND:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )
    if result.outcome is RunnerOutcome.INVALID_STATE:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=result.detail or "Invalid task state",
        )
    if result.outcome in {
        RunnerOutcome.STOP_INCOMPLETE,
        RunnerOutcome.RECOVERY_REQUIRED,
    }:
        detail = result.detail or (
            "Task stop incomplete"
            if result.outcome is RunnerOutcome.STOP_INCOMPLETE
            else "Task requires recovery"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=result.detail or "Task operation failed",
    )


async def _control_task(
    task_id: UUID,
    runtime: AppRuntime,
    operation: str,
) -> TaskRead:
    method = getattr(runtime.runner, operation)
    result = await method(task_id)
    _raise_for_outcome(result)
    return await _load_task_read(runtime, task_id)


async def _task_step_ids(session: AsyncSession, task_id: UUID) -> list[UUID]:
    rows = (
        await session.scalars(
            select(TaskStep.id)
            .where(TaskStep.task_id == task_id)
            .execution_options(autoflush=False)
        )
    ).all()
    return list(rows)


async def _task_has_live_process(
    runtime: AppRuntime,
    session: AsyncSession,
    task_id: UUID,
) -> bool:
    step_ids = await _task_step_ids(session, task_id)
    registered_steps = set(runtime.runner.process_manager.registered_step_ids())
    return any(step_id in registered_steps for step_id in step_ids)


async def _force_delete_task_state(
    runtime: AppRuntime,
    task_id: UUID,
) -> _ForceDeleteTaskState | None:
    """Snapshot task, runner and process state under the runner task lock."""
    async with runtime.runner.task_lock(task_id):
        async with runtime.session_factory() as session:
            task = await session.get(ScanTask, task_id)
            if task is None:
                return None
            task_status = task.status
            step_ids = await _task_step_ids(session, task_id)
        registered_steps = set(runtime.runner.process_manager.registered_step_ids())
        return _ForceDeleteTaskState(
            status=task_status,
            runner_active=task_id in set(runtime.runner.active_task_ids()),
            has_live_process=any(step_id in registered_steps for step_id in step_ids),
            publication_error=runtime.runner.task_publication_error(task_id),
        )


async def _stop_task_for_delete(runtime: AppRuntime, task_id: UUID) -> None:
    try:
        result = await runtime.runner.stop_task(task_id)
    except Exception as exc:
        detail = str(exc) or "Task stop failed"
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        ) from exc
    if result.outcome is RunnerOutcome.OK:
        return
    if result.outcome is RunnerOutcome.NOT_FOUND:
        return
    if (
        result.outcome is RunnerOutcome.INVALID_STATE
        and result.task_status in _TERMINAL_TASK_STATUSES
    ):
        return
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=result.detail or "Task stop failed",
    )


async def _cleanup_task_processes(
    runtime: AppRuntime,
    session: AsyncSession,
    task_id: UUID,
) -> None:
    for _attempt in range(2):
        step_ids = await _task_step_ids(session, task_id)
        registered_steps = set(runtime.runner.process_manager.registered_step_ids())
        live_step_ids = [step_id for step_id in step_ids if step_id in registered_steps]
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
    step_ids = await _task_step_ids(session, task_id)
    registered_steps = set(runtime.runner.process_manager.registered_step_ids())
    if any(step_id in registered_steps for step_id in step_ids):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Task still has live task processes",
        )


async def _invalidate_task_delete(
    runtime: AppRuntime,
    task_id: UUID,
    project_id: UUID,
) -> None:
    await invalidate_chart_scopes(
        runtime,
        [("project", project_id), ("global", None)],
    )
    runtime.task_feed.invalidate_task(task_id)
    remove_chart_cache_directory(runtime, "task", task_id)


@controls_router.get("/{task_id}", response_model=TaskRead)
async def get_task(
    task_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Return one stored task with its findings count or 404."""
    return await _load_task_read(runtime, task_id)


@controls_router.patch("/{task_id}", response_model=TaskRead)
async def update_task(
    task_id: UUID,
    payload: TaskUpdateRequest,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Edit a non-active stored task while preserving steps and findings."""
    provided = payload.model_fields_set
    async with runtime.runner.task_lock(task_id), runtime.session_factory() as session:
        # Preserve the Task not found precedence without taking a row lock before
        # the template lock (template -> task row prevents delete deadlocks).
        task_exists = await session.scalar(
            select(ScanTask.id).where(ScanTask.id == task_id).execution_options(autoflush=False)
        )
        if task_exists is None:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Task not found",
            )

        template: ScanTemplate | None = None
        config: ToolExecutionConfig | None = None
        if "template_id" in provided and payload.template_id is not None:
            template = await session.scalar(
                select(ScanTemplate)
                .where(ScanTemplate.id == payload.template_id)
                .with_for_update()
                .execution_options(autoflush=False)
            )
            if template is None:
                await session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Template not found",
                )
            config = ToolExecutionConfig.model_validate(template.tool_configs)
            enabled = [tool for tool in _TOOL_ORDER if config.for_tool(tool).enabled]
            if not enabled:
                await session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="configuration has no enabled tools",
                )

        task = await session.get(ScanTask, task_id, with_for_update=True)
        if task is None:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Task not found",
            )
        step_ids = await _task_step_ids(session, task_id)
        registered_steps = set(runtime.runner.process_manager.registered_step_ids())
        runner_active = set(runtime.runner.active_task_ids())
        if (
            task.status in _EDIT_BLOCKING_STATUSES
            or task_id in runner_active
            or any(step_id in registered_steps for step_id in step_ids)
        ):
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Active tasks cannot be edited",
            )

        if template is not None and config is not None:
            task.template_id = template.id
            task.resolved_config = config.model_dump(mode="json")

        if "name" in provided and payload.name is not None:
            task.name = payload.name
        if "targets" in provided and payload.targets is not None:
            task.targets = list(payload.targets)
        if "execution_mode" in provided and payload.execution_mode is not None:
            task.execution_mode = payload.execution_mode
        if "chain_discovered_assets" in provided and payload.chain_discovered_assets is not None:
            task.chain_discovered_assets = payload.chain_discovered_assets

        try:
            await session.flush()
            await session.refresh(task)
            findings_count = int(
                (
                    await session.scalar(
                        select(func.count(Finding.id)).where(Finding.task_id == task_id)
                    )
                )
                or 0
            )
            resolved_config = ToolExecutionConfig.model_validate(task.resolved_config)
            response = _task_read(task, resolved_config, findings_count)
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Template not found",
            ) from exc
        return response


@controls_router.delete("/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_task(
    task_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
    force: bool = False,
) -> Response:
    """Delete a task, refusing active work unless force-stopped first."""
    if not force:
        async with runtime.runner.task_lock(task_id), runtime.session_factory() as session:
            task = await session.scalar(
                select(ScanTask)
                .where(ScanTask.id == task_id)
                .with_for_update()
                .execution_options(autoflush=False)
            )
            if task is None:
                await session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Task not found",
                )
            runner_active = set(runtime.runner.active_task_ids())
            active = (
                task.status in _ACTIVE_TASK_STATUSES
                or task_id in runner_active
                or await _task_has_live_process(runtime, session, task_id)
            )
            if active:
                task_status = task.status
                await session.rollback()
                return JSONResponse(
                    status_code=status.HTTP_409_CONFLICT,
                    content={
                        "detail": "Task has active work",
                        "task_id": str(task_id),
                        "task_status": task_status.value,
                        "active_task_count": 1,
                        "active_task_ids": [str(task_id)],
                    },
                )
            project_id = task.project_id
            await session.delete(task)
            await session.commit()
        await _invalidate_task_delete(runtime, task_id, project_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    for attempt in range(_FORCE_DELETE_ATTEMPTS):
        state = await _force_delete_task_state(runtime, task_id)
        if state is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Task not found",
            )
        if state.publication_error is not None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=state.publication_error,
            )
        if state.status in _STOPPABLE_TASK_STATUSES or (
            state.runner_active and state.status is not TaskStatus.PENDING
        ):
            await _stop_task_for_delete(runtime, task_id)

        async with runtime.session_factory() as session:
            await _cleanup_task_processes(runtime, session, task_id)

        delete_ready = False
        async with runtime.runner.task_lock(task_id), runtime.session_factory() as session:
            task = await session.scalar(
                select(ScanTask)
                .where(ScanTask.id == task_id)
                .with_for_update()
                .execution_options(autoflush=False)
            )
            if task is None:
                await session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Task not found",
                )
            publication_error = runtime.runner.task_publication_error(task_id)
            if publication_error is not None:
                await session.rollback()
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail=publication_error,
                )
            blocking = (
                task.status in _STOPPABLE_TASK_STATUSES
                or task_id in set(runtime.runner.active_task_ids())
                or await _task_has_live_process(runtime, session, task_id)
            )
            if blocking:
                await session.rollback()
            else:
                project_id = task.project_id
                await session.delete(task)
                await session.commit()
                delete_ready = True
        if not delete_ready:
            if attempt + 1 < _FORCE_DELETE_ATTEMPTS:
                await asyncio.sleep(_FORCE_DELETE_RETRY_DELAY_SECONDS)
                continue
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Task delete could not complete because active work remained",
            )
        await _invalidate_task_delete(runtime, task_id, project_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Task delete could not complete because active work remained",
    )


@controls_router.post("/{task_id}/pause", response_model=TaskRead)
async def pause_task(
    task_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Pause a running task."""
    return await _control_task(task_id, runtime, "pause_task")


@controls_router.post("/{task_id}/stop", response_model=TaskRead)
async def stop_task(
    task_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Stop a task."""
    return await _control_task(task_id, runtime, "stop_task")


@controls_router.post("/{task_id}/resume", response_model=TaskRead)
async def resume_task(
    task_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Resume a paused or stopped task."""
    return await _control_task(task_id, runtime, "resume_task")


@controls_router.post(
    "/{task_id}/restart",
    response_model=TaskRead,
    status_code=status.HTTP_201_CREATED,
)
async def restart_task(
    task_id: UUID,
    runtime: Annotated[AppRuntime, Depends(get_runtime)],
) -> TaskRead:
    """Clone a terminal/halted task from its frozen config and launch it."""
    try:
        new_task_id = await runtime.runner.restart_task(task_id)
    except TaskNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        ) from exc
    except InvalidTaskOperationError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc) or "Invalid task state",
        ) from exc

    try:
        result = await runtime.runner.launch_task(new_task_id)
    except Exception as exc:
        detail = str(exc) or "Task launch failed"
        await _mark_task_failed(runtime, new_task_id, detail)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        ) from exc

    if result.outcome is not RunnerOutcome.OK:
        detail = result.detail or "Task launch failed"
        await _mark_task_failed(runtime, new_task_id, detail)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        )

    return await _load_task_read(runtime, new_task_id)
