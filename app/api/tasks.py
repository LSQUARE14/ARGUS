"""Minimal task-creation endpoint for launching a scan within a project."""

from __future__ import annotations

from typing import Annotated, Self
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, select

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
from app.runtime import AppRuntime
from app.schemas.scanner import ToolExecutionConfig
from app.schemas.task import TaskRead

router = APIRouter(prefix="/api/projects", tags=["tasks"])
controls_router = APIRouter(prefix="/api/tasks", tags=["tasks"])

_TOOL_ORDER: tuple[ToolName, ...] = (
    ToolName.SUBFINDER,
    ToolName.NMAP,
    ToolName.DIRSEARCH,
    ToolName.NUCLEI,
)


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
        project = await session.scalar(
            select(Project).where(Project.id == project_id).execution_options(autoflush=False)
        )
        if project is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Project not found",
            )

        template = await session.scalar(
            select(ScanTemplate)
            .where(ScanTemplate.id == payload.template_id)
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
        task_id = task.id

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
