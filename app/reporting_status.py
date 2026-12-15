"""Read-only stored task/step status partial for reporting views.

This standalone router owns ``GET /partials/tasks/{task_id}/status`` and
renders the documented ``partials/task_controls.html`` template. It exposes an
injectable Jinja2 template provider so tests can render the exact partial
through an in-memory ``DictLoader`` without creating production UI files.

The rendered context is the public `TaskControlsViewModel` flattened as
``task``, ``steps``, ``allowed_actions``, ``can_export``, and ``request``:

* ``task`` is a typed `TaskRead` built from stored columns. Its
  ``findings_count`` includes findings from executed steps of the task.
* ``steps`` are typed `StepRead` rows ordered by stored
  ``(step_order ASC, id ASC)``. Their stored statuses are returned unchanged.
* ``allowed_actions`` is derived from ``TaskStateMachine.allowed_actions``
  for the task (using ordered stored step statuses) and for each step (using
  its own status as the single child status, matching runner deltas). The
  partial renders status metadata only and exposes no execution capability.
* ``can_export`` is derived from the stored task status in the same read using
  `TERMINAL_EXPORT_STATUSES` (``Completed``, ``Stopped``, ``Failed``).

Task, ordered steps, and finding count are read with one SQL statement, so all
context values share a single PostgreSQL statement snapshot. Statements disable
implicit autoflush and this module never writes, flushes, commits, or rolls
back. The read-only database dependency is function-scoped, so the caller's
session/transaction ends before the rendered HTML response is transported to a
potentially slow client. The partial template renders display status fields
only; PID/PGID, checkpoint data, and frozen tool configuration stay out of HTML.
"""

from __future__ import annotations

from typing import Annotated, Any, Final
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics.exporter import TERMINAL_EXPORT_STATUSES
from app.db.session import get_db
from app.models.finding import Finding
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_findings import executed_task_findings_scope
from app.reporting_task_snapshot import step_allowed_actions, task_allowed_actions
from app.schemas.task import StepRead, TaskRead
from app.schemas.ui import TaskControlsViewModel

__all__ = [
    "get_templates",
    "router",
    "task_status_partial",
]

_TASK_CONTROLS_TEMPLATE: Final[str] = "partials/task_controls.html"

router = APIRouter(tags=["partials"])

_DEFAULT_TEMPLATES: Final[Jinja2Templates] = Jinja2Templates(directory="app/templates")


def get_templates() -> Jinja2Templates:
    """Return the Jinja2 environment used to render the status partial.

    Tests override this dependency with an in-memory, autoescaping loader
    without creating or modifying production ``app/templates`` files.
    """
    return _DEFAULT_TEMPLATES


def _read_statement(task_id: UUID) -> Select[Any]:
    """Build one statement reading the task, ordered steps, and finding count."""
    # The scope compares against the persisted project column in the outer task row.
    scope = executed_task_findings_scope(task_id, ScanTask.project_id)
    findings_count = (
        select(func.count(Finding.id))
        .where(scope)
        # Keep the executed step projection independent of the outer display join.
        .correlate(ScanTask)
        .scalar_subquery()
        .label("task_findings_count")
    )
    return (
        select(
            ScanTask.id.label("task_id"),
            ScanTask.project_id.label("task_project_id"),
            ScanTask.template_id.label("task_template_id"),
            ScanTask.name.label("task_name"),
            ScanTask.targets.label("task_targets"),
            ScanTask.execution_mode.label("task_execution_mode"),
            ScanTask.chain_discovered_assets.label("task_chain_discovered_assets"),
            ScanTask.resolved_config.label("task_resolved_config"),
            ScanTask.status.label("task_status"),
            ScanTask.started_at.label("task_started_at"),
            ScanTask.paused_at.label("task_paused_at"),
            ScanTask.completed_at.label("task_completed_at"),
            ScanTask.error_message.label("task_error_message"),
            ScanTask.created_at.label("task_created_at"),
            ScanTask.updated_at.label("task_updated_at"),
            findings_count,
            TaskStep.id.label("step_id"),
            TaskStep.task_id.label("step_task_id"),
            TaskStep.tool_name.label("step_tool_name"),
            TaskStep.step_order.label("step_step_order"),
            TaskStep.input_targets.label("step_input_targets"),
            TaskStep.status.label("step_status"),
            TaskStep.pid.label("step_pid"),
            TaskStep.pgid.label("step_pgid"),
            TaskStep.checkpoint_data.label("step_checkpoint_data"),
            TaskStep.started_at.label("step_started_at"),
            TaskStep.finished_at.label("step_finished_at"),
            TaskStep.exit_code.label("step_exit_code"),
            TaskStep.error_message.label("step_error_message"),
        )
        .select_from(ScanTask)
        .outerjoin(TaskStep, TaskStep.task_id == ScanTask.id)
        .where(ScanTask.id == task_id)
        .order_by(
            TaskStep.step_order.asc().nulls_last(),
            TaskStep.id.asc().nulls_last(),
        )
        .execution_options(autoflush=False)
    )


async def _load_task_status(
    session: AsyncSession,
    task_id: UUID,
) -> tuple[TaskRead, list[StepRead]] | None:
    """Return the stored task and its ordered steps, or ``None`` when missing."""
    rows = (await session.execute(_read_statement(task_id))).all()
    if not rows:
        return None

    task_row = rows[0]._mapping
    task = TaskRead(
        id=task_row["task_id"],
        project_id=task_row["task_project_id"],
        template_id=task_row["task_template_id"],
        name=task_row["task_name"],
        targets=task_row["task_targets"],
        execution_mode=task_row["task_execution_mode"],
        chain_discovered_assets=task_row["task_chain_discovered_assets"],
        resolved_config=task_row["task_resolved_config"],
        status=task_row["task_status"],
        started_at=task_row["task_started_at"],
        paused_at=task_row["task_paused_at"],
        completed_at=task_row["task_completed_at"],
        error_message=task_row["task_error_message"],
        created_at=task_row["task_created_at"],
        updated_at=task_row["task_updated_at"],
        findings_count=int(task_row["task_findings_count"] or 0),
    )

    steps: list[StepRead] = []
    for row in rows:
        step_row = row._mapping
        if step_row["step_id"] is None:
            continue
        steps.append(
            StepRead(
                id=step_row["step_id"],
                task_id=step_row["step_task_id"],
                tool_name=step_row["step_tool_name"],
                step_order=step_row["step_step_order"],
                input_targets=step_row["step_input_targets"],
                status=step_row["step_status"],
                pid=step_row["step_pid"],
                pgid=step_row["step_pgid"],
                checkpoint_data=step_row["step_checkpoint_data"],
                started_at=step_row["step_started_at"],
                finished_at=step_row["step_finished_at"],
                exit_code=step_row["step_exit_code"],
                error_message=step_row["step_error_message"],
                allowed_actions=step_allowed_actions(step_row["step_status"]),
            )
        )
    return task, steps


def _build_view_model(
    task: TaskRead,
    steps: list[StepRead],
) -> TaskControlsViewModel:
    """Derive authoritative export eligibility from the stored task status."""
    return TaskControlsViewModel(
        task=task,
        steps=steps,
        allowed_actions=task_allowed_actions(task.status, steps),
        can_export=task.status in TERMINAL_EXPORT_STATUSES,
    )


@router.get("/partials/tasks/{task_id}/status", response_class=HTMLResponse)
async def task_status_partial(
    task_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db, scope="function")],
    templates: Annotated[Jinja2Templates, Depends(get_templates)],
) -> HTMLResponse:
    """Render stored task and per-step status badges without live controls."""
    loaded = await _load_task_status(session, task_id)
    if loaded is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )
    task, steps = loaded
    view_model = _build_view_model(task, steps)
    context: dict[str, Any] = {
        "task": view_model.task,
        "steps": view_model.steps,
        "allowed_actions": view_model.allowed_actions,
        "can_export": view_model.can_export,
        "request": request,
    }
    return templates.TemplateResponse(
        request=request,
        name=_TASK_CONTROLS_TEMPLATE,
        context=context,
    )
