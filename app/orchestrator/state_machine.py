"""Explicit ARTEX-style lifecycle rules shared by tasks and their steps.

The machine is deliberately stateless: callers persist the new status only after
:meth:`TaskStateMachine.transition` accepts the requested edge. Row 2.1 also pins
the child-to-parent rollup precedence, the operator action vocabulary, and the
structured log fields consumed by later orchestration and logging rows.
"""

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from typing import ClassVar, Final
from uuid import UUID

from app.models.enums import TaskStatus

logger = logging.getLogger(__name__)

_TRANSITION_EVENT: Final = "state_transition"
_IDEMPOTENT_EVENT: Final = "state_transition_noop"
_INVALID_EVENT: Final = "invalid_state_transition"

# Legal status changes. Idempotent re-entry (source == target) is accepted
# separately and never mutates state. Completed and Failed have no outgoing
# edges: a restart creates a new ScanTask instead of reviving a terminal one.
_VALID_TRANSITIONS: Final[dict[TaskStatus, frozenset[TaskStatus]]] = {
    TaskStatus.PENDING: frozenset({TaskStatus.RUNNING}),
    TaskStatus.RUNNING: frozenset(
        {
            TaskStatus.PAUSING,
            # Orphan reconciliation: the container restarted while Running.
            TaskStatus.PAUSED,
            TaskStatus.STOPPED,
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
        }
    ),
    TaskStatus.PAUSING: frozenset(
        {
            TaskStatus.PAUSED,
            # Stop / finalization races may finish while the pause is in flight.
            TaskStatus.STOPPED,
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
        }
    ),
    TaskStatus.PAUSED: frozenset({TaskStatus.RUNNING, TaskStatus.STOPPED}),
    # Resume-remaining skips Completed steps and re-enters Running.
    TaskStatus.STOPPED: frozenset({TaskStatus.RUNNING}),
    TaskStatus.COMPLETED: frozenset(),
    TaskStatus.FAILED: frozenset(),
}

# Precedence when several child states are present. Pending never overrides a
# halted state. A sequential Stopped/Failed step halts the remaining Pending
# work, so those sets resolve to the halted parent here as well.
_ROLLUP_PRIORITY: Final[tuple[TaskStatus, ...]] = (
    TaskStatus.PAUSING,
    TaskStatus.RUNNING,
    TaskStatus.PAUSED,
    TaskStatus.STOPPED,
    TaskStatus.FAILED,
)

# Task-level operator actions. "restart" is advertised for terminal or halted
# tasks but is not an edge: the runner creates a fresh ScanTask. Export
# eligibility is a separate `can_export` contract and is not an action here.
_ACTIONS_BY_STATUS: Final[dict[TaskStatus, tuple[str, ...]]] = {
    TaskStatus.PENDING: (),
    TaskStatus.RUNNING: ("pause", "stop"),
    TaskStatus.PAUSING: ("stop",),
    TaskStatus.PAUSED: ("resume", "stop"),
    TaskStatus.STOPPED: (),
    TaskStatus.COMPLETED: ("restart",),
    TaskStatus.FAILED: ("restart",),
}


class InvalidTransitionError(ValueError):
    """Raised when a caller requests an edge outside the lifecycle contract."""

    def __init__(self, from_status: TaskStatus, to_status: TaskStatus) -> None:
        self.from_status = from_status
        self.to_status = to_status
        super().__init__(f"Illegal state transition: {from_status.value} -> {to_status.value}")


@dataclass(frozen=True, slots=True)
class TransitionResult:
    """Outcome of an accepted edge.

    ``changed`` is false for an idempotent same-state transition, letting the
    caller skip a duplicate database write and duplicate live publication.
    """

    from_status: TaskStatus
    to_status: TaskStatus
    changed: bool
    idempotent: bool


def _coerce_status(value: TaskStatus | str) -> TaskStatus:
    if isinstance(value, TaskStatus):
        return value
    return TaskStatus(value)


def _log_state_event(
    level: int,
    event: str,
    from_status: TaskStatus,
    to_status: TaskStatus,
    *,
    changed: bool,
    task_id: UUID | str | None,
    step_id: UUID | str | None,
) -> None:
    """Emit the shared structured-log fields pinned by row 2.1."""
    logger.log(
        level,
        "state machine event",
        extra={
            "event": event,
            "task_id": None if task_id is None else str(task_id),
            "step_id": None if step_id is None else str(step_id),
            "from_status": from_status.value,
            "to_status": to_status.value,
            "changed": changed,
        },
    )


class TaskStateMachine:
    """Stateless transition, rollup, and action rules for tasks and steps."""

    VALID_TRANSITIONS: ClassVar[dict[TaskStatus, frozenset[TaskStatus]]] = _VALID_TRANSITIONS
    ROLLUP_PRIORITY: ClassVar[tuple[TaskStatus, ...]] = _ROLLUP_PRIORITY

    @classmethod
    def can_transition(
        cls,
        from_status: TaskStatus | str,
        to_status: TaskStatus | str,
    ) -> bool:
        """Return whether the edge is accepted, including idempotent re-entry."""
        source = _coerce_status(from_status)
        target = _coerce_status(to_status)
        return source == target or target in _VALID_TRANSITIONS[source]

    @classmethod
    def transition(
        cls,
        from_status: TaskStatus | str,
        to_status: TaskStatus | str,
        *,
        task_id: UUID | str | None = None,
        step_id: UUID | str | None = None,
    ) -> TransitionResult:
        """Validate one edge and log it with the pinned structured fields.

        Idempotent same-state transitions are explicit no-ops. Every other
        illegal edge raises :class:`InvalidTransitionError` and emits a warning
        with the same field contract.
        """
        source = _coerce_status(from_status)
        target = _coerce_status(to_status)

        if source == target:
            _log_state_event(
                logging.INFO,
                _IDEMPOTENT_EVENT,
                source,
                target,
                changed=False,
                task_id=task_id,
                step_id=step_id,
            )
            return TransitionResult(
                from_status=source,
                to_status=target,
                changed=False,
                idempotent=True,
            )

        if target not in _VALID_TRANSITIONS[source]:
            _log_state_event(
                logging.WARNING,
                _INVALID_EVENT,
                source,
                target,
                changed=False,
                task_id=task_id,
                step_id=step_id,
            )
            raise InvalidTransitionError(source, target)

        _log_state_event(
            logging.INFO,
            _TRANSITION_EVENT,
            source,
            target,
            changed=True,
            task_id=task_id,
            step_id=step_id,
        )
        return TransitionResult(
            from_status=source,
            to_status=target,
            changed=True,
            idempotent=False,
        )

    @classmethod
    def rollup(cls, step_statuses: Iterable[TaskStatus | str]) -> TaskStatus:
        """Compute the parent task state from all child step states.

        No steps or only Pending -> Pending; only Completed -> Completed. When
        active or halted children are present, precedence is
        Pausing > Running > Paused > Stopped > Failed, and Pending children
        never override that result. The only remaining mixture, Completed plus
        Pending, means work is still outstanding and rolls up to Running.
        """
        statuses = frozenset(_coerce_status(status) for status in step_statuses)

        for candidate in _ROLLUP_PRIORITY:
            if candidate in statuses:
                return candidate

        if not statuses or statuses == {TaskStatus.PENDING}:
            return TaskStatus.PENDING
        if statuses == {TaskStatus.COMPLETED}:
            return TaskStatus.COMPLETED

        # Active and halted states were consumed above, so this is a
        # Completed/Pending mixture with work remaining.
        return TaskStatus.RUNNING

    @classmethod
    def allowed_actions(
        cls,
        task_status: TaskStatus | str,
        step_statuses: Iterable[TaskStatus | str],
    ) -> list[str]:
        """List task-level actions in deterministic UI order.

        ``resume`` from Stopped is offered only while a non-Completed step
        remains; otherwise there is nothing to resume and ``restart`` is the
        only option. Export eligibility is intentionally not included.
        """
        status = _coerce_status(task_status)
        statuses = frozenset(_coerce_status(step) for step in step_statuses)

        if status == TaskStatus.STOPPED:
            actions: list[str] = []
            if any(step != TaskStatus.COMPLETED for step in statuses):
                actions.append("resume")
            actions.append("restart")
            return actions

        return list(_ACTIONS_BY_STATUS[status])


__all__ = [
    "InvalidTransitionError",
    "TaskStateMachine",
    "TransitionResult",
]
