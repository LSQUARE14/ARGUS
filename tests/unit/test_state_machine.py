"""Exhaustive state-machine matrix, rollup, action, and caplog checks for row 2.1."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from itertools import combinations, pairwise
from typing import Final, cast
from uuid import UUID, uuid4

import pytest

from app.models.enums import TaskStatus
from app.orchestrator import state_machine
from app.orchestrator.state_machine import (
    InvalidTransitionError,
    TaskStateMachine,
    TransitionResult,
)

ALL_STATUSES: Final[tuple[TaskStatus, ...]] = tuple(TaskStatus)
NON_TERMINAL_STATUSES: Final[tuple[TaskStatus, ...]] = tuple(
    status
    for status in ALL_STATUSES
    if status not in {TaskStatus.COMPLETED, TaskStatus.FAILED}
)
TASK_ID: Final[UUID] = uuid4()
STEP_ID: Final[UUID] = uuid4()

# The complete legal edge set. Idempotent same-state re-entry is handled
# separately, so it is intentionally absent here.
VALID_EDGES: Final[frozenset[tuple[TaskStatus, TaskStatus]]] = frozenset(
    {
        (TaskStatus.PENDING, TaskStatus.RUNNING),
        (TaskStatus.RUNNING, TaskStatus.PAUSING),
        (TaskStatus.RUNNING, TaskStatus.PAUSED),
        (TaskStatus.RUNNING, TaskStatus.STOPPED),
        (TaskStatus.RUNNING, TaskStatus.COMPLETED),
        (TaskStatus.RUNNING, TaskStatus.FAILED),
        (TaskStatus.PAUSING, TaskStatus.PAUSED),
        (TaskStatus.PAUSING, TaskStatus.STOPPED),
        (TaskStatus.PAUSING, TaskStatus.COMPLETED),
        (TaskStatus.PAUSING, TaskStatus.FAILED),
        (TaskStatus.PAUSED, TaskStatus.RUNNING),
        (TaskStatus.PAUSED, TaskStatus.STOPPED),
        (TaskStatus.STOPPED, TaskStatus.RUNNING),
    }
)
ALL_PAIRS: Final[tuple[tuple[TaskStatus, TaskStatus], ...]] = tuple(
    (source, target) for source in ALL_STATUSES for target in ALL_STATUSES
)


@pytest.fixture(autouse=True)
def _restore_state_machine_logger() -> Iterator[None]:
    """Undo Alembic ``fileConfig`` disabling loggers created before session setup."""
    previous_disabled = state_machine.logger.disabled
    state_machine.logger.disabled = False
    try:
        yield
    finally:
        state_machine.logger.disabled = previous_disabled


def _field(record: logging.LogRecord, name: str) -> object:
    return cast("dict[str, object]", record.__dict__)[name]


def _last_record(caplog: pytest.LogCaptureFixture) -> logging.LogRecord:
    assert caplog.records, "expected at least one captured log record"
    return caplog.records[-1]


def _status_subsets() -> tuple[tuple[TaskStatus, ...], ...]:
    return tuple(
        subset
        for size in range(len(ALL_STATUSES) + 1)
        for subset in combinations(ALL_STATUSES, size)
    )


ROLLUP_SUBSETS: Final[tuple[tuple[TaskStatus, ...], ...]] = _status_subsets()


def _expected_rollup(statuses: frozenset[TaskStatus]) -> TaskStatus:
    for candidate in (
        TaskStatus.PAUSING,
        TaskStatus.RUNNING,
        TaskStatus.PAUSED,
        TaskStatus.STOPPED,
        TaskStatus.FAILED,
    ):
        if candidate in statuses:
            return candidate
    if not statuses or statuses == {TaskStatus.PENDING}:
        return TaskStatus.PENDING
    if statuses == {TaskStatus.COMPLETED}:
        return TaskStatus.COMPLETED
    assert statuses == {TaskStatus.PENDING, TaskStatus.COMPLETED}
    return TaskStatus.RUNNING


@pytest.mark.parametrize(("source", "target"), ALL_PAIRS)
def test_transition_matrix_covers_every_edge(source: TaskStatus, target: TaskStatus) -> None:
    expected_valid = source == target or (source, target) in VALID_EDGES
    assert TaskStateMachine.can_transition(source, target) == expected_valid

    if source == target:
        result = TaskStateMachine.transition(source, target, task_id=TASK_ID, step_id=STEP_ID)
        assert result == TransitionResult(
            from_status=source,
            to_status=target,
            changed=False,
            idempotent=True,
        )
        return

    if expected_valid:
        result = TaskStateMachine.transition(source, target, task_id=TASK_ID, step_id=STEP_ID)
        assert result == TransitionResult(
            from_status=source,
            to_status=target,
            changed=True,
            idempotent=False,
        )
        return

    with pytest.raises(InvalidTransitionError) as excinfo:
        TaskStateMachine.transition(source, target, task_id=TASK_ID, step_id=STEP_ID)
    assert excinfo.value.from_status == source
    assert excinfo.value.to_status == target
    assert str(excinfo.value) == f"Illegal state transition: {source.value} -> {target.value}"


def test_edge_tables_are_complete_and_match_the_contract() -> None:
    assert len(ALL_PAIRS) == 49
    assert len(VALID_EDGES) == 13

    expected_table = {
        source: frozenset(
            target for expected_source, target in VALID_EDGES if expected_source == source
        )
        for source in ALL_STATUSES
    }
    assert expected_table == TaskStateMachine.VALID_TRANSITIONS
    assert TaskStateMachine.ROLLUP_PRIORITY == (
        TaskStatus.PAUSING,
        TaskStatus.RUNNING,
        TaskStatus.PAUSED,
        TaskStatus.STOPPED,
        TaskStatus.FAILED,
    )


@pytest.mark.parametrize("status", ALL_STATUSES)
def test_same_state_transition_is_an_explicit_idempotent_noop(
    status: TaskStatus,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="app.orchestrator.state_machine")

    result = TaskStateMachine.transition(status, status, task_id=TASK_ID, step_id=STEP_ID)

    assert result.from_status == status
    assert result.to_status == status
    assert result.changed is False
    assert result.idempotent is True

    record = _last_record(caplog)
    assert _field(record, "event") == "state_transition_noop"
    assert _field(record, "from_status") == status.value
    assert _field(record, "to_status") == status.value
    assert _field(record, "changed") is False


def test_change_logs_the_pinned_structured_fields(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="app.orchestrator.state_machine")

    result = TaskStateMachine.transition(
        TaskStatus.RUNNING,
        TaskStatus.PAUSING,
        task_id=TASK_ID,
        step_id=STEP_ID,
    )

    assert result.changed is True
    assert result.idempotent is False

    record = _last_record(caplog)
    assert record.name == "app.orchestrator.state_machine"
    assert record.levelno == logging.INFO
    assert _field(record, "event") == "state_transition"
    assert _field(record, "task_id") == str(TASK_ID)
    assert _field(record, "step_id") == str(STEP_ID)
    assert _field(record, "from_status") == "Running"
    assert _field(record, "to_status") == "Pausing"
    assert _field(record, "changed") is True


def test_task_level_transition_logs_a_null_step_id(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="app.orchestrator.state_machine")

    TaskStateMachine.transition(TaskStatus.PENDING, TaskStatus.RUNNING, task_id=TASK_ID)

    record = _last_record(caplog)
    assert _field(record, "event") == "state_transition"
    assert _field(record, "task_id") == str(TASK_ID)
    assert _field(record, "step_id") is None
    assert _field(record, "from_status") == "Pending"
    assert _field(record, "to_status") == "Running"


def test_invalid_edge_logs_a_warning_with_the_pinned_fields(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING, logger="app.orchestrator.state_machine")

    with pytest.raises(InvalidTransitionError):
        TaskStateMachine.transition(
            TaskStatus.COMPLETED,
            TaskStatus.RUNNING,
            task_id=TASK_ID,
            step_id=STEP_ID,
        )

    record = _last_record(caplog)
    assert record.levelno == logging.WARNING
    assert _field(record, "event") == "invalid_state_transition"
    assert _field(record, "task_id") == str(TASK_ID)
    assert _field(record, "step_id") == str(STEP_ID)
    assert _field(record, "from_status") == "Completed"
    assert _field(record, "to_status") == "Running"
    assert _field(record, "changed") is False


@pytest.mark.parametrize("terminal", [TaskStatus.COMPLETED, TaskStatus.FAILED])
@pytest.mark.parametrize("target", NON_TERMINAL_STATUSES)
def test_terminal_states_have_no_outgoing_transitions(
    terminal: TaskStatus,
    target: TaskStatus,
) -> None:
    assert TaskStateMachine.can_transition(terminal, target) is False
    with pytest.raises(InvalidTransitionError):
        TaskStateMachine.transition(terminal, target)


@pytest.mark.parametrize("terminal", [TaskStatus.COMPLETED, TaskStatus.FAILED])
def test_restart_is_advertised_without_mutating_a_terminal_state(
    terminal: TaskStatus,
) -> None:
    assert TaskStateMachine.allowed_actions(terminal, ()) == ["restart"]
    assert TaskStateMachine.can_transition(terminal, TaskStatus.PENDING) is False
    with pytest.raises(InvalidTransitionError):
        TaskStateMachine.transition(terminal, TaskStatus.PENDING)


@pytest.mark.parametrize(
    ("source", "target"),
    [
        (TaskStatus.RUNNING, TaskStatus.PAUSED),
        (TaskStatus.PAUSING, TaskStatus.PAUSED),
        (TaskStatus.STOPPED, TaskStatus.RUNNING),
        (TaskStatus.PAUSING, TaskStatus.STOPPED),
        (TaskStatus.PAUSING, TaskStatus.COMPLETED),
        (TaskStatus.PAUSING, TaskStatus.FAILED),
    ],
)
def test_reconciliation_and_finalization_races_are_explicit_edges(
    source: TaskStatus,
    target: TaskStatus,
) -> None:
    assert TaskStateMachine.can_transition(source, target) is True
    assert TaskStateMachine.transition(source, target).changed is True


def test_normal_lifecycle_path_and_illegal_shortcuts() -> None:
    path = (
        TaskStatus.PENDING,
        TaskStatus.RUNNING,
        TaskStatus.PAUSING,
        TaskStatus.PAUSED,
        TaskStatus.RUNNING,
        TaskStatus.COMPLETED,
    )
    for source, target in pairwise(path):
        assert TaskStateMachine.can_transition(source, target) is True

    illegal = (
        (TaskStatus.PENDING, TaskStatus.PAUSING),
        (TaskStatus.PENDING, TaskStatus.PAUSED),
        (TaskStatus.PENDING, TaskStatus.STOPPED),
        (TaskStatus.PENDING, TaskStatus.COMPLETED),
        (TaskStatus.PENDING, TaskStatus.FAILED),
        (TaskStatus.PAUSING, TaskStatus.RUNNING),
        (TaskStatus.PAUSED, TaskStatus.PAUSING),
        (TaskStatus.PAUSED, TaskStatus.COMPLETED),
        (TaskStatus.PAUSED, TaskStatus.FAILED),
        (TaskStatus.STOPPED, TaskStatus.PAUSED),
        (TaskStatus.STOPPED, TaskStatus.COMPLETED),
        (TaskStatus.STOPPED, TaskStatus.FAILED),
    )
    for source, target in illegal:
        assert TaskStateMachine.can_transition(source, target) is False


@pytest.mark.parametrize("statuses", ROLLUP_SUBSETS)
def test_rollup_exhaustive_power_set(statuses: tuple[TaskStatus, ...]) -> None:
    assert len(ROLLUP_SUBSETS) == 128
    assert TaskStateMachine.rollup(statuses) == _expected_rollup(frozenset(statuses))


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ((), TaskStatus.PENDING),
        ((TaskStatus.PENDING,), TaskStatus.PENDING),
        ((TaskStatus.PENDING, TaskStatus.PENDING), TaskStatus.PENDING),
        ((TaskStatus.COMPLETED,), TaskStatus.COMPLETED),
        ((TaskStatus.COMPLETED, TaskStatus.COMPLETED), TaskStatus.COMPLETED),
        ((TaskStatus.COMPLETED, TaskStatus.PENDING), TaskStatus.RUNNING),
        ((TaskStatus.PENDING, TaskStatus.COMPLETED, TaskStatus.PENDING), TaskStatus.RUNNING),
        ((TaskStatus.STOPPED, TaskStatus.PENDING), TaskStatus.STOPPED),
        ((TaskStatus.STOPPED, TaskStatus.PENDING, TaskStatus.COMPLETED), TaskStatus.STOPPED),
        ((TaskStatus.FAILED, TaskStatus.PENDING), TaskStatus.FAILED),
        ((TaskStatus.FAILED, TaskStatus.PENDING, TaskStatus.COMPLETED), TaskStatus.FAILED),
        ((TaskStatus.STOPPED, TaskStatus.FAILED), TaskStatus.STOPPED),
        ((TaskStatus.PAUSING, TaskStatus.PENDING), TaskStatus.PAUSING),
        ((TaskStatus.PAUSING, TaskStatus.RUNNING), TaskStatus.PAUSING),
        ((TaskStatus.RUNNING, TaskStatus.PAUSED), TaskStatus.RUNNING),
        ((TaskStatus.RUNNING, TaskStatus.COMPLETED, TaskStatus.PENDING), TaskStatus.RUNNING),
        ((TaskStatus.PAUSED, TaskStatus.STOPPED), TaskStatus.PAUSED),
        ((TaskStatus.PAUSED, TaskStatus.PENDING), TaskStatus.PAUSED),
    ],
)
def test_rollup_named_acceptance_cases(
    statuses: tuple[TaskStatus, ...],
    expected: TaskStatus,
) -> None:
    assert TaskStateMachine.rollup(statuses) == expected


def test_rollup_mixed_parallel_and_sequential_sets() -> None:
    # Parallel: one active worker dominates paused and completed siblings.
    assert TaskStateMachine.rollup(
        (TaskStatus.RUNNING, TaskStatus.PAUSED, TaskStatus.COMPLETED)
    ) == TaskStatus.RUNNING
    # Sequential: a paused step keeps the task Paused while later steps await.
    assert TaskStateMachine.rollup(
        (TaskStatus.PAUSED, TaskStatus.PENDING)
    ) == TaskStatus.PAUSED
    # Sequential halt: the stopped step leaves the later steps Pending but the
    # parent stays Stopped instead of rolling up to Running.
    assert TaskStateMachine.rollup(
        (TaskStatus.STOPPED, TaskStatus.PENDING, TaskStatus.PENDING)
    ) == TaskStatus.STOPPED
    assert TaskStateMachine.rollup(
        (TaskStatus.FAILED, TaskStatus.PENDING, TaskStatus.PENDING)
    ) == TaskStatus.FAILED


def test_rollup_accepts_iterables_and_string_statuses() -> None:
    assert TaskStateMachine.rollup(iter(["Completed", "Pending"])) == TaskStatus.RUNNING
    assert (
        TaskStateMachine.rollup(status for status in ("Stopped", "Pending"))
        == TaskStatus.STOPPED
    )


@pytest.mark.parametrize(
    ("task_status", "step_statuses", "expected"),
    [
        (TaskStatus.PENDING, (), []),
        (TaskStatus.PENDING, (TaskStatus.PENDING,), []),
        (TaskStatus.RUNNING, (TaskStatus.RUNNING, TaskStatus.PENDING), ["pause", "stop"]),
        (TaskStatus.RUNNING, (TaskStatus.COMPLETED, TaskStatus.COMPLETED), ["pause", "stop"]),
        (TaskStatus.PAUSING, (TaskStatus.PAUSING,), ["stop"]),
        (TaskStatus.PAUSED, (TaskStatus.PAUSED, TaskStatus.PENDING), ["resume", "stop"]),
        (TaskStatus.STOPPED, (TaskStatus.COMPLETED, TaskStatus.PENDING), ["resume", "restart"]),
        (TaskStatus.STOPPED, (TaskStatus.PENDING,), ["resume", "restart"]),
        (TaskStatus.STOPPED, (TaskStatus.PAUSED,), ["resume", "restart"]),
        (TaskStatus.STOPPED, (TaskStatus.COMPLETED,), ["restart"]),
        (TaskStatus.STOPPED, (), ["restart"]),
        (TaskStatus.COMPLETED, (TaskStatus.COMPLETED,), ["restart"]),
        (TaskStatus.FAILED, (TaskStatus.FAILED, TaskStatus.PENDING), ["restart"]),
    ],
)
def test_allowed_actions_matrix(
    task_status: TaskStatus,
    step_statuses: tuple[TaskStatus, ...],
    expected: list[str],
) -> None:
    assert TaskStateMachine.allowed_actions(task_status, step_statuses) == expected


def test_action_vocabulary_is_exactly_pause_stop_resume_restart() -> None:
    actions = {
        action
        for status in ALL_STATUSES
        for action in TaskStateMachine.allowed_actions(
            status,
            (TaskStatus.PENDING, TaskStatus.COMPLETED),
        )
    }
    assert actions == {"pause", "stop", "resume", "restart"}
    assert "export" not in actions
    assert "can_export" not in actions


@pytest.mark.parametrize(
    "remaining",
    [
        (TaskStatus.PENDING,),
        (TaskStatus.PAUSED,),
        (TaskStatus.STOPPED,),
        (TaskStatus.RUNNING,),
        (TaskStatus.COMPLETED, TaskStatus.PENDING),
    ],
)
def test_resume_remaining_is_offered_while_non_completed_steps_remain(
    remaining: tuple[TaskStatus, ...],
) -> None:
    assert "resume" in TaskStateMachine.allowed_actions(TaskStatus.STOPPED, remaining)


def test_string_statuses_and_string_ids_are_accepted() -> None:
    result = TaskStateMachine.transition(
        "Running",
        "Pausing",
        task_id=str(TASK_ID),
        step_id=str(STEP_ID),
    )
    assert result.from_status is TaskStatus.RUNNING
    assert result.to_status is TaskStatus.PAUSING
    assert TaskStateMachine.allowed_actions("Stopped", ("Completed", "Pending")) == [
        "resume",
        "restart",
    ]


def test_unknown_statuses_are_rejected() -> None:
    with pytest.raises(ValueError):
        TaskStateMachine.transition("Bogus", TaskStatus.RUNNING)
    with pytest.raises(ValueError):
        TaskStateMachine.transition(TaskStatus.RUNNING, "Bogus")
    with pytest.raises(ValueError):
        TaskStateMachine.can_transition("Bogus", TaskStatus.RUNNING)
    with pytest.raises(ValueError):
        TaskStateMachine.rollup(["Bogus"])
    with pytest.raises(ValueError):
        TaskStateMachine.allowed_actions(TaskStatus.RUNNING, ["Bogus"])
