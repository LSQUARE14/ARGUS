"""Stop one owned local child and save records its reader has collected."""

import asyncio
from asyncio.subprocess import Process
from collections.abc import Awaitable, Callable, Hashable, Mapping
from dataclasses import dataclass

from app.h3_batch import PendingBatch
from app.h3_process_cleanup import cleanup_child


@dataclass(frozen=True)
class StopResult[StepId: Hashable, Record]:
    outputs: Mapping[StepId, tuple[Record, ...]]
    returncode: int | None
    cleanup_error: ExceptionGroup[Exception] | None
    persistence_error: Exception | None


async def stop_and_save[StepId: Hashable, Record](
    child: Process,
    reader: asyncio.Task[None],
    pending: PendingBatch[Record],
    commit: Callable[[tuple[Record, ...]], Awaitable[None]],
    *,
    running_step: StepId,
    completed: Mapping[StepId, tuple[Record, ...]],
    terminate_grace: float = 5.0,
    kill_grace: float = 1.0,
    drain_grace: float = 1.0,
    reader_cancel_grace: float = 0.1,
) -> StopResult[StepId, Record]:
    """Attempt physical stop and reader drain before saving collected records.

    Call once as owner of the child and its reader. The reader appends records
    for ``running_step`` to ``pending`` independently of persistence. Supply
    confirmed outputs for completed steps. The running step's output contains
    records confirmed by this call, or an empty tuple after a clean empty drain.

    Save any collected records after an ordinary cleanup failure. Retry
    unacknowledged records with ``pending.flush(commit)``. The returned outputs
    describe this attempt. Reconcile an ambiguous COMMIT before retrying or
    supply an idempotent commit callback. Cancellation propagates. If cleanup
    fails, the owner remains responsible for any unfinished child or reader and
    any further arrivals in the batch.
    """
    if running_step in completed:
        raise ValueError("The running step must have a distinct identity")

    outputs = dict(completed)
    cleanup_error = None
    try:
        await cleanup_child(
            child,
            reader,
            terminate_grace=terminate_grace,
            kill_grace=kill_grace,
            drain_grace=drain_grace,
            reader_cancel_grace=reader_cancel_grace,
        )
    except ExceptionGroup as error:
        cleanup_error = error

    async def record_confirmation(records: tuple[Record, ...]) -> None:
        outputs[running_step] = records

    persistence_error = None
    try:
        count = await pending.flush(commit, record_confirmation)
        if count == 0 and cleanup_error is None:
            outputs[running_step] = ()
    except Exception as error:
        persistence_error = error

    return StopResult(outputs, child.returncode, cleanup_error, persistence_error)
