"""Coordinate passive stored/imported task writes and snapshots on one event loop.

Writers participate by calling `PassiveTaskFeed.commit` with their own database
transaction callback. External writers are outside this boundary. Production
runtime and chart integration have not been verified.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from typing import Annotated
from uuid import UUID

import anyio
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
from pydantic import Field, TypeAdapter

from app.reporting_task_stream import (
    TaskStreamConnection,
    TaskStreamDelta,
    TaskStreamOverflowError,
)
from app.schemas.reporting_live import TaskSnapshotEvent

type SnapshotLoader = Callable[[UUID, int], Awaitable[TaskSnapshotEvent | None]]
type DeltaBuilder = Callable[[int], TaskStreamDelta]
type CommitCallback = Callable[[], Awaitable[Sequence[DeltaBuilder]]]
type SnapshotGuard = Callable[[UUID], AbstractAsyncContextManager[None]]

_DELTA = TypeAdapter(Annotated[TaskStreamDelta, Field(discriminator="event")])


class _Subscription:
    def __init__(self, capacity: int) -> None:
        self.send, self.receive = anyio.create_memory_object_stream[TaskStreamDelta](capacity)
        self.invalidated = False

    send: MemoryObjectSendStream[TaskStreamDelta]
    receive: MemoryObjectReceiveStream[TaskStreamDelta]

    def invalidate(self) -> None:
        self.invalidated = True
        self.send.close()

    def _is_invalidated(self) -> bool:
        return self.invalidated

    async def deltas(self) -> AsyncIterator[TaskStreamDelta]:
        while not self._is_invalidated():
            try:
                delta = await self.receive.receive()
            except anyio.EndOfStream:
                break
            if self._is_invalidated():
                break
            yield delta.model_copy(deep=True)
        if self._is_invalidated():
            raise TaskStreamOverflowError("Task stream requires a fresh snapshot")

    def close(self) -> None:
        self.send.close()
        self.receive.close()


@dataclass(frozen=True)
class _Connection:
    snapshot: TaskSnapshotEvent
    subscription: _Subscription

    def __aiter__(self) -> AsyncIterator[TaskStreamDelta]:
        return self.subscription.deltas()


@dataclass
class _TaskState:
    guard: anyio.Lock = field(default_factory=anyio.Lock)
    subscribers: set[_Subscription] = field(default_factory=set)
    users: int = 0


class PassiveTaskFeed:
    """A bounded feed for a single process/event loop.

    The loader must release its database view before returning its materialized
    snapshot. Cursors use one feed-wide counter, so each task's observed cursors
    increase with possible gaps and idle task IDs need no retained counters.
    """

    def __init__(
        self,
        load_snapshot: SnapshotLoader,
        *,
        queue_capacity: int = 64,
        snapshot_guard: SnapshotGuard | None = None,
    ) -> None:
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be positive")
        self._load_snapshot = load_snapshot
        self._queue_capacity = queue_capacity
        self._snapshot_guard = snapshot_guard
        self._tasks: dict[UUID, _TaskState] = {}
        self._cursor = 0

    @asynccontextmanager
    async def _guard_snapshot(self, task_id: UUID) -> AsyncIterator[None]:
        if self._snapshot_guard is None:
            yield
            return
        async with self._snapshot_guard(task_id):
            yield

    def close(self) -> None:
        """Invalidate current subscriptions so active streams terminate."""
        for state in list(self._tasks.values()):
            for subscription in list(state.subscribers):
                subscription.invalidate()
            state.subscribers.clear()

    def invalidate_task(self, task_id: UUID) -> None:
        """Invalidate active subscriptions for a deleted task."""
        state = self._tasks.get(task_id)
        if state is None:
            return
        for subscription in list(state.subscribers):
            subscription.invalidate()
        state.subscribers.clear()
        self._discard_idle(task_id, state)

    @contextmanager
    def _use_task(self, task_id: UUID) -> Iterator[_TaskState]:
        state = self._tasks.get(task_id)
        if state is None:
            state = self._tasks[task_id] = _TaskState()
        state.users += 1
        try:
            yield state
        finally:
            state.users -= 1
            self._discard_idle(task_id, state)

    def _discard_idle(self, task_id: UUID, state: _TaskState) -> None:
        if not state.users and not state.subscribers and self._tasks.get(task_id) is state:
            del self._tasks[task_id]

    @asynccontextmanager
    async def open(self, task_id: UUID) -> AsyncIterator[TaskStreamConnection | None]:
        subscription = _Subscription(self._queue_capacity)
        state: _TaskState | None = None
        try:
            async with self._guard_snapshot(task_id):
                with self._use_task(task_id) as state:
                    async with state.guard:
                        state.subscribers.add(subscription)
                        cursor = self._cursor
                        snapshot = await self._load_snapshot(task_id, cursor)
                        if snapshot is None or subscription.invalidated:
                            state.subscribers.discard(subscription)
                            snapshot = None
                        elif snapshot.task_id != task_id or snapshot.snapshot_cursor != cursor:
                            raise ValueError(
                                "Snapshot must use the requested task and assigned cursor"
                            )
            yield None if snapshot is None else _Connection(snapshot, subscription)
        finally:
            if state is not None:
                state.subscribers.discard(subscription)
                self._discard_idle(task_id, state)
            subscription.close()

    async def commit(self, task_id: UUID, write: CommitCallback) -> None:
        """Run a short transaction and publish its deltas under the snapshot guard.

        Return builders after commit and session cleanup. An empty sequence
        certifies that no display update is needed. An exception leaves the feed
        unable to distinguish rollback from a durable write with a lost outcome,
        so it invalidates current subscriptions. Builders are synchronous and
        receive the feed-assigned cursor for each delta.
        """
        with self._use_task(task_id) as state:
            async with state.guard:
                # Delay cancellation from enclosing AnyIO scopes until the outcome
                # is handled. Direct asyncio cancellation enters the reset path.
                with anyio.CancelScope(shield=True):
                    try:
                        builders = await write()
                        deltas = self._build_deltas(task_id, builders)
                    except BaseException:
                        for subscription in state.subscribers:
                            subscription.invalidate()
                        state.subscribers.clear()
                        raise

                    if deltas:
                        self._cursor = deltas[-1].cursor
                        self._publish(state, deltas)
        await anyio.lowlevel.checkpoint_if_cancelled()

    def _build_deltas(
        self, task_id: UUID, builders: Sequence[DeltaBuilder]
    ) -> list[TaskStreamDelta]:
        deltas = []
        for cursor, build in enumerate(builders, start=self._cursor + 1):
            data = build(cursor).model_dump(warnings="error")
            data["cursor"] = cursor
            delta = _DELTA.validate_python(data)
            if delta.task_id != task_id:
                raise ValueError("Committed deltas must belong to the task being written")
            deltas.append(delta)
        return deltas

    @staticmethod
    def _publish(state: _TaskState, deltas: Sequence[TaskStreamDelta]) -> None:
        for subscription in tuple(state.subscribers):
            try:
                for delta in deltas:
                    subscription.send.send_nowait(delta)
            except anyio.WouldBlock:
                subscription.invalidate()
                state.subscribers.discard(subscription)
