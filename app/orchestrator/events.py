"""Bounded, non-blocking, task-scoped live event fan-out.

The bus is an in-process acceleration layer for the live UI. PostgreSQL remains
the source of truth: a subscriber that cannot keep up must never receive a
silently truncated stream. When a subscriber queue overflows, the subscription
records the loss and every later ``get()`` raises
:class:`SubscriptionOverflowError`; row 2.9 turns that into a reconnect and a
fresh committed snapshot. Publishing never awaits and never blocks the scanner
reader.

Row 2.7 owns the concrete cursor-bearing event envelopes. This module only
carries opaque payloads and enforces task isolation, bounded queues and an
observable overflow signal.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from typing import Final
from uuid import UUID

DEFAULT_SUBSCRIBER_QUEUE_SIZE: Final = 256


class SubscriptionClosedError(RuntimeError):
    """Raised by ``get()`` after the subscription has been closed."""

    def __init__(self, task_id: UUID) -> None:
        self.task_id = task_id
        super().__init__(f"event subscription for task {task_id} is closed")


class SubscriptionOverflowError(RuntimeError):
    """Raised when a bounded subscriber missed at least one required update.

    The subscription is latched into the overflow state and drops its queue.
    Callers must discard their incremental view and reconnect for a new
    snapshot; the bus never pretends a truncated queue was complete.
    """

    def __init__(self, task_id: UUID, max_queue_size: int) -> None:
        self.task_id = task_id
        self.max_queue_size = max_queue_size
        super().__init__(
            f"event subscription for task {task_id} overflowed its "
            f"{max_queue_size}-event queue"
        )


class EventSubscription:
    """One bounded, task-scoped view of the bus.

    Instances are loop-bound and single-consumer. ``get()`` waits for the next
    payload, raises :class:`SubscriptionOverflowError` once a required update
    was missed, and otherwise raises :class:`SubscriptionClosedError` (or
    ends async iteration) after :meth:`close`. Closing discards queued payloads.
    """

    def __init__(self, task_id: UUID, max_queue_size: int) -> None:
        if max_queue_size < 1:
            raise ValueError("max_queue_size must be at least 1")
        self._task_id = task_id
        self._max_queue_size = max_queue_size
        self._queue: asyncio.Queue[object] = asyncio.Queue(maxsize=max_queue_size)
        self._wake = asyncio.Event()
        self._overflowed = False
        self._closed = False
        self._detach: Callable[[EventSubscription], None] | None = None

    @property
    def task_id(self) -> UUID:
        """Return the only task whose updates this subscription receives."""
        return self._task_id

    @property
    def max_queue_size(self) -> int:
        """Return the bound configured for this subscription."""
        return self._max_queue_size

    @property
    def overflowed(self) -> bool:
        """Return whether a required update was dropped."""
        return self._overflowed

    @property
    def closed(self) -> bool:
        """Return whether the subscription has been closed."""
        return self._closed

    @property
    def pending(self) -> int:
        """Return the number of queued payloads (diagnostics/test helper)."""
        return self._queue.qsize()

    def _drop_queued(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except asyncio.QueueEmpty:
                return

    def _deliver(self, event: object) -> bool:
        """Enqueue without blocking; latch overflow instead of dropping silently."""
        if self._closed or self._overflowed:
            return False
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self._overflowed = True
            self._drop_queued()
            self._wake.set()
            return False
        self._wake.set()
        return True

    async def get(self) -> object:
        """Return the next payload or raise an observable terminal condition."""
        while True:
            if self._overflowed:
                raise SubscriptionOverflowError(self._task_id, self._max_queue_size)
            try:
                return self._queue.get_nowait()
            except asyncio.QueueEmpty:
                if self._closed:
                    raise SubscriptionClosedError(self._task_id) from None
                # No await occurs between these checks and the wait, so a
                # delivery/close/overflow cannot be lost in this window.
                self._wake.clear()
                if (
                    not self._queue.empty()
                    or self._closed
                    or self._overflowed
                ):
                    continue
                await self._wake.wait()

    def close(self) -> None:
        """Detach, discard queued payloads and wake a blocked consumer."""
        if self._closed:
            return
        self._closed = True
        detach = self._detach
        self._detach = None
        if detach is not None:
            detach(self)
        self._drop_queued()
        self._wake.set()

    def __aiter__(self) -> EventSubscription:
        return self

    async def __anext__(self) -> object:
        try:
            return await self.get()
        except SubscriptionClosedError:
            raise StopAsyncIteration from None

    async def __aenter__(self) -> EventSubscription:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.close()


class EventBus:
    """Task-scoped bounded fan-out with non-blocking publication.

    Locking model: instances are bound to one running event loop and are used
    from that loop only. ``publish`` is synchronous and never awaits, so it is
    safe inside short commit/publication guards.
    """

    def __init__(self, *, max_queue_size: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE) -> None:
        if max_queue_size < 1:
            raise ValueError("max_queue_size must be at least 1")
        self._default_max_queue_size = max_queue_size
        self._subscribers: dict[UUID, set[EventSubscription]] = {}

    @property
    def max_queue_size(self) -> int:
        """Return the default per-subscriber bound."""
        return self._default_max_queue_size

    def subscribe(
        self,
        task_id: UUID,
        *,
        max_queue_size: int | None = None,
    ) -> EventSubscription:
        """Create a subscription that receives only ``task_id`` updates."""
        size = self._default_max_queue_size if max_queue_size is None else max_queue_size
        subscription = EventSubscription(task_id, size)
        subscription._detach = self._remove_subscription
        self._subscribers.setdefault(task_id, set()).add(subscription)
        return subscription

    def unsubscribe(self, subscription: EventSubscription) -> None:
        """Remove and close a subscription; safe to call more than once."""
        subscription.close()

    def _remove_subscription(self, subscription: EventSubscription) -> None:
        subscribers = self._subscribers.get(subscription.task_id)
        if subscribers is not None:
            subscribers.discard(subscription)
            if not subscribers:
                del self._subscribers[subscription.task_id]

    def publish(self, task_id: UUID, event: object) -> int:
        """Deliver one payload to current subscribers without blocking.

        Returns the number of subscribers that accepted the payload. A full
        subscriber is latched as overflowed instead of growing without bound
        or silently discarding a required update.
        """
        subscribers = self._subscribers.get(task_id)
        if not subscribers:
            return 0
        delivered = 0
        for subscription in tuple(subscribers):
            if subscription._deliver(event):
                delivered += 1
        return delivered

    def subscriber_count(self, task_id: UUID | None = None) -> int:
        """Return the number of live subscribers, globally or for one task."""
        if task_id is not None:
            return len(self._subscribers.get(task_id, ()))
        return sum(len(subscribers) for subscribers in self._subscribers.values())

    def close(self) -> None:
        """Close and remove all current subscriptions."""
        for subscribers in tuple(self._subscribers.values()):
            for subscription in tuple(subscribers):
                subscription.close()

    def __iter__(self) -> Iterator[UUID]:
        """Iterate over task IDs that currently have subscribers."""
        return iter(tuple(self._subscribers))


__all__ = [
    "DEFAULT_SUBSCRIBER_QUEUE_SIZE",
    "EventBus",
    "EventSubscription",
    "SubscriptionClosedError",
    "SubscriptionOverflowError",
]
