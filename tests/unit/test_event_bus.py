"""Subscription ownership and cleanup for the in-process event bus."""

import asyncio
from uuid import UUID

import pytest

from app.orchestrator.events import (
    EventBus,
    SubscriptionClosedError,
    SubscriptionOverflowError,
)


@pytest.mark.asyncio
async def test_direct_close_discards_backlog_and_detaches_only_that_subscription() -> None:
    bus = EventBus()
    task_id = UUID(int=1)
    other_task_id = UUID(int=2)
    subscription = bus.subscribe(task_id)
    sibling = bus.subscribe(task_id)
    other = bus.subscribe(other_task_id)
    first = object()
    second = object()

    assert bus.publish(task_id, first) == 2
    subscription.close()
    assert subscription.closed
    assert subscription.pending == 0
    with pytest.raises(SubscriptionClosedError):
        await subscription.get()

    assert bus.subscriber_count(task_id) == 1
    assert bus.subscriber_count() == 2
    assert bus.publish(task_id, second) == 1
    assert sibling.pending == 2
    assert await sibling.get() is first
    assert await sibling.get() is second
    assert other.pending == 0

    sibling.close()
    assert tuple(bus) == (other_task_id,)
    assert bus.publish(task_id, first) == 0
    bus.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_in_context", [False, True])
async def test_context_exit_detaches_and_wakes_a_blocked_consumer(
    raise_in_context: bool,
) -> None:
    class ConsumerError(Exception):
        pass

    bus = EventBus()
    subscription = bus.subscribe(UUID(int=1))
    started = asyncio.Event()

    async def consume() -> object:
        started.set()
        return await subscription.get()

    async def use_subscription() -> None:
        async with subscription as entered:
            assert entered is subscription
            await asyncio.wait_for(started.wait(), timeout=1)
            assert not consumer.done()
            if raise_in_context:
                raise ConsumerError

    consumer = asyncio.create_task(consume())
    try:
        if raise_in_context:
            with pytest.raises(ConsumerError):
                await use_subscription()
        else:
            await use_subscription()
        with pytest.raises(SubscriptionClosedError):
            await asyncio.wait_for(consumer, timeout=1)
        assert bus.subscriber_count() == 0
        assert tuple(bus) == ()
    finally:
        bus.close()
        consumer.cancel()
        await asyncio.gather(consumer, return_exceptions=True)


@pytest.mark.asyncio
async def test_repeated_close_and_unsubscribe_preserve_overflow_and_new_membership() -> None:
    bus = EventBus(max_queue_size=1)
    task_id = UUID(int=1)
    subscription = bus.subscribe(task_id)

    assert bus.publish(task_id, object()) == 1
    assert bus.publish(task_id, object()) == 0
    assert subscription.overflowed
    bus.unsubscribe(subscription)
    assert bus.subscriber_count(task_id) == 0
    assert tuple(bus) == ()

    replacement = bus.subscribe(task_id)
    subscription.close()
    bus.unsubscribe(subscription)
    assert bus.subscriber_count(task_id) == 1
    with pytest.raises(SubscriptionOverflowError):
        await subscription.get()
    payload = object()
    assert bus.publish(task_id, payload) == 1
    assert await replacement.get() is payload

    bus.close()
    bus.close()
    assert replacement.closed
    assert bus.subscriber_count() == 0
