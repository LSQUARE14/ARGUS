"""Exercise Stop/save with inert Python children and the guarded PostgreSQL fixture."""

import asyncio
import sys
from asyncio.subprocess import PIPE, Process
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from app.collected_results import stop_and_save
from app.h3_batch import PendingBatch

_CHILD = """
import signal
import sys

def stop(*_):
    sys.stdout.write('tail')
    sys.stdout.flush()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop)
print('received', flush=True)
while True:
    signal.pause()
"""
_RECORDS = (b"received", b"tail")


@asynccontextmanager
async def _local_child(script: str) -> AsyncIterator[Process]:
    child = await asyncio.create_subprocess_exec(sys.executable, "-c", script, stdout=PIPE)
    try:
        yield child
    finally:
        if child.returncode is None:
            with suppress(ProcessLookupError):
                child.kill()
        await asyncio.wait_for(child.wait(), timeout=3)


async def _collect(child: Process, pending: PendingBatch[bytes], ready: asyncio.Event) -> None:
    assert child.stdout is not None
    async for line in child.stdout:
        pending.append(line.removesuffix(b"\n"))
        ready.set()


@pytest.fixture
async def store(test_engine: AsyncEngine) -> AsyncIterator[AsyncConnection]:
    async with test_engine.connect() as connection:
        async with connection.begin():
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
            await connection.execute(
                text("CREATE TEMP TABLE collected_fixture (record bytea PRIMARY KEY)")
            )
        yield connection


async def _insert(store: AsyncConnection, records: tuple[bytes, ...]) -> None:
    for record in records:
        await store.execute(
            text("INSERT INTO pg_temp.collected_fixture VALUES (:record)"), {"record": record}
        )


async def _stored(store: AsyncConnection) -> tuple[bytes, ...]:
    async with store.begin():
        return tuple(await store.scalars(text("SELECT record FROM pg_temp.collected_fixture")))


async def test_stop_saves_tail_after_physical_stop_and_preserves_completed_output(
    store: AsyncConnection,
) -> None:
    pending = PendingBatch[bytes]()
    ready = asyncio.Event()
    completed = {"prior": (b"saved earlier",)}
    async with asyncio.timeout(5), _local_child(_CHILD) as child, asyncio.TaskGroup() as tasks:
        reader = tasks.create_task(_collect(child, pending, ready))
        await ready.wait()
        assert child.returncode is None
        assert list(pending.pending) == [b"received"]

        async def commit(records: tuple[bytes, ...]) -> None:
            assert child.returncode == 0
            assert reader.done() and reader.result() is None
            assert records == _RECORDS
            async with store.begin():
                await _insert(store, records)

        result = await stop_and_save(
            child, reader, pending, commit, running_step="current", completed=completed
        )

    assert result.returncode == 0
    assert result.cleanup_error is None
    assert result.persistence_error is None
    assert result.outputs == {"prior": (b"saved earlier",), "current": _RECORDS}
    assert "next" not in result.outputs
    assert completed == {"prior": (b"saved earlier",)}
    assert list(pending.pending) == []
    assert sorted(await _stored(store)) == sorted(_RECORDS)


@pytest.mark.parametrize("stall_reader", [False, True])
async def test_stop_reports_postgres_rollback_and_retries_without_child(
    store: AsyncConnection, stall_reader: bool
) -> None:
    pending = PendingBatch[bytes]()
    ready = asyncio.Event()
    completed = {"prior": ()}

    async def rollback(records: tuple[bytes, ...]) -> None:
        assert records == _RECORDS
        async with store.begin():
            await _insert(store, (*records, records[0]))

    async def read(child: Process) -> None:
        await _collect(child, pending, ready)
        if stall_reader:
            await asyncio.Future[None]()

    async with asyncio.timeout(5), _local_child(_CHILD) as child, asyncio.TaskGroup() as tasks:
        reader = tasks.create_task(read(child))
        await ready.wait()
        result = await stop_and_save(
            child,
            reader,
            pending,
            rollback,
            running_step="current",
            completed=completed,
            drain_grace=0.2 if stall_reader else 1.0,
        )
        assert child.returncode == result.returncode == 0
        assert reader.done()
        assert reader.cancelled() == stall_reader

    if stall_reader:
        assert result.cleanup_error is not None
        (drain_error,) = result.cleanup_error.exceptions
        assert isinstance(drain_error, TimeoutError)
        assert str(drain_error) == "Reader did not finish by the drain deadline"
    else:
        assert result.cleanup_error is None
    assert isinstance(result.persistence_error, IntegrityError)
    assert getattr(result.persistence_error.orig, "sqlstate", None) == "23505"
    assert result.outputs == {"prior": ()}
    assert list(pending.pending) == list(_RECORDS)
    assert await _stored(store) == ()

    async def commit(records: tuple[bytes, ...]) -> None:
        async with store.begin():
            await _insert(store, records)

    assert await pending.flush(commit) == len(_RECORDS)
    assert await pending.flush(commit) == 0
    assert list(pending.pending) == []
    assert sorted(await _stored(store)) == sorted(_RECORDS)


async def test_successful_empty_started_step_has_output_entry() -> None:
    pending = PendingBatch[bytes]()

    async def unexpected_commit(records: tuple[bytes, ...]) -> None:
        pytest.fail(f"Empty output should not write records: {records!r}")

    async with asyncio.timeout(5), _local_child("pass") as child, asyncio.TaskGroup() as tasks:
        reader = tasks.create_task(_collect(child, pending, asyncio.Event()))
        assert await child.wait() == 0
        result = await stop_and_save(
            child, reader, pending, unexpected_commit, running_step="ran", completed={}
        )

    assert result.returncode == 0
    assert result.cleanup_error is None
    assert result.persistence_error is None
    assert result.outputs == {"ran": ()}
