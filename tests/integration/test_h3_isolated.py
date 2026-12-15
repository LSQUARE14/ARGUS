"""Isolated batch and child ownership checks using disposable fixtures."""

import asyncio
import signal
import sys
from asyncio.subprocess import PIPE, Process
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.h3_batch import PendingBatch
from app.h3_process_cleanup import cleanup_child


async def test_postgres_rollback_retains_batch_for_retry(test_engine: AsyncEngine) -> None:
    pending = PendingBatch[int]()
    pending.append(17)
    pending.append(23)
    fail = True
    published: list[tuple[int, ...]] = []

    async with test_engine.connect() as connection:
        async with connection.begin():
            database = await connection.scalar(text("SELECT current_database()"))
            assert database == "recon_test"
            await connection.execute(
                text("CREATE TEMP TABLE h3_records (value integer PRIMARY KEY)")
            )

        async def commit(records: tuple[int, ...]) -> None:
            async with connection.begin():
                insert = text("INSERT INTO pg_temp.h3_records VALUES (:value)")
                for record in records:
                    await connection.execute(insert, {"value": record})
                if fail:
                    await connection.execute(insert, {"value": records[0]})

        async def publish(records: tuple[int, ...]) -> None:
            assert not connection.in_transaction()
            assert pending.pending == ()
            published.append(records)

        with pytest.raises(IntegrityError):
            await pending.flush(commit, publish)
        assert pending.pending == (17, 23)
        assert published == []
        async with connection.begin():
            assert await connection.scalar(text("SELECT count(*) FROM pg_temp.h3_records")) == 0

        fail = False
        assert await pending.flush(commit, publish) == 2
        assert published == [(17, 23)]
        async with connection.begin():
            result = await connection.scalars(
                text("SELECT value FROM pg_temp.h3_records ORDER BY 1")
            )
            assert list(result) == [17, 23]


async def test_postgres_lost_commit_acknowledgement_retries_by_record_identity(
    test_engine: AsyncEngine,
) -> None:
    type Record = tuple[int, str]

    initial = ((17, "shared payload"), (23, "other payload"))
    late = (31, "shared payload")
    retained = (*initial, late)
    pending = PendingBatch[Record]()
    for record in initial:
        pending.append(record)
    attempted: list[tuple[Record, ...]] = []
    published: list[tuple[Record, ...]] = []

    async with test_engine.connect() as connection:
        async with connection.begin():
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
            await connection.execute(
                text(
                    "CREATE TEMP TABLE h3_lost_ack_records "
                    "(record_id integer PRIMARY KEY, payload text NOT NULL)"
                )
            )

        async def commit(records: tuple[Record, ...]) -> None:
            attempted.append(records)
            async with connection.begin():
                await connection.execute(
                    text(
                        "INSERT INTO pg_temp.h3_lost_ack_records (record_id, payload) "
                        "VALUES (:record_id, :payload) ON CONFLICT (record_id) DO NOTHING"
                    ),
                    [
                        {"record_id": record_id, "payload": payload}
                        for record_id, payload in records
                    ],
                )

        async def commit_then_lose_acknowledgement(records: tuple[Record, ...]) -> None:
            await commit(records)
            raise ConnectionError("fixture lost commit acknowledgement")

        async def publish(records: tuple[Record, ...]) -> None:
            assert not connection.in_transaction()
            assert pending.pending == ()
            published.append(records)

        select_records = text(
            "SELECT record_id, payload FROM pg_temp.h3_lost_ack_records ORDER BY record_id"
        )
        with pytest.raises(ConnectionError, match="fixture lost commit acknowledgement"):
            await pending.flush(commit_then_lose_acknowledgement, publish)
        assert list(pending.pending) == list(initial)
        assert published == []
        async with connection.begin():
            assert tuple(await connection.execute(select_records)) == initial

        pending.append(late)
        assert list(pending.pending) == list(retained)
        assert await pending.flush(commit, publish) == len(retained)
        assert await pending.flush(commit, publish) == 0
        assert pending.pending == ()
        assert attempted == [initial, retained]
        assert published == [retained]
        async with connection.begin():
            assert tuple(await connection.execute(select_records)) == retained


async def test_new_arrivals_and_waiting_flush_survive_publication_failure() -> None:
    pending = PendingBatch[str]()
    pending.append("first")
    entered_commit = asyncio.Event()
    finish_commit = asyncio.Event()
    entered_publication = asyncio.Event()
    fail_publication = asyncio.Event()
    commits: list[tuple[str, ...]] = []

    async def commit(batch: tuple[str, ...]) -> None:
        commits.append(batch)
        entered_commit.set()
        await finish_commit.wait()

    async def publish(batch: tuple[str, ...]) -> None:
        assert batch == ("first",)
        assert pending.pending == ("late",)
        entered_publication.set()
        await fail_publication.wait()
        raise ValueError("fixture publication failed")

    async def first_flush() -> None:
        with pytest.raises(ValueError, match="fixture publication failed"):
            await pending.flush(commit, publish)

    async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
        tasks.create_task(first_flush())
        await entered_commit.wait()
        pending.append("late")
        waiting_flush = tasks.create_task(pending.flush(commit))
        await asyncio.sleep(0)
        assert list(pending.pending) == ["first", "late"]
        assert commits == [("first",)]
        finish_commit.set()
        await entered_publication.wait()
        assert await waiting_flush == 1
        fail_publication.set()

    assert pending.pending == ()
    assert await pending.flush(commit) == 0
    assert commits == [("first",), ("late",)]


async def test_commit_cancellation_retains_records_for_retry() -> None:
    pending = PendingBatch[int]()
    pending.append(9)
    entered = asyncio.Event()
    commits: list[tuple[int, ...]] = []

    async def cancel_before_commit(_: tuple[int, ...]) -> None:
        entered.set()
        await asyncio.Future[None]()

    async def commit(records: tuple[int, ...]) -> None:
        commits.append(records)

    async with asyncio.timeout(3):
        async with asyncio.TaskGroup() as tasks:
            flushing = tasks.create_task(pending.flush(cancel_before_commit))
            await entered.wait()
            pending.append(10)
            flushing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await flushing
        assert list(pending.pending) == [9, 10]
        assert await pending.flush(commit) == 2
        assert pending.pending == ()
    assert commits == [(9, 10)]


_LATE_OUTPUT_CHILD = """
import signal

def finish(*_):
    print('late record', flush=True)
    raise SystemExit(0)

signal.signal(signal.SIGTERM, finish)
print('ready record', flush=True)
while True:
    signal.pause()
"""

_IGNORE_TERMINATE_CHILD = """
import signal

signal.signal(signal.SIGTERM, signal.SIG_IGN)
print('ready record', flush=True)
while True:
    signal.pause()
"""

_STOP_RETRY_CHILD = """
import signal

def finish(*_):
    print('r-53', flush=True)
    raise SystemExit(0)

signal.signal(signal.SIGTERM, finish)
print('ready record', flush=True)
print('r-97', flush=True)
print('r-21', flush=True)
while True:
    signal.pause()
"""


@asynccontextmanager
async def _child(script: str) -> AsyncIterator[Process]:
    child = await asyncio.create_subprocess_exec(sys.executable, "-c", script, stdout=PIPE)
    try:
        assert child.stdout is not None
        assert await asyncio.wait_for(child.stdout.readline(), timeout=3) == b"ready record\n"
        yield child
    finally:
        if child.returncode is None:
            with suppress(ProcessLookupError):
                child.kill()
        await asyncio.wait_for(child.wait(), timeout=3)


async def _read(child: Process, output: list[bytes]) -> None:
    assert child.stdout is not None
    output.extend([line async for line in child.stdout])


async def test_stop_reports_rollback_after_draining_child_and_allows_retry(
    test_engine: AsyncEngine,
) -> None:
    pending = PendingBatch[bytes]()
    initial = (b"r-97", b"r-21")
    retained = (*initial, b"r-53")
    initial_read = asyncio.Event()
    attempted: list[tuple[bytes, ...]] = []
    published: list[tuple[bytes, ...]] = []
    fail_write = True

    async def read(child: Process) -> None:
        assert child.stdout is not None
        async for line in child.stdout:
            pending.append(line.removesuffix(b"\n"))
            if len(pending.pending) == len(initial):
                initial_read.set()

    async with asyncio.timeout(5), test_engine.connect() as connection:
        async with connection.begin():
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"
            await connection.execute(
                text("CREATE TEMP TABLE h3_stop_records (value bytea PRIMARY KEY)")
            )

        async def commit(records: tuple[bytes, ...]) -> None:
            attempted.append(records)
            async with connection.begin():
                insert = text("INSERT INTO pg_temp.h3_stop_records VALUES (:value)")
                for record in records:
                    await connection.execute(insert, {"value": record})
                if fail_write:
                    await connection.execute(insert, {"value": records[0]})

        async def publish(records: tuple[bytes, ...]) -> None:
            assert not connection.in_transaction()
            assert pending.pending == ()
            published.append(records)

        async def stop(child: Process, reader: asyncio.Task[None]) -> None:
            try:
                await pending.flush(commit, publish)
            finally:
                loop = asyncio.get_running_loop()
                cleanup_started = loop.time()
                await cleanup_child(
                    child,
                    reader,
                    terminate_grace=0.5,
                    kill_grace=0.5,
                    drain_grace=0.5,
                    reader_cancel_grace=0.1,
                )
                assert loop.time() - cleanup_started < 2

        async with _child(_STOP_RETRY_CHILD) as child, asyncio.TaskGroup() as tasks:
            reader = tasks.create_task(read(child))
            await initial_read.wait()
            assert list(pending.pending) == list(initial)
            assert not reader.done()
            with pytest.raises(IntegrityError) as failure:
                await stop(child, reader)
            assert getattr(failure.value.orig, "sqlstate", None) == "23505"
            assert child.returncode == 0
            assert reader.done() and reader.result() is None
            assert list(pending.pending) == list(retained)
            assert published == []

        assert not connection.in_transaction()
        async with connection.begin():
            assert (
                await connection.scalar(text("SELECT count(*) FROM pg_temp.h3_stop_records")) == 0
            )

        fail_write = False
        assert await pending.flush(commit, publish) == len(retained)
        assert await pending.flush(commit, publish) == 0
        assert pending.pending == ()
        assert attempted == [initial, retained]
        assert published == [retained]
        async with connection.begin():
            result = await connection.scalars(
                text("SELECT value FROM pg_temp.h3_stop_records ORDER BY value")
            )
            assert list(result) == sorted(retained)


async def test_cleanup_waits_for_late_output_and_reader_completion() -> None:
    output: list[bytes] = []
    at_eof = asyncio.Event()
    finish_reader = asyncio.Event()

    async def read(child: Process) -> None:
        await _read(child, output)
        at_eof.set()
        await finish_reader.wait()

    async with (
        _child(_LATE_OUTPUT_CHILD) as child,
        asyncio.timeout(4),
        asyncio.TaskGroup() as tasks,
    ):
        reader = tasks.create_task(read(child))
        cleanup = tasks.create_task(
            cleanup_child(
                child,
                reader,
                terminate_grace=1,
                kill_grace=1,
                drain_grace=1,
                reader_cancel_grace=0.1,
            )
        )
        await at_eof.wait()
        assert await child.wait() == 0
        assert output == [b"late record\n"]
        assert not cleanup.done()
        finish_reader.set()
        assert await cleanup == 0


async def test_cleanup_escalates_and_reaps_child_despite_caller_cancellation() -> None:
    output: list[bytes] = []
    async with _child(_IGNORE_TERMINATE_CHILD) as child, asyncio.timeout(3):
        reader = asyncio.create_task(_read(child, output))
        cleanup = asyncio.create_task(
            cleanup_child(
                child,
                reader,
                terminate_grace=0.1,
                kill_grace=1,
                drain_grace=1,
                reader_cancel_grace=0.1,
            )
        )
        await asyncio.sleep(0)
        cleanup.cancel("first cancellation")
        await asyncio.sleep(0)
        cleanup.cancel("second cancellation")
        with pytest.raises(asyncio.CancelledError, match="first cancellation"):
            await cleanup
        assert child.returncode == -signal.SIGKILL
        assert reader.done() and reader.result() is None


async def test_cleanup_reports_missing_exit_status(monkeypatch: pytest.MonkeyPatch) -> None:
    async with _child(_IGNORE_TERMINATE_CHILD) as child, asyncio.timeout(3):
        reader = asyncio.create_task(_read(child, []))
        with monkeypatch.context() as patch:
            patch.setattr(child, "kill", lambda: None)
            with pytest.raises(ExceptionGroup) as failure:
                await cleanup_child(
                    child,
                    reader,
                    terminate_grace=0.05,
                    kill_grace=0.05,
                    drain_grace=0.05,
                    reader_cancel_grace=0.1,
                )
        assert [str(error) for error in failure.value.exceptions] == [
            "Child status unavailable after kill deadline",
            "Reader did not finish by the drain deadline",
        ]
        assert child.returncode is None
        assert reader.cancelled()


async def test_cleanup_reports_reader_that_outlasts_its_cancellation_deadline() -> None:
    finish_reader = asyncio.Event()

    async def slow_reader(child: Process) -> None:
        await _read(child, [])
        try:
            await asyncio.Future[None]()
        except asyncio.CancelledError:
            await finish_reader.wait()

    async with (
        _child(_LATE_OUTPUT_CHILD) as child,
        asyncio.timeout(3),
        asyncio.TaskGroup() as tasks,
    ):
        reader = tasks.create_task(slow_reader(child))
        try:
            with pytest.raises(ExceptionGroup) as failure:
                await cleanup_child(
                    child,
                    reader,
                    terminate_grace=1,
                    kill_grace=1,
                    drain_grace=0.05,
                    reader_cancel_grace=0.05,
                )
            assert [str(error) for error in failure.value.exceptions] == [
                "Reader did not finish by the drain deadline",
                "Reader is still running after cancellation",
            ]
            assert child.returncode == 0
            assert not reader.done()
        finally:
            finish_reader.set()


async def test_cleanup_preserves_reader_failure_as_cancellation_cause() -> None:
    async def broken_reader(child: Process) -> None:
        await _read(child, [])
        raise ValueError("fixture reader failed")

    async with _child(_LATE_OUTPUT_CHILD) as child, asyncio.timeout(3):
        reader = asyncio.create_task(broken_reader(child))
        cleanup = asyncio.create_task(
            cleanup_child(
                child,
                reader,
                terminate_grace=1,
                kill_grace=1,
                drain_grace=1,
                reader_cancel_grace=0.1,
            )
        )
        await asyncio.sleep(0)
        cleanup.cancel()
        with pytest.raises(asyncio.CancelledError) as failure:
            await cleanup
        cause = failure.value.__cause__
        assert isinstance(cause, ExceptionGroup)
        assert [str(error) for error in cause.exceptions] == ["fixture reader failed"]
        assert child.returncode == 0
