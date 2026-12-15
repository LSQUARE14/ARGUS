"""Exercise the passive task feed with committed data in recon_test."""

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import aclosing
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

import anyio
import pytest
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_task_feed import DeltaBuilder, PassiveTaskFeed
from app.reporting_task_snapshot import read_task_snapshot
from app.reporting_task_stream import TaskStreamDelta, TaskStreamOverflowError
from app.schemas.finding import FindingRead
from app.schemas.reporting_live import NewFindingEvent, TaskSnapshotEvent, TaskStatusEvent
from app.schemas.scanner import PRESET_CONFIGS

_TIME = datetime(2026, 12, 15, tzinfo=UTC)
_TARGET = "stored-feed.example.invalid"


@dataclass
class _StoredTasks:
    factory: async_sessionmaker[AsyncSession]
    task: ScanTask
    sibling: ScanTask
    step: TaskStep

    async def snapshot(self, task_id: UUID, cursor: int) -> TaskSnapshotEvent | None:
        data = await read_task_snapshot(self.factory, task_id)
        if data is None:
            return None
        return TaskSnapshotEvent(
            event="snapshot",
            task_id=task_id,
            snapshot_cursor=cursor,
            timestamp=_TIME,
            task=data.task,
            steps=data.steps,
            findings=data.findings,
            analytics=data.analytics,
            allowed_actions=data.allowed_actions,
            can_export=data.can_export,
            chart_urls={},
            cache_version=0,
            current_data_revision=len(data.findings),
            artifact_input_revision=None,
            chart_artifacts=[],
        )

    async def set_status(self, sql: AsyncSession, status: TaskStatus) -> None:
        await sql.execute(update(ScanTask).where(ScanTask.id == self.task.id).values(status=status))

    def status_builder(
        self, status: TaskStatus, *, task_id: UUID | None = None, revision: int = 0
    ) -> DeltaBuilder:
        def build(_cursor: int) -> TaskStatusEvent:
            return TaskStatusEvent(
                event="task-status",
                task_id=self.task.id if task_id is None else task_id,
                cursor=9000,  # The feed replaces this value.
                timestamp=_TIME,
                current_data_revision=revision,
                status=status,
                allowed_actions=[],
                can_export=status == TaskStatus.COMPLETED,
            )

        return build

    async def store_status(self, status: TaskStatus) -> Sequence[DeltaBuilder]:
        async with self.factory.begin() as sql:
            await self.set_status(sql, status)
        return [self.status_builder(status)]

    async def store_result(
        self, *, status: TaskStatus | None = None, revision: int
    ) -> Sequence[DeltaBuilder]:
        observation = Finding(
            id=uuid4(),
            task_id=self.task.id,
            project_id=self.task.project_id,
            step_id=self.step.id,
            tool_name=ToolName.NMAP,
            finding_type=FindingType.PORT,
            severity=Severity.INFO,
            target=_TARGET,
            title="Imported observation",
            port=443,
            protocol="tcp",
            details={"source": "import"},
            raw_line="synthetic stored observation",
            dedup_key=f"{revision:064x}",
            discovered_at=_TIME,
        )
        async with self.factory.begin() as sql:
            if status is not None:
                await self.set_status(sql, status)
            sql.add(observation)

        def build(cursor: int) -> NewFindingEvent:
            return NewFindingEvent(
                event="new-finding",
                task_id=self.task.id,
                cursor=cursor,
                timestamp=_TIME,
                current_data_revision=revision,
                finding=FindingRead.model_validate(observation),
            )

        builders: list[DeltaBuilder] = [build]
        if status is not None:
            builders.append(self.status_builder(status, revision=revision))
        return builders


@pytest.fixture
async def stored(session_factory: async_sessionmaker[AsyncSession]) -> _StoredTasks:
    project = Project(id=uuid4(), name="Passive feed", targets=[_TARGET])
    task, sibling = [
        ScanTask(
            id=uuid4(),
            project_id=project.id,
            name=name,
            targets=[_TARGET],
            execution_mode=ExecutionMode.SEQUENTIAL,
            resolved_config=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            status=TaskStatus.PENDING,
        )
        for name in ("Imported task", "Sibling task")
    ]
    step = TaskStep(
        id=uuid4(),
        task_id=task.id,
        step_order=0,
        tool_name=ToolName.NMAP,
        input_targets=[_TARGET],
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        exit_code=0,
    )
    async with session_factory.begin() as sql:
        assert await sql.scalar(text("SELECT current_database()")) == "recon_test"
        sql.add(project)
        await sql.flush()
        sql.add_all([task, sibling])
        await sql.flush()
        sql.add(step)
    return _StoredTasks(session_factory, task, sibling, step)


async def _next(deltas: AsyncIterator[TaskStreamDelta]) -> TaskStreamDelta:
    async with asyncio.timeout(2):
        return await anext(deltas)


async def test_write_order_across_snapshot_and_task_isolation(stored: _StoredTasks) -> None:
    captured, release_capture, writer_waiting, writer_entered = (
        asyncio.Event(),
        asyncio.Event(),
        asyncio.Event(),
        asyncio.Event(),
    )

    async def load(task_id: UUID, cursor: int) -> TaskSnapshotEvent | None:
        snapshot = await stored.snapshot(task_id, cursor)
        if task_id == stored.task.id and not captured.is_set():
            captured.set()
            await release_capture.wait()
        return snapshot

    feed = PassiveTaskFeed(load)
    await feed.commit(stored.task.id, lambda: stored.store_result(revision=1))

    async def overlap() -> None:
        async def write() -> Sequence[DeltaBuilder]:
            writer_entered.set()
            return await stored.store_result(revision=2, status=TaskStatus.COMPLETED)

        writer_waiting.set()
        await feed.commit(stored.task.id, write)

    async with (
        asyncio.timeout(5),
        feed.open(stored.sibling.id) as sibling,
        asyncio.TaskGroup() as tasks,
    ):
        assert sibling is not None

        async def release_after_overlap_is_queued() -> None:
            await captured.wait()
            tasks.create_task(overlap())
            await writer_waiting.wait()
            assert not writer_entered.is_set()
            latest = await stored.snapshot(stored.task.id, 0)
            assert latest is not None and len(latest.findings) == 1
            release_capture.set()

        tasks.create_task(release_after_overlap_is_queued())
        async with feed.open(stored.task.id) as connection:
            assert connection is not None
            original = connection.snapshot
            assert original.snapshot_cursor == 1
            assert original.task.status == TaskStatus.PENDING
            assert not original.can_export
            assert len(original.findings) == 1

            async with aclosing(connection.__aiter__()) as deltas:
                result = await _next(deltas)
                status = await _next(deltas)
                assert isinstance(result, NewFindingEvent)
                assert isinstance(status, TaskStatusEvent)
                assert result.cursor == original.snapshot_cursor + 1
                assert status.cursor == result.cursor + 1
                assert status.status == TaskStatus.COMPLETED and status.can_export
                committed = await stored.snapshot(stored.task.id, status.cursor)
                assert committed is not None and committed.can_export
                assert {finding.id for finding in committed.findings} == {
                    original.findings[0].id,
                    result.finding.id,
                }

                await feed.commit(stored.task.id, lambda: stored.store_result(revision=3))
                final = await _next(deltas)
                assert isinstance(final, NewFindingEvent)
                assert final.cursor == status.cursor + 1

            # A sibling write follows the task writes. Its first delta must be its own.
            async def sibling_write() -> Sequence[DeltaBuilder]:
                async with stored.factory.begin() as sql:
                    await sql.execute(
                        update(ScanTask)
                        .where(ScanTask.id == stored.sibling.id)
                        .values(status=TaskStatus.COMPLETED)
                    )
                return [stored.status_builder(TaskStatus.COMPLETED, task_id=stored.sibling.id)]

            await feed.commit(stored.sibling.id, sibling_write)
            async with aclosing(sibling.__aiter__()) as sibling_deltas:
                sibling_delta = await _next(sibling_deltas)
                assert sibling_delta.task_id == stored.sibling.id
                assert sibling_delta.cursor == final.cursor + 1

    async with feed.open(stored.task.id) as reconnect:
        assert reconnect is not None
        assert reconnect.snapshot.snapshot_cursor == final.cursor + 1
        assert reconnect.snapshot.can_export
        assert {finding.id for finding in reconnect.snapshot.findings} == {
            *[finding.id for finding in original.findings],
            result.finding.id,
            final.finding.id,
        }
    async with feed.open(uuid4()) as missing:
        assert missing is None
    assert feed._tasks == {}


@pytest.mark.parametrize("failure", ["rollback", "lost-ack", "wrong-task", "invalid-dto"])
async def test_failed_or_unverifiable_write_resets_without_partial_batch(
    stored: _StoredTasks, failure: str
) -> None:
    feed = PassiveTaskFeed(stored.snapshot)

    async def write() -> Sequence[DeltaBuilder]:
        async with stored.factory.begin() as sql:
            await stored.set_status(sql, TaskStatus.COMPLETED)
            if failure == "rollback":
                raise RuntimeError("Transaction was rolled back")
        if failure == "lost-ack":
            raise RuntimeError("Write outcome unavailable to publisher")

        def invalid_dto(cursor: int) -> TaskStatusEvent:
            return stored.status_builder(TaskStatus.COMPLETED)(cursor).model_copy(
                update={"current_data_revision": -1}
            )

        if failure == "wrong-task":
            bad: DeltaBuilder = stored.status_builder(
                TaskStatus.COMPLETED, task_id=stored.sibling.id
            )
        else:
            bad = invalid_dto
        return [stored.status_builder(TaskStatus.COMPLETED), bad]

    async with (
        feed.open(stored.task.id) as connection,
        feed.open(stored.sibling.id) as sibling,
    ):
        assert connection is not None and sibling is not None
        async with aclosing(connection.__aiter__()) as deltas:
            waiting = asyncio.create_task(_next(deltas))
            error = RuntimeError if failure in {"rollback", "lost-ack"} else ValueError
            with pytest.raises(error):
                await feed.commit(stored.task.id, write)
            with pytest.raises(TaskStreamOverflowError):
                await waiting
        assert stored.task.id not in feed._tasks
        assert stored.sibling.id in feed._tasks
        async with feed.open(stored.task.id) as fresh:
            assert fresh is not None
            assert fresh.snapshot.snapshot_cursor == connection.snapshot.snapshot_cursor
            assert fresh.snapshot.can_export is (failure != "rollback")
    assert feed._tasks == {}


async def test_cancel_scope_defers_cancellation_through_commit_and_publication(
    stored: _StoredTasks,
) -> None:
    feed = PassiveTaskFeed(stored.snapshot)
    started, release = anyio.Event(), anyio.Event()

    async def write() -> Sequence[DeltaBuilder]:
        async with stored.factory.begin() as sql:
            await stored.set_status(sql, TaskStatus.COMPLETED)
            started.set()
            await release.wait()
        return [stored.status_builder(TaskStatus.COMPLETED)]

    async with feed.open(stored.task.id) as connection:
        assert connection is not None
        async with aclosing(connection.__aiter__()) as deltas:
            with anyio.fail_after(5):
                async with anyio.create_task_group() as writers:
                    writers.start_soon(feed.commit, stored.task.id, write)
                    await started.wait()
                    writers.cancel_scope.cancel()
                    release.set()
            status = await _next(deltas)
            assert isinstance(status, TaskStatusEvent) and status.can_export
    assert feed._tasks == {}


async def test_direct_cancellation_after_durable_write_resets(stored: _StoredTasks) -> None:
    feed = PassiveTaskFeed(stored.snapshot)
    committed = asyncio.Event()

    async def write() -> Sequence[DeltaBuilder]:
        result = await stored.store_status(TaskStatus.COMPLETED)
        committed.set()
        await asyncio.Future[None]()
        return result

    async with asyncio.timeout(5), feed.open(stored.task.id) as connection:
        assert connection is not None
        writer = asyncio.create_task(feed.commit(stored.task.id, write))
        await committed.wait()
        writer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await writer
        async with aclosing(connection.__aiter__()) as deltas:
            with pytest.raises(TaskStreamOverflowError):
                await _next(deltas)
        async with feed.open(stored.task.id) as fresh:
            assert fresh is not None and fresh.snapshot.can_export
    assert feed._tasks == {}


async def test_status_only_overflow_discards_backlog_and_detaches_slow_subscriber(
    stored: _StoredTasks,
) -> None:
    feed = PassiveTaskFeed(stored.snapshot, queue_capacity=1)
    async with (
        feed.open(stored.task.id) as slow,
        feed.open(stored.task.id) as fast,
    ):
        assert slow is not None and fast is not None
        async with aclosing(fast.__aiter__()) as deltas:
            for index, status in enumerate((TaskStatus.RUNNING, TaskStatus.COMPLETED), start=1):

                async def write(status: TaskStatus = status) -> Sequence[DeltaBuilder]:
                    return await stored.store_status(status)

                async with asyncio.timeout(2):
                    await feed.commit(stored.task.id, write)
                delta = await _next(deltas)
                assert isinstance(delta, TaskStatusEvent)
                assert (delta.cursor, delta.status) == (index, status)

        async with aclosing(slow.__aiter__()) as overflowed:
            with pytest.raises(TaskStreamOverflowError):
                await _next(overflowed)
        assert len(feed._tasks[stored.task.id].subscribers) == 1
        async with feed.open(stored.task.id) as reconnected:
            assert reconnected is not None
            assert reconnected.snapshot.can_export
            assert reconnected.snapshot.snapshot_cursor == 2
    assert feed._tasks == {}


async def test_cancelled_snapshot_entry_releases_subscription_and_guard(
    stored: _StoredTasks,
) -> None:
    capturing = asyncio.Event()

    async def interrupted(task_id: UUID, cursor: int) -> TaskSnapshotEvent | None:
        capturing.set()
        await asyncio.Future[None]()
        return await stored.snapshot(task_id, cursor)

    feed = PassiveTaskFeed(interrupted)

    async def open_feed() -> None:
        async with feed.open(stored.task.id):
            pytest.fail("Interrupted capture must not open a connection")

    async with asyncio.timeout(5):
        opener = asyncio.create_task(open_feed())
        await capturing.wait()
        opener.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opener
        assert feed._tasks == {}
        await feed.commit(stored.task.id, lambda: stored.store_status(TaskStatus.COMPLETED))
        assert feed._tasks == {}


@pytest.mark.parametrize("return_snapshot", [True, False])
async def test_invalidate_task_during_blocked_snapshot_returns_none(
    stored: _StoredTasks, return_snapshot: bool
) -> None:
    loading = asyncio.Event()
    release = asyncio.Event()

    async def blocked_loader(task_id: UUID, cursor: int) -> TaskSnapshotEvent | None:
        loading.set()
        await release.wait()
        if not return_snapshot:
            return None
        return await stored.snapshot(task_id, cursor)

    feed = PassiveTaskFeed(blocked_loader)
    result: list[bool] = []

    async def open_stream() -> None:
        async with feed.open(stored.task.id) as connection:
            result.append(connection is None)

    async with asyncio.timeout(5):
        opener = asyncio.create_task(open_stream())
        await loading.wait()
        feed.invalidate_task(stored.task.id)
        release.set()
        await opener
    assert result == [True]
    assert feed._tasks == {}


async def test_invalidate_task_invalidates_active_subscribers(stored: _StoredTasks) -> None:
    feed = PassiveTaskFeed(stored.snapshot)
    async with feed.open(stored.task.id) as connection:
        assert connection is not None
        async with aclosing(connection.__aiter__()) as deltas:
            waiting = asyncio.create_task(_next(deltas))
            await asyncio.sleep(0)
            feed.invalidate_task(stored.task.id)
            with pytest.raises(TaskStreamOverflowError):
                await waiting
    assert feed._tasks == {}
    async with feed.open(stored.sibling.id) as sibling:
        assert sibling is not None
    assert feed._tasks == {}
