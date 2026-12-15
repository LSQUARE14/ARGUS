"""In-process HTTP SSE transport tests with an inert, explicitly injected feed."""

import asyncio
import json
from collections.abc import AsyncGenerator, AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

import pytest
from fastapi import FastAPI
from starlette.types import Message, Scope

from app.models.enums import ExecutionMode, TaskStatus, ToolName
from app.reporting_task_stream import (
    TaskStreamConnection,
    TaskStreamDelta,
    TaskStreamOverflowError,
    create_task_stream_router,
)
from app.schemas.analytics import AnalyticsSummary
from app.schemas.reporting_live import (
    ChartsUpdatedEvent,
    StepStatusEvent,
    TaskSnapshotEvent,
    TaskStatusEvent,
)
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import TaskRead

_TASK = UUID(int=1)
_OTHER_TASK = UUID(int=2)
_NOW = datetime(2026, 12, 15, tzinfo=UTC)
_TIMEOUT = 3


def _snapshot(cursor: int, task_id: UUID = _TASK) -> TaskSnapshotEvent:
    task = TaskRead(
        id=task_id,
        project_id=UUID(int=3),
        template_id=None,
        name="A task\nwith a second line",
        targets=[],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=PRESET_CONFIGS["Quick"],
        status=TaskStatus.RUNNING,
        started_at=_NOW,
        paused_at=None,
        completed_at=None,
        error_message=None,
        created_at=_NOW,
        updated_at=_NOW,
        findings_count=0,
    )
    return TaskSnapshotEvent(
        event="snapshot",
        task_id=task_id,
        snapshot_cursor=cursor,
        timestamp=_NOW,
        task=task,
        steps=[],
        findings=[],
        analytics=AnalyticsSummary(
            scope_type="task",
            scope_id=task_id,
            total_findings=0,
            unique_findings=0,
            counts_by_severity={},
            counts_by_tool={},
            counts_by_type={},
            port_distribution=[],
            timeline_buckets=[],
        ),
        allowed_actions=["pause", "stop"],
        can_export=False,
        chart_urls={},
        cache_version=0,
        current_data_revision=0,
        artifact_input_revision=None,
        chart_artifacts=[],
    )


def _status(cursor: int, task_id: UUID = _TASK) -> TaskStatusEvent:
    return TaskStatusEvent(
        event="task-status",
        task_id=task_id,
        cursor=cursor,
        timestamp=_NOW,
        current_data_revision=0,
        status=TaskStatus.COMPLETED,
        allowed_actions=[],
        can_export=True,
    )


def _step(cursor: int) -> StepStatusEvent:
    return StepStatusEvent(
        event="step-status",
        task_id=_TASK,
        cursor=cursor,
        timestamp=_NOW,
        current_data_revision=0,
        step_id=UUID(int=4),
        tool_name=ToolName.NMAP,
        status=TaskStatus.COMPLETED,
        allowed_actions=[],
    )


@dataclass
class _Connection:
    snapshot: TaskSnapshotEvent
    deltas: AsyncGenerator[TaskStreamDelta]

    def __aiter__(self) -> AsyncIterator[TaskStreamDelta]:
        return self.deltas


async def _deltas(
    *events: TaskStreamDelta,
    overflow: bool = False,
) -> AsyncGenerator[TaskStreamDelta]:
    for event in events:
        yield event
    if overflow:
        raise TaskStreamOverflowError


class _Feed:
    def __init__(self, *connections: _Connection | None) -> None:
        self.connections = iter(connections)
        self.opened: list[UUID] = []
        self.closed = 0
        self.opening = asyncio.Event()
        self.snapshot_ready = asyncio.Event()
        self.snapshot_ready.set()
        self.closing = asyncio.Event()
        self.cleanup_ready = asyncio.Event()
        self.cleanup_ready.set()

    @asynccontextmanager
    async def open(self, task_id: UUID) -> AsyncIterator[TaskStreamConnection | None]:
        self.opened.append(task_id)
        connection = next(self.connections)
        try:
            self.opening.set()
            await self.snapshot_ready.wait()
            yield connection
        finally:
            # The checkpoint also verifies that cleanup is protected during disconnect.
            await asyncio.sleep(0)
            self.closing.set()
            await self.cleanup_ready.wait()
            if connection is not None:
                await connection.deltas.aclose()
            self.closed += 1


def _app(feed: _Feed) -> FastAPI:
    app = FastAPI()
    app.include_router(create_task_stream_router(feed))
    return app


class _Http:
    """Drive only ASGI messages and capture each response boundary."""

    def __init__(self) -> None:
        self.messages: list[Message] = []
        self.client: asyncio.Queue[Message] = asyncio.Queue()
        self.client.put_nowait({"type": "http.request", "body": b"", "more_body": False})

    async def request(
        self,
        app: FastAPI,
        *,
        task_id: UUID | str = _TASK,
        last_event_id: int | None = None,
        fail_on: Literal["http.response.start", "http.response.body"] | None = None,
    ) -> None:
        headers = []
        if last_event_id is not None:
            headers.append((b"last-event-id", str(last_event_id).encode()))
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": f"/partials/tasks/{task_id}/stream",
            "root_path": "",
            "query_string": b"",
            "headers": headers,
        }

        async def send(message: Message) -> None:
            if message["type"] == fail_on:
                raise BrokenPipeError
            self.messages.append(message)

        await app(scope, self.client.get, send)

    def assert_events(self, events: Sequence[TaskSnapshotEvent | TaskStreamDelta]) -> None:
        start, *frames, end = self.messages
        assert start["type"] == "http.response.start"
        assert start["status"] == 200
        headers = dict(start["headers"])
        assert headers[b"content-type"].split(b";")[0] == b"text/event-stream"
        assert b"content-length" not in headers
        assert end == {"type": "http.response.body", "body": b"", "more_body": False}
        for frame, event in zip(frames, events, strict=True):
            assert frame["type"] == "http.response.body"
            assert frame["more_body"] is True
            # Exactly one JSON data line, even when a nested string contains a newline.
            event_line, data_line, terminator = frame["body"].split(b"\n", 2)
            assert event_line == f"event: {event.event}".encode()
            assert data_line.startswith(b"data: ")
            assert json.loads(data_line[6:]) == event.model_dump(mode="json")
            assert terminator == b"\n"


async def test_snapshot_precedes_streaming_and_deltas_are_strictly_task_ordered() -> None:
    snapshot = _snapshot(8)
    newer, newest = _status(9), _step(11)
    feed = _Feed(
        _Connection(
            snapshot,
            _deltas(
                _status(7),
                _status(8),
                _status(90, _OTHER_TASK),
                newer,
                _status(9),
                _step(8),
                newest,
                _status(10),
            ),
        )
    )
    feed.snapshot_ready.clear()
    http = _Http()
    async with asyncio.timeout(_TIMEOUT):
        async with asyncio.TaskGroup() as requests:
            requests.create_task(http.request(_app(feed)))
            await feed.opening.wait()
            assert http.messages == []
            feed.snapshot_ready.set()

    http.assert_events([snapshot, newer, newest])
    assert feed.opened == [_TASK]
    assert feed.closed == 1


@pytest.mark.parametrize(
    "last_delta",
    [
        _status(12),
        ChartsUpdatedEvent(
            event="charts-updated",
            task_id=_TASK,
            cursor=12,
            timestamp=_NOW,
            current_data_revision=0,
            scope_type="task",
            scope_id=_TASK,
            chart_urls={},
            cache_version=0,
            artifact_input_revision=None,
            chart_artifacts=[],
        ),
    ],
    ids=["status", "other-delta"],
)
async def test_overflow_closes_and_reconnect_resets_to_lower_cursor(
    last_delta: TaskStreamDelta,
) -> None:
    first_snapshot = _snapshot(10)
    reset_snapshot = _snapshot(1)
    reset_delta = _status(2)
    feed = _Feed(
        _Connection(first_snapshot, _deltas(last_delta, overflow=True)),
        _Connection(reset_snapshot, _deltas(_status(1), reset_delta)),
    )
    app = _app(feed)
    original, reconnect = _Http(), _Http()
    async with asyncio.timeout(_TIMEOUT):
        await original.request(app)
        original.assert_events([first_snapshot, last_delta])
        assert feed.closed == 1
        await reconnect.request(app, last_event_id=last_delta.cursor)

    reconnect.assert_events([reset_snapshot, reset_delta])
    assert feed.opened == [_TASK, _TASK]
    assert feed.closed == 2


@pytest.mark.parametrize("end", ["disconnect", "cancel"])
async def test_idle_next_delta_is_interrupted_and_subscription_closes(end: str) -> None:
    waiting = asyncio.Event()
    unwound = asyncio.Event()
    release = asyncio.Event()
    snapshot = _snapshot(10)

    async def idle() -> AsyncGenerator[TaskStreamDelta]:
        waiting.set()
        try:
            await release.wait()
            yield _status(11)
        finally:
            unwound.set()

    feed = _Feed(_Connection(snapshot, idle()))
    http = _Http()
    async with asyncio.timeout(_TIMEOUT):
        async with asyncio.TaskGroup() as requests:
            request = requests.create_task(http.request(_app(feed)))
            await waiting.wait()
            assert len(http.messages) == 2
            if end == "disconnect":
                http.client.put_nowait({"type": "http.disconnect"})
            else:
                request.cancel()
        assert request.cancelled() is (end == "cancel")

    assert unwound.is_set()
    assert feed.closed == 1
    assert len(http.messages) == 2


async def test_request_cancellation_waits_for_pending_subscription_cleanup() -> None:
    feed = _Feed(_Connection(_snapshot(10), _deltas()))
    feed.cleanup_ready.clear()
    http = _Http()
    async with asyncio.timeout(_TIMEOUT):
        async with asyncio.TaskGroup() as requests:
            request = requests.create_task(http.request(_app(feed)))
            try:
                await feed.closing.wait()
                request.cancel()
                await asyncio.sleep(0)
                assert not request.done()
                assert feed.closed == 0
            finally:
                feed.cleanup_ready.set()

    assert request.cancelled()
    assert feed.closed == 1


@pytest.mark.parametrize("fail_on", ["http.response.start", "http.response.body"])
async def test_send_failure_closes_subscription(
    fail_on: Literal["http.response.start", "http.response.body"],
) -> None:
    feed = _Feed(_Connection(_snapshot(10), _deltas()))
    async with asyncio.timeout(_TIMEOUT):
        await _Http().request(_app(feed), fail_on=fail_on)
    assert feed.closed == 1


@pytest.mark.parametrize("wrong_task", [False, True], ids=["missing", "foreign-snapshot"])
async def test_missing_or_foreign_snapshot_has_no_sse_headers(wrong_task: bool) -> None:
    connection = _Connection(_snapshot(10, _OTHER_TASK), _deltas()) if wrong_task else None
    feed = _Feed(connection)
    http = _Http()
    async with asyncio.timeout(_TIMEOUT):
        await http.request(_app(feed))

    start, body = http.messages
    assert start["status"] == 404
    assert dict(start["headers"])[b"content-type"] == b"application/json"
    assert json.loads(body["body"]) == {"detail": "Task not found"}
    assert feed.opened == [_TASK]
    assert feed.closed == 1


async def test_malformed_uuid_is_rejected_before_open() -> None:
    feed = _Feed()
    http = _Http()
    async with asyncio.timeout(_TIMEOUT):
        await http.request(_app(feed), task_id="invalid")
    assert http.messages[0]["status"] == 422
    assert feed.opened == []
