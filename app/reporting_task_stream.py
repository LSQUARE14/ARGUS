"""Standalone SSE adapter for an explicitly injected passive task feed.

Mount ``create_task_stream_router(feed)`` to expose
``GET /partials/tasks/{task_id}/stream``. ``feed.open(task_id)`` returns an
async context manager. Entering it yields ``None`` for a missing task or a
connection with an already-materialized ``TaskSnapshotEvent`` and an async
iterator of typed deltas. The feed owns the subscription, snapshot boundary,
and cleanup on context exit. Release the snapshot read view before yielding
the connection and release any partially acquired resources if entry is
interrupted. Raise ``TaskStreamOverflowError`` from delta iteration as soon
as an update has been lost so the transport ends the response.

Each request starts with its own snapshot cursor, regardless of client
headers. Each SSE frame carries the DTO event name and its full JSON object.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, suppress
from typing import Protocol
from uuid import UUID

import anyio
from fastapi import APIRouter
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse, Response
from starlette.types import Message, Receive, Scope, Send

from app.schemas.reporting_live import (
    ChartsUpdatedEvent,
    NewFindingEvent,
    StepStatusEvent,
    TaskSnapshotEvent,
    TaskStatusEvent,
)

type TaskStreamDelta = TaskStatusEvent | StepStatusEvent | NewFindingEvent | ChartsUpdatedEvent


class TaskStreamOverflowError(Exception):
    """The subscriber missed an update and needs a fresh snapshot."""


class TaskStreamConnection(Protocol):
    """Materialized snapshot and deltas for the lifetime of one feed context."""

    @property
    def snapshot(self) -> TaskSnapshotEvent: ...

    def __aiter__(self) -> AsyncIterator[TaskStreamDelta]: ...


class TaskStreamFeed(Protocol):
    """Factory for a fresh subscription and snapshot for each request."""

    def open(self, task_id: UUID) -> AbstractAsyncContextManager[TaskStreamConnection | None]: ...


def _event_frame(event: TaskSnapshotEvent | TaskStreamDelta) -> Message:
    return {
        "type": "http.response.body",
        "body": f"event: {event.event}\ndata: {event.model_dump_json()}\n\n".encode(),
        "more_body": True,
    }


class _TaskStreamResponse(Response):
    def __init__(self, feed: TaskStreamFeed, task_id: UUID) -> None:
        self._feed = feed
        self._task_id = task_id
        super().__init__(media_type="text/event-stream", headers={"Cache-Control": "no-cache"})
        del self.headers["content-length"]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_or_disconnect(message: Message) -> None:
            try:
                await send(message)
            except OSError as exc:
                raise ClientDisconnect from exc

        async with anyio.create_task_group() as tasks:

            async def stream() -> None:
                try:
                    with suppress(ClientDisconnect):
                        await self._stream(scope, receive, send_or_disconnect)
                finally:
                    tasks.cancel_scope.cancel()

            tasks.start_soon(stream)
            while (await receive())["type"] != "http.disconnect":
                pass
            tasks.cancel_scope.cancel()

    async def _stream(self, scope: Scope, receive: Receive, send: Send) -> None:
        with anyio.CancelScope() as cleanup_scope:
            async with self._feed.open(self._task_id) as connection:
                try:
                    if connection is None or connection.snapshot.task_id != self._task_id:
                        missing = JSONResponse({"detail": "Task not found"}, status_code=404)
                        await missing(scope, receive, send)
                        return

                    snapshot = connection.snapshot
                    await send(
                        {"type": "http.response.start", "status": 200, "headers": self.raw_headers}
                    )
                    await send(_event_frame(snapshot))
                    cursor = snapshot.snapshot_cursor
                    with suppress(TaskStreamOverflowError):
                        async for delta in connection:
                            if delta.task_id == self._task_id and delta.cursor > cursor:
                                await send(_event_frame(delta))
                                cursor = delta.cursor
                finally:
                    # Keep the feed's context exit in the task that entered it.
                    cleanup_scope.shield = True

        await send({"type": "http.response.body", "body": b"", "more_body": False})


def create_task_stream_router(feed: TaskStreamFeed) -> APIRouter:
    """Construct the task stream route with no application wiring."""
    router = APIRouter(tags=["task stream"])

    @router.get(
        "/partials/tasks/{task_id}/stream",
        response_class=Response,
        responses={
            200: {"content": {"text/event-stream": {}}},
            404: {"description": "Task not found"},
        },
    )
    async def task_stream(task_id: UUID) -> Response:
        return _TaskStreamResponse(feed, task_id)

    return router
