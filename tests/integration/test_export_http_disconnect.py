"""Exercise export cleanup when a real HTTP client closes a partial response."""

import asyncio
import json
import socket
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import httpx
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import AsyncAdaptedQueuePool
from starlette.types import Message, Receive, Scope, Send
from uvicorn import Config, Server

from app.analytics.exporter import (
    EXPORT_FETCH_CHUNK_SIZE,
    ExportDownload,
    ExportFormat,
    ExportScope,
    ExportService,
)
from app.main import create_app
from app.models.enums import ExecutionMode, FindingType, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_exports import get_export_service

_DEADLINE = 5
_FINDING_COUNT = EXPORT_FETCH_CHUNK_SIZE + 1


class _ObservedExportService(ExportService):
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        super().__init__(sessions)
        self.downloads: list[ExportDownload] = []

    async def prepare(
        self,
        scope_type: ExportScope | str,
        scope_id: UUID,
        export_format: ExportFormat | str,
    ) -> ExportDownload:
        download = await super().prepare(scope_type, scope_id, export_format)
        self.downloads.append(download)
        return download


async def _seed_task(session: AsyncSession) -> tuple[UUID, list[str]]:
    target = "export.invalid"
    project_id, task_id, step_id = uuid4(), uuid4(), uuid4()
    session.add(
        Project(
            id=project_id, name="Disconnect fixture", targets=[target], authorized_confirmed=True
        )
    )
    await session.flush()
    session.add(
        ScanTask(
            id=task_id,
            project_id=project_id,
            name="Completed export fixture",
            targets=[target],
            execution_mode=ExecutionMode.SEQUENTIAL,
            chain_discovered_assets=False,
            resolved_config={},
            status=TaskStatus.COMPLETED,
        )
    )
    await session.flush()
    session.add(
        TaskStep(
            id=step_id,
            task_id=task_id,
            tool_name=ToolName.NMAP,
            step_order=0,
            input_targets=[target],
            status=TaskStatus.COMPLETED,
            checkpoint_data={},
        )
    )
    await session.flush()

    finding_ids = [uuid4() for _ in range(_FINDING_COUNT)]
    newest = datetime(2026, 1, 1, tzinfo=UTC)
    session.add_all(
        Finding(
            id=finding_id,
            task_id=task_id,
            step_id=step_id,
            project_id=project_id,
            tool_name=ToolName.NMAP,
            finding_type=FindingType.PORT,
            target=target,
            title="Synthetic stored finding",
            raw_line="",
            dedup_key=f"{index:064x}",
            discovered_at=newest - timedelta(seconds=index),
        )
        for index, finding_id in enumerate(finding_ids)
    )
    await session.commit()
    return task_id, [str(finding_id) for finding_id in finding_ids]


async def test_tcp_disconnect_releases_partial_export_and_reuses_pool(
    test_engine: AsyncEngine, db_session: AsyncSession
) -> None:
    assert test_engine.url.database == "recon_test"
    task_id, finding_ids = await _seed_task(db_session)
    route = f"/api/tasks/{task_id}/export?format=json"
    first_row_id = finding_ids[0].encode()

    engine = create_async_engine(test_engine.url, pool_size=1, max_overflow=0)
    try:
        pool = engine.pool
        assert isinstance(pool, AsyncAdaptedQueuePool)
        opened_connections: list[object] = []

        @event.listens_for(engine.sync_engine, "connect")
        def record_connection(dbapi_connection: object, _record: object) -> None:
            opened_connections.append(dbapi_connection)

        async with engine.connect() as connection:
            assert await connection.scalar(text("SELECT current_database()")) == "recon_test"

        service = _ObservedExportService(async_sessionmaker(engine))
        application = create_app()
        application.dependency_overrides[get_export_service] = lambda: service

        gate_reached = asyncio.Event()
        release_gate = asyncio.Event()
        disconnect_received = asyncio.Event()
        send_cancelled = asyncio.Event()
        request_returned = asyncio.Event()

        async def hold_first_download(scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] != "http" or gate_reached.is_set():
                await application(scope, receive, send)
                return

            async def observe_receive() -> Message:
                message = await receive()
                if message["type"] == "http.disconnect":
                    disconnect_received.set()
                return message

            async def pause_after_first_row(message: Message) -> None:
                await send(message)
                if message["type"] == "http.response.body" and first_row_id in message["body"]:
                    gate_reached.set()
                    # Uvicorn sends real bytes before Starlette's disconnect listener
                    # can cancel this blocked send and unwind the response adapter.
                    try:
                        await release_gate.wait()
                    except asyncio.CancelledError:
                        send_cancelled.set()
                        raise

            await application(scope, observe_receive, pause_after_first_row)
            request_returned.set()

        config = Config(
            hold_first_download,
            http="h11",
            lifespan="off",
            log_config=None,
            access_log=False,
            timeout_graceful_shutdown=_DEADLINE,
        )
        server = Server(config)
        # Start the actual Uvicorn listener without its process-level signal handlers.
        config.load()
        server.lifespan = config.lifespan_class(config)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            await server.startup(sockets=[listener])
            try:
                async with (
                    asyncio.timeout(_DEADLINE),
                    httpx.AsyncClient(
                        base_url=f"http://127.0.0.1:{port}", trust_env=False
                    ) as client,
                    client.stream("GET", route) as response,
                ):
                    assert response.status_code == 200
                    received = ""
                    decoder = json.JSONDecoder()
                    first_finding: object = None
                    async for chunk in response.aiter_text():
                        received += chunk
                        _, array_start, partial_row = received.partition(',"findings":[')
                        if not array_start:
                            continue
                        try:
                            first_finding, _ = decoder.raw_decode(partial_row)
                        except json.JSONDecodeError:
                            continue
                        break
                    assert isinstance(first_finding, dict)
                    assert first_finding["id"] == finding_ids[0]
                    assert finding_ids[1] not in received
                    await gate_reached.wait()
                    (partial,) = service.downloads
                    assert (partial.closed, partial.items_written) == (False, 1)
                    assert pool.checkedout() == 1
                    assert not request_returned.is_set()

                async with asyncio.timeout(_DEADLINE):
                    await request_returned.wait()
                assert disconnect_received.is_set()
                assert send_cancelled.is_set()
                assert partial.closed
                assert partial.items_written == 1
                assert pool.checkedout() == 0
                assert pool.checkedin() == 1

                async with (
                    asyncio.timeout(_DEADLINE),
                    httpx.AsyncClient(
                        base_url=f"http://127.0.0.1:{port}", trust_env=False
                    ) as client,
                ):
                    full = await client.get(route)
                assert full.status_code == 200
                assert [row["id"] for row in full.json()["findings"]] == finding_ids
                assert len(service.downloads) == 2
                assert service.downloads[1].closed
                assert pool.checkedout() == 0
                assert len(opened_connections) == 1
            finally:
                release_gate.set()
                try:
                    await server.shutdown(sockets=[listener])
                    # A graceful-shutdown timeout cancels any remaining ASGI tasks.
                    async with asyncio.timeout(_DEADLINE):
                        await asyncio.gather(*server.server_state.tasks, return_exceptions=True)
                finally:
                    async with asyncio.timeout(_DEADLINE):
                        for download in service.downloads:
                            if not download.closed:
                                await download.aclose()
    finally:
        await engine.dispose()
