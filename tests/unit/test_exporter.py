"""Row 2.6: export eligibility, snapshot consistency, schema and cleanup tests."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID, uuid4

import anyio
import pytest
from sqlalchemy import update
from sqlalchemy.dialects.postgresql.asyncpg import AsyncAdapt_asyncpg_ss_cursor
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncResult,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from starlette.requests import ClientDisconnect
from starlette.types import Message, Scope

from app.analytics.exporter import (
    CSV_COLUMNS,
    EXPORT_FETCH_CHUNK_SIZE,
    TERMINAL_EXPORT_STATUSES,
    ExportDownload,
    ExportFormat,
    ExportIneligibleError,
    ExportScope,
    ExportScopeNotFoundError,
    ExportService,
    ExportStreamingResponse,
)
from app.models import Finding, Project, ScanTask, TaskStep
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.schemas.finding import FindingRead

TARGET = "example.test"
BASE_TIME = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def _dedup(number: int) -> str:
    return f"{number:064x}"


async def _seed_project(session: AsyncSession, name: str = "Project") -> Project:
    project = Project(name=name, targets=[TARGET], authorized_confirmed=True)
    session.add(project)
    await session.flush()
    return project


async def _seed_task(
    session: AsyncSession,
    project: Project,
    status: TaskStatus = TaskStatus.COMPLETED,
    name: str = "Task",
    tool: ToolName = ToolName.NMAP,
) -> tuple[ScanTask, TaskStep]:
    task = ScanTask(
        project_id=project.id,
        name=name,
        targets=[TARGET],
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config={},
        status=status,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(task_id=task.id, tool_name=tool, step_order=0, input_targets=[TARGET])
    session.add(step)
    await session.flush()
    return task, step


def _finding(
    task: ScanTask,
    step: TaskStep,
    number: int,
    *,
    finding_id: UUID | None = None,
    discovered_at: datetime = BASE_TIME,
    target: str = TARGET,
    title: str = "Finding",
    severity: Severity = Severity.INFO,
    port: int | None = None,
    protocol: str | None = None,
    url: str | None = None,
    status_code: int | None = None,
    details: dict[str, Any] | None = None,
    raw_line: str = "raw line",
) -> Finding:
    return Finding(
        id=finding_id or uuid4(),
        task_id=task.id,
        project_id=task.project_id,
        step_id=step.id,
        tool_name=step.tool_name,
        finding_type=FindingType.PORT if port is not None else FindingType.ENDPOINT,
        target=target,
        title=title,
        severity=severity,
        port=port,
        protocol=protocol,
        url=url,
        status_code=status_code,
        details={} if details is None else details,
        raw_line=raw_line,
        dedup_key=_dedup(number),
        discovered_at=discovered_at,
    )


async def _collect(download: ExportDownload) -> bytes:
    return b"".join([chunk async for chunk in download.iter_chunks()])


def _csv_rows(raw: bytes) -> list[list[str]]:
    return list(csv.reader(io.StringIO(raw.decode("utf-8"), newline="")))


def _http_scope(spec_version: str = "2.4") -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": spec_version},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/api/tasks/export",
        "raw_path": b"/api/tasks/export",
        "query_string": b"format=json",
        "root_path": "",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }


def _instrument_server_cursor(
    monkeypatch: pytest.MonkeyPatch, fetched_rows: list[int]
) -> None:
    """Record real DBAPI fetch batches and forbid whole-result fetchall()."""
    original_fetchmany: Any = AsyncAdapt_asyncpg_ss_cursor.fetchmany

    def observed_fetchmany(
        cursor: AsyncAdapt_asyncpg_ss_cursor, size: int | None = None
    ) -> list[Any]:
        rows = cast(list[Any], original_fetchmany(cursor, size))
        fetched_rows.append(len(rows))
        return rows

    def reject_fetchall(cursor: AsyncAdapt_asyncpg_ss_cursor) -> list[Any]:
        raise AssertionError("bounded ORM export must not call fetchall()")

    monkeypatch.setattr(
        AsyncAdapt_asyncpg_ss_cursor, "fetchmany", observed_fetchmany
    )
    monkeypatch.setattr(
        AsyncAdapt_asyncpg_ss_cursor, "fetchall", reject_fetchall
    )


def _checked_out_connections(engine: AsyncEngine) -> int:
    """Read the queue pool's checkout count through its concrete runtime type."""
    return cast(int, cast(Any, engine.pool).checkedout())


@pytest.mark.parametrize("status", list(TaskStatus))
async def test_task_eligibility_matrix(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    status: TaskStatus,
) -> None:
    project = await _seed_project(db_session)
    task, _ = await _seed_task(db_session, project, status)
    await db_session.commit()
    service = ExportService(session_factory)

    eligibility = await service.check_eligibility(ExportScope.TASK, task.id)

    assert eligibility.scope_type is ExportScope.TASK
    assert eligibility.scope_id == task.id
    assert eligibility.statuses == (status,)
    assert eligibility.eligible is (status in TERMINAL_EXPORT_STATUSES)

    if eligibility.eligible:
        download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
        assert download.eligibility == eligibility
        await download.aclose()
    else:
        with pytest.raises(ExportIneligibleError) as excinfo:
            await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
        assert excinfo.value.eligibility == eligibility


@pytest.mark.parametrize(
    ("child_statuses", "expected_eligible", "expected_statuses"),
    [
        ((), True, ()),
        ((TaskStatus.COMPLETED,), True, (TaskStatus.COMPLETED,)),
        ((TaskStatus.STOPPED, TaskStatus.FAILED), True, (TaskStatus.STOPPED, TaskStatus.FAILED)),
        (
            (TaskStatus.COMPLETED, TaskStatus.PENDING),
            False,
            (TaskStatus.PENDING, TaskStatus.COMPLETED),
        ),
        (
            (TaskStatus.RUNNING, TaskStatus.PAUSED),
            False,
            (TaskStatus.RUNNING, TaskStatus.PAUSED),
        ),
        (
            (TaskStatus.PAUSING, TaskStatus.PENDING, TaskStatus.RUNNING, TaskStatus.PAUSED),
            False,
            (TaskStatus.PENDING, TaskStatus.RUNNING, TaskStatus.PAUSING, TaskStatus.PAUSED),
        ),
    ],
)
async def test_project_eligibility_matrix(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    child_statuses: tuple[TaskStatus, ...],
    expected_eligible: bool,
    expected_statuses: tuple[TaskStatus, ...],
) -> None:
    project = await _seed_project(db_session)
    for index, status in enumerate(child_statuses):
        await _seed_task(db_session, project, status, name=f"Task {index}")
    await db_session.commit()
    service = ExportService(session_factory)

    eligibility = await service.check_eligibility("project", project.id)

    assert eligibility.scope_type is ExportScope.PROJECT
    assert eligibility.statuses == expected_statuses
    assert eligibility.eligible is expected_eligible
    assert eligibility.nonterminal_statuses == tuple(
        status for status in expected_statuses if status not in TERMINAL_EXPORT_STATUSES
    )
    if expected_eligible:
        await (await service.prepare("project", project.id, "csv")).aclose()
    else:
        with pytest.raises(ExportIneligibleError) as excinfo:
            await service.prepare("project", project.id, "csv")
        assert excinfo.value.eligibility == eligibility


async def test_missing_scopes_raise_typed_not_found(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    service = ExportService(session_factory)

    for scope in (ExportScope.TASK, ExportScope.PROJECT):
        with pytest.raises(ExportScopeNotFoundError) as check_exc:
            await service.check_eligibility(scope, uuid4())
        assert check_exc.value.scope_type is scope

        with pytest.raises(ExportScopeNotFoundError):
            await service.prepare(scope, uuid4(), ExportFormat.JSON)


async def test_task_json_schema_fidelity_and_deterministic_order(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    later = BASE_TIME + timedelta(seconds=5)
    earlier = BASE_TIME
    findings = [
        _finding(
            task,
            step,
            1,
            finding_id=UUID(int=3),
            discovered_at=later,
            target="third.example.test",
            title="Third ID",
            severity=Severity.HIGH,
            port=443,
            protocol="tcp",
            url="https://third.example.test",
            status_code=200,
            details={"service": "https", "tls": True},
            raw_line="443/tcp open https",
        ),
        _finding(
            task,
            step,
            2,
            finding_id=UUID(int=2),
            discovered_at=later,
            title="Second ID",
        ),
        _finding(
            task,
            step,
            3,
            finding_id=UUID(int=1),
            discovered_at=later,
            title="First ID",
        ),
        _finding(
            task,
            step,
            4,
            finding_id=UUID(int=100),
            discovered_at=earlier,
            title="Oldest",
        ),
    ]
    db_session.add_all(findings)
    await db_session.commit()
    service = ExportService(session_factory)

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    assert download.content_type == "application/json; charset=utf-8"
    assert download.filename == f"task-{task.id}.json"
    assert download.headers == {
        "Content-Disposition": f'attachment; filename="task-{task.id}.json"'
    }
    report = json.loads(await _collect(download))

    assert set(report) == {"scope_type", "scope_id", "findings"}
    assert report["scope_type"] == "task"
    assert report["scope_id"] == str(task.id)
    assert [item["id"] for item in report["findings"]] == [
        str(UUID(int=3)),
        str(UUID(int=2)),
        str(UUID(int=1)),
        str(UUID(int=100)),
    ]
    assert all(set(item) == set(FindingRead.model_fields) for item in report["findings"])

    expected = {
        str(finding.id): FindingRead.model_validate(finding).model_dump(mode="json")
        for finding in findings
    }
    for item in report["findings"]:
        assert item == expected[item["id"]]
    assert expected[str(UUID(int=3))]["details"] == {"service": "https", "tls": True}
    assert expected[str(UUID(int=3))]["raw_line"] == "443/tcp open https"
    assert expected[str(UUID(int=3))]["dedup_key"] == _dedup(1)


async def test_project_report_is_scoped_and_ordered_across_tasks(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(db_session, "Included")
    other_project = await _seed_project(db_session, "Excluded")
    first_task, first_step = await _seed_task(
        db_session, project, TaskStatus.COMPLETED, "First"
    )
    second_task, second_step = await _seed_task(
        db_session, project, TaskStatus.STOPPED, "Second"
    )
    other_task, other_step = await _seed_task(
        db_session, other_project, TaskStatus.COMPLETED, "Other"
    )
    db_session.add_all(
        [
            _finding(first_task, first_step, 10, finding_id=UUID(int=10), title="A"),
            _finding(
                second_task,
                second_step,
                11,
                finding_id=UUID(int=11),
                discovered_at=BASE_TIME + timedelta(seconds=1),
                title="B",
            ),
            _finding(other_task, other_step, 12, finding_id=UUID(int=12), title="C"),
        ]
    )
    await db_session.commit()
    service = ExportService(session_factory)

    eligibility = await service.check_eligibility(ExportScope.PROJECT, project.id)
    assert eligibility.statuses == (TaskStatus.STOPPED, TaskStatus.COMPLETED)
    download = await service.prepare(ExportScope.PROJECT, project.id, ExportFormat.JSON)
    report = json.loads(await _collect(download))

    assert report["scope_type"] == "project"
    assert report["scope_id"] == str(project.id)
    assert [item["title"] for item in report["findings"]] == ["B", "A"]


async def test_empty_reports_keep_json_shape_and_csv_header(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(db_session)
    task, _ = await _seed_task(db_session, project)
    empty_project = await _seed_project(db_session, "No tasks")
    await db_session.commit()
    service = ExportService(session_factory)

    json_download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    assert json.loads(await _collect(json_download)) == {
        "scope_type": "task",
        "scope_id": str(task.id),
        "findings": [],
    }

    expected_csv = (",".join(CSV_COLUMNS) + "\r\n").encode("utf-8")
    for scope, scope_id in (
        (ExportScope.TASK, task.id),
        (ExportScope.PROJECT, empty_project.id),
    ):
        csv_download = await service.prepare(scope, scope_id, ExportFormat.CSV)
        assert csv_download.content_type == "text/csv; charset=utf-8"
        assert csv_download.filename == f"{scope.value}-{scope_id}.csv"
        raw = await _collect(csv_download)
        assert raw == expected_csv
        assert _csv_rows(raw) == [list(CSV_COLUMNS)]


async def test_csv_formula_injection_and_rfc4180_round_trip(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    quoted_title = 'quoted, "comma" and\r\nnewline'
    dangerous = _finding(
        task,
        step,
        20,
        finding_id=UUID(int=20),
        target="=cmd|' /C calc'!A0",
        title="+SUM(1,1)",
        protocol="@SUM(A1)",
        url="-2+3",
        raw_line="\t=1+1",
        details={"note": "=danger", "nested": [1, 2]},
    )
    carriage = _finding(
        task,
        step,
        21,
        finding_id=UUID(int=21),
        title=quoted_title,
        raw_line="\r=2+2",
    )
    db_session.add_all([dangerous, carriage])
    await db_session.commit()
    service = ExportService(session_factory)

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.CSV)
    raw = await _collect(download)
    rows = _csv_rows(raw)

    assert rows[0] == list(CSV_COLUMNS)
    assert set(CSV_COLUMNS) == set(FindingRead.model_fields)
    assert len(rows) == 3
    id_index = CSV_COLUMNS.index("id")

    def row_for(finding_id: UUID) -> dict[str, str]:
        match = next(row for row in rows[1:] if row[id_index] == str(finding_id))
        return dict(zip(CSV_COLUMNS, match, strict=True))

    dangerous_row = row_for(UUID(int=20))
    assert dangerous_row["target"] == "'=cmd|' /C calc'!A0"
    assert dangerous_row["title"] == "'+SUM(1,1)"
    assert dangerous_row["protocol"] == "'@SUM(A1)"
    assert dangerous_row["url"] == "'-2+3"
    assert dangerous_row["raw_line"] == "'\t=1+1"
    assert json.loads(dangerous_row["details"]) == {"nested": [1, 2], "note": "=danger"}
    assert dangerous_row["port"] == ""
    assert dangerous_row["status_code"] == ""

    carriage_row = row_for(UUID(int=21))
    assert carriage_row["raw_line"] == "'\r=2+2"
    assert carriage_row["title"] == quoted_title

    # JSON and CSV carry the same field values for the same snapshot.
    json_download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    payloads = {
        item["id"]: item
        for item in json.loads(await _collect(json_download))["findings"]
    }
    expected_payload = payloads[str(UUID(int=20))]
    assert dangerous_row["discovered_at"] == expected_payload["discovered_at"]
    assert dangerous_row["tool_name"] == expected_payload["tool_name"]
    assert dangerous_row["finding_type"] == expected_payload["finding_type"]
    assert dangerous_row["dedup_key"] == expected_payload["dedup_key"]
    assert dangerous_row["task_id"] == expected_payload["task_id"]
    assert dangerous_row["project_id"] == expected_payload["project_id"]
    assert dangerous_row["step_id"] == expected_payload["step_id"]


async def test_updates_after_snapshot_are_excluded(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    original = _finding(task, step, 30, finding_id=UUID(int=30), title="before")
    db_session.add(original)
    await db_session.commit()
    service = ExportService(session_factory)

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)

    async with session_factory() as mutator:
        await mutator.execute(
            update(Finding).where(Finding.id == original.id).values(title="after")
        )
        mutator.add(
            _finding(
                task,
                step,
                31,
                finding_id=UUID(int=31),
                discovered_at=BASE_TIME + timedelta(seconds=1),
                title="late insert",
            )
        )
        await mutator.commit()

    snapshot_report = json.loads(await _collect(download))
    assert [item["title"] for item in snapshot_report["findings"]] == ["before"]

    follow_up = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    follow_up_report = json.loads(await _collect(follow_up))
    assert [item["title"] for item in follow_up_report["findings"]] == [
        "late insert",
        "after",
    ]


@pytest.fixture()
async def pooled_export(
    test_engine: AsyncEngine,
) -> AsyncIterator[tuple[ExportService, AsyncEngine]]:
    """One-connection pool so checked-out connections prove cleanup."""
    engine = create_async_engine(test_engine.url, pool_size=1, max_overflow=0)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        yield ExportService(factory), engine
    finally:
        await engine.dispose()


async def test_partial_consumption_releases_cursor_transaction_and_connection(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all(
        [_finding(task, step, 40 + index, title=f"Finding {index}") for index in range(20)]
    )
    await db_session.commit()
    assert _checked_out_connections(engine) == 0

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    assert _checked_out_connections(engine) == 1

    chunks = download.iter_chunks()
    await anext(chunks)
    await anext(chunks)
    assert download.items_written == 1
    await chunks.aclose()

    assert download.closed is True
    assert download.items_written == 1
    assert _checked_out_connections(engine) == 0
    await download.aclose()
    await download.aclose()

    follow_up = await service.prepare(ExportScope.TASK, task.id, ExportFormat.CSV)
    assert _checked_out_connections(engine) == 1
    rows = _csv_rows(await _collect(follow_up))
    assert len(rows) == 21
    assert _checked_out_connections(engine) == 0


async def test_ineligible_prepare_releases_pooled_connection(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, _ = await _seed_task(db_session, project, TaskStatus.RUNNING)
    await db_session.commit()

    with pytest.raises(ExportIneligibleError):
        await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)

    assert _checked_out_connections(engine) == 0


async def test_cancelled_consumer_closes_download_and_connection(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 60 + index) for index in range(5)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    reached_partial_body = asyncio.Event()
    blocker = asyncio.Event()

    async def consume() -> None:
        async with download:
            async for _chunk in download.iter_chunks():
                if download.items_written:
                    reached_partial_body.set()
                    await blocker.wait()

    consumer = asyncio.create_task(consume())
    try:
        await asyncio.wait_for(reached_partial_body.wait(), timeout=5.0)
        consumer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await consumer
    finally:
        if not consumer.done():
            consumer.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await consumer

    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_iterator_is_single_use(
    db_session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    project = await _seed_project(db_session)
    task, _ = await _seed_task(db_session, project)
    await db_session.commit()
    service = ExportService(session_factory)

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    await _collect(download)

    with pytest.raises(RuntimeError, match="only be consumed once"):
        await anext(download.iter_chunks())


async def test_orm_fetch_is_bounded_per_chunk(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    findings = [
        _finding(task, step, 200 + index, title=f"Bounded {index}")
        for index in range(121)
    ]
    db_session.add_all(findings)
    await db_session.commit()

    fetched_rows: list[int] = []
    _instrument_server_cursor(monkeypatch, fetched_rows)

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    chunks = download.iter_chunks()
    first_chunk = await anext(chunks)
    second_chunk = await anext(chunks)

    # One finding has been yielded, but only one bounded batch is materialized.
    assert download.items_written == 1
    assert 0 < len(download._session.identity_map) <= EXPORT_FETCH_CHUNK_SIZE
    assert max(fetched_rows) <= EXPORT_FETCH_CHUNK_SIZE
    assert sum(fetched_rows) <= EXPORT_FETCH_CHUNK_SIZE
    assert sum(fetched_rows) < len(findings)

    remaining = [chunk async for chunk in chunks]
    report = json.loads(b"".join([first_chunk, second_chunk, *remaining]))
    expected_ids = [
        str(finding.id)
        for finding in sorted(
            findings,
            key=lambda item: (item.discovered_at, item.id),
            reverse=True,
        )
    ]
    assert [item["id"] for item in report["findings"]] == expected_ids
    assert all(
        set(item) == set(FindingRead.model_fields) for item in report["findings"]
    )
    assert max(fetched_rows) <= EXPORT_FETCH_CHUNK_SIZE
    assert sum(fetched_rows) == len(findings)
    assert len([count for count in fetched_rows if count]) >= 2
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_as_response_streams_complete_report_and_releases_connection(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all(
        [_finding(task, step, 300 + index) for index in range(3)]
    )
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    assert isinstance(response, ExportStreamingResponse)
    messages: list[Message] = []

    async def receive() -> Message:
        raise AssertionError("ASGI 2.4 response must not wait for receive")

    async def send(message: Message) -> None:
        messages.append(message)

    await response(_http_scope(), receive, send)

    body = b"".join(
        message.get("body", b"")
        for message in messages
        if message["type"] == "http.response.body"
    )
    report = json.loads(body)
    assert [item["title"] for item in report["findings"]] == [
        "Finding",
        "Finding",
        "Finding",
    ]
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_response_start_send_failure_releases_before_body_starts(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 400 + index) for index in range(3)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    messages: list[Message] = []

    async def receive() -> Message:
        raise AssertionError("ASGI 2.4 response must not wait for receive")

    async def send(message: Message) -> None:
        messages.append(message)
        if message["type"] == "http.response.start":
            raise OSError("response start send failed")

    with pytest.raises(ClientDisconnect):
        await response(_http_scope(), receive, send)

    assert [message["type"] for message in messages] == ["http.response.start"]
    assert download.items_written == 0
    assert download._result is None
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_midstream_send_failure_releases_without_draining_rows(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    findings = [
        _finding(task, step, 500 + index, title=f"Midstream {index}")
        for index in range(121)
    ]
    db_session.add_all(findings)
    await db_session.commit()

    fetched_rows: list[int] = []
    _instrument_server_cursor(monkeypatch, fetched_rows)

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    body_messages = 0

    async def receive() -> Message:
        raise AssertionError("ASGI 2.4 response must not wait for receive")

    async def send(message: Message) -> None:
        nonlocal body_messages
        if message["type"] != "http.response.body":
            return
        if not message.get("body"):
            return
        body_messages += 1
        if body_messages >= 2:
            raise OSError("client disconnected after the first finding")

    with pytest.raises(ClientDisconnect):
        await response(_http_scope(), receive, send)

    assert download.items_written == 1
    assert download.closed is True
    assert sum(fetched_rows) <= EXPORT_FETCH_CHUNK_SIZE
    assert sum(fetched_rows) < len(findings)
    assert _checked_out_connections(engine) == 0


async def test_cancelled_http_response_releases_download_and_connection(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 600 + index) for index in range(5)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    first_finding_sent = asyncio.Event()
    block_send = asyncio.Event()

    async def receive() -> Message:
        raise AssertionError("ASGI 2.4 response must not wait for receive")

    async def send(message: Message) -> None:
        if message["type"] == "http.response.body" and download.items_written:
            first_finding_sent.set()
            await block_send.wait()

    response_task = asyncio.create_task(
        response(_http_scope(), receive, send)
    )
    try:
        await asyncio.wait_for(first_finding_sent.wait(), timeout=5.0)
        response_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await response_task
    finally:
        if not response_task.done():
            response_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await response_task

    assert download.items_written == 1
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_legacy_disconnect_path_releases_download_and_connection(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
) -> None:
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 700 + index) for index in range(5)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    first_finding_sent = asyncio.Event()
    block_send = asyncio.Event()

    async def send(message: Message) -> None:
        if message["type"] == "http.response.body" and download.items_written:
            first_finding_sent.set()
            await block_send.wait()

    async def receive() -> Message:
        await asyncio.wait_for(first_finding_sent.wait(), timeout=5.0)
        return {"type": "http.disconnect"}

    await asyncio.wait_for(
        response(_http_scope("2.0"), receive, send), timeout=5.0
    )

    assert download.items_written == 1
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


def _assert_cleanup_pending(
    download: ExportDownload, engine: AsyncEngine
) -> None:
    """Prove the barrier is holding cleanup while a connection is checked out."""
    assert download.closed is False
    assert _checked_out_connections(engine) == 1


def _assert_released(
    download: ExportDownload, result: AsyncResult[Any], engine: AsyncEngine
) -> None:
    """Prove the finalizer completed and every database resource is released."""
    close_task = download._close_task
    assert close_task is not None
    assert close_task.done() is True
    assert close_task.cancelled() is False
    assert result.closed is True
    assert download._result is None
    assert download._session.in_transaction() is False
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


def _pause_session_rollback(
    monkeypatch: pytest.MonkeyPatch,
    session: AsyncSession,
    paused: asyncio.Event,
    release: asyncio.Event,
) -> list[int]:
    """Hold the real finalizer between cursor close and rollback/session close."""
    original_rollback = session.rollback
    calls: list[int] = []

    async def paused_rollback() -> None:
        calls.append(1)
        paused.set()
        await release.wait()
        await original_rollback()

    monkeypatch.setattr(session, "rollback", paused_rollback)
    return calls


def _pause_result_close(
    monkeypatch: pytest.MonkeyPatch,
    result: AsyncResult[Any],
    paused: asyncio.Event,
    release: asyncio.Event,
) -> list[int]:
    """Hold the real finalizer while the server-side cursor close is pending."""
    original_close = AsyncResult.close
    calls: list[int] = []

    async def paused_close(target: AsyncResult[Any]) -> None:
        if target is result:
            calls.append(1)
            paused.set()
            await release.wait()
        await original_close(target)

    monkeypatch.setattr(AsyncResult, "close", paused_close)
    return calls


async def test_anyio_cancel_scope_response_releases_before_unwind(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AnyIO level cancellation must not outrun database resource release."""
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 800 + index) for index in range(5)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    first_finding_sent = asyncio.Event()
    finalizer_paused = asyncio.Event()
    release_finalizer = asyncio.Event()
    rollback_calls = _pause_session_rollback(
        monkeypatch, download._session, finalizer_paused, release_finalizer
    )

    async def receive() -> Message:
        raise AssertionError("ASGI 2.4 response must not wait for receive")

    async def send(message: Message) -> None:
        if message["type"] == "http.response.body" and download.items_written:
            first_finding_sent.set()
            await asyncio.Event().wait()

    scopes: list[anyio.CancelScope] = []
    cancellations: list[asyncio.CancelledError] = []

    async def run_response() -> None:
        with anyio.CancelScope() as scope:
            scopes.append(scope)
            try:
                await response(_http_scope(), receive, send)
            except asyncio.CancelledError as exc:
                cancellations.append(exc)
                raise

    response_task = asyncio.create_task(run_response())
    await asyncio.wait_for(first_finding_sent.wait(), timeout=5.0)
    target_result = cast(AsyncResult[Any], download._result)
    assert download.items_written == 1

    scopes[0].cancel()
    await asyncio.wait_for(finalizer_paused.wait(), timeout=5.0)
    # The finalizer is paused mid-cleanup and the cancelled response must
    # still be waiting for it, not unwound with the connection checked out.
    _assert_cleanup_pending(download, engine)

    release_finalizer.set()
    await asyncio.wait_for(response_task, timeout=5.0)

    assert len(cancellations) == 1
    assert rollback_calls == [1]
    _assert_released(download, target_result, engine)
    assert download.items_written == 1

    await download.aclose()
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_direct_aclose_survives_repeated_native_cancels(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two native Task.cancel() calls must not cancel a barrier-paused finalizer."""
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all(
        [_finding(task, step, 900 + index, title=f"Finding {index}") for index in range(20)]
    )
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    chunks = download.iter_chunks()
    await anext(chunks)
    await anext(chunks)
    assert download.items_written == 1
    target_result = cast(AsyncResult[Any], download._result)
    assert target_result.closed is False

    finalizer_paused = asyncio.Event()
    release_finalizer = asyncio.Event()
    close_calls = _pause_result_close(
        monkeypatch, target_result, finalizer_paused, release_finalizer
    )

    closer = asyncio.create_task(download.aclose())
    concurrent_close = asyncio.create_task(download.aclose())
    await asyncio.wait_for(finalizer_paused.wait(), timeout=5.0)
    closer.cancel()
    await asyncio.sleep(0)
    closer.cancel()
    await asyncio.sleep(0)

    # Both caller cancellations landed while the real cursor close is held.
    # The finalizer is untouched, so nothing has been released yet.
    _assert_cleanup_pending(download, engine)
    assert close_calls == [1]

    release_finalizer.set()
    with pytest.raises(asyncio.CancelledError):
        await closer
    # A concurrent, uncancelled closer still observes the same completion.
    await concurrent_close

    _assert_released(download, target_result, engine)

    # Retries are harmless and the pooled connection remains reusable.
    await download.aclose()
    await download.aclose()
    assert _checked_out_connections(engine) == 0

    follow_up = await service.prepare(ExportScope.TASK, task.id, ExportFormat.CSV)
    assert _checked_out_connections(engine) == 1
    rows = _csv_rows(await _collect(follow_up))
    assert len(rows) == 21
    assert _checked_out_connections(engine) == 0
    await chunks.aclose()


async def test_repeated_native_cancels_during_response_cleanup(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Repeated native cancels during the ASGI unwind wait for real completion."""
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 1000 + index) for index in range(5)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    response = download.as_response()
    first_finding_sent = asyncio.Event()
    finalizer_paused = asyncio.Event()
    release_finalizer = asyncio.Event()
    rollback_calls = _pause_session_rollback(
        monkeypatch, download._session, finalizer_paused, release_finalizer
    )

    async def receive() -> Message:
        raise AssertionError("ASGI 2.4 response must not wait for receive")

    async def send(message: Message) -> None:
        if message["type"] == "http.response.body" and download.items_written:
            first_finding_sent.set()
            await asyncio.Event().wait()

    response_task = asyncio.create_task(response(_http_scope(), receive, send))
    await asyncio.wait_for(first_finding_sent.wait(), timeout=5.0)
    target_result = cast(AsyncResult[Any], download._result)
    assert download.items_written == 1

    response_task.cancel()
    await asyncio.wait_for(finalizer_paused.wait(), timeout=5.0)
    for _ in range(8):
        response_task.cancel()
        await asyncio.sleep(0)

    # Cleanup is still paused and the response task has not released anything.
    _assert_cleanup_pending(download, engine)

    release_finalizer.set()
    with pytest.raises(asyncio.CancelledError):
        await response_task

    assert rollback_calls == [1]
    _assert_released(download, target_result, engine)
    assert download.items_written == 1

    await download.aclose()
    assert download.closed is True
    assert _checked_out_connections(engine) == 0


async def test_finalizer_completion_in_same_turn_propagates_cancellation(
    db_session: AsyncSession,
    pooled_export: tuple[ExportService, AsyncEngine],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cancellation arriving as the finalizer completes must not be swallowed.

    The real session's ``close()`` finishes first and cancels the waiting
    caller in the same event-loop turn. `_await_cleanup_task` then observes
    the finalizer already done while unwinding with ``CancelledError``. The
    cancellation must be recorded before the completion check, re-raised
    after the finalizer's real completion, and leave no snapshot resources
    checked out.
    """
    service, engine = pooled_export
    project = await _seed_project(db_session)
    task, step = await _seed_task(db_session, project)
    db_session.add_all([_finding(task, step, 1100 + index) for index in range(3)])
    await db_session.commit()

    download = await service.prepare(ExportScope.TASK, task.id, ExportFormat.JSON)
    session = download._session
    original_close = session.close
    closer_holder: list[asyncio.Task[None]] = []
    completion_cancel_issued = asyncio.Event()

    async def close_and_cancel_completion_turn() -> None:
        await original_close()
        closer_holder[0].cancel("finalizer-completion-race")
        completion_cancel_issued.set()

    monkeypatch.setattr(session, "close", close_and_cancel_completion_turn)

    closer = asyncio.create_task(download.aclose())
    closer_holder.append(closer)

    with pytest.raises(asyncio.CancelledError):
        await closer

    assert completion_cancel_issued.is_set()
    assert closer.cancelled() is True
    assert closer.cancelling() >= 1
    close_task = download._close_task
    assert close_task is not None
    assert close_task.done() is True
    assert close_task.cancelled() is False
    assert session.in_transaction() is False
    assert download.closed is True
    assert _checked_out_connections(engine) == 0

    # The propagated cancellation does not poison later idempotent closes or
    # leave the pooled connection unusable.
    await download.aclose()
    assert download.closed is True
    assert _checked_out_connections(engine) == 0

    follow_up = await service.prepare(ExportScope.TASK, task.id, ExportFormat.CSV)
    assert _checked_out_connections(engine) == 1
    rows = _csv_rows(await _collect(follow_up))
    assert len(rows) == 4
    assert _checked_out_connections(engine) == 0
