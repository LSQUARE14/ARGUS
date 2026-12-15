"""Guarded PostgreSQL checks for read-only paginated reporting findings queries."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_findings import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, query_findings_page
from app.schemas.finding import FindingFilterParams, FindingRead, PaginatedFindings

BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


async def _assert_recon_test(session: AsyncSession) -> None:
    database = await session.scalar(text("SELECT current_database()"))
    assert database == "recon_test"


@asynccontextmanager
async def _guarded_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        await _assert_recon_test(session)
        yield session


@pytest.fixture()
async def guarded_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Prove the test session factory is bound to the isolated recon_test database."""
    async with session_factory() as session:
        await _assert_recon_test(session)
    yield session_factory


async def _create_project(session: AsyncSession, name: str) -> UUID:
    project = Project(
        id=uuid4(),
        name=name,
        targets=["example.test"],
        authorized_confirmed=True,
    )
    session.add(project)
    await session.flush()
    return project.id


async def _create_scope(session: AsyncSession, project_id: UUID, name: str) -> _Scope:
    task = ScanTask(
        id=uuid4(),
        project_id=project_id,
        name=name,
        targets=["example.test"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config={},
        status=TaskStatus.PENDING,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        id=uuid4(),
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=["example.test"],
        status=TaskStatus.PENDING,
        checkpoint_data={},
    )
    session.add(step)
    await session.flush()
    return _Scope(project_id=project_id, task_id=task.id, step_id=step.id)


def _dedup_key(task_id: UUID, finding_id: UUID) -> str:
    return hashlib.sha256(f"{task_id}:{finding_id}".encode()).hexdigest()


def _add_finding(
    session: AsyncSession,
    scope: _Scope,
    *,
    finding_id: UUID | None = None,
    target: str = "example.test",
    title: str | None = None,
    tool_name: ToolName = ToolName.NMAP,
    finding_type: FindingType = FindingType.PORT,
    severity: Severity = Severity.INFO,
    port: int | None = None,
    protocol: str | None = None,
    url: str | None = None,
    status_code: int | None = None,
    details: dict[str, Any] | None = None,
    raw_line: str | None = None,
    discovered_at: datetime = BASE_TIME,
) -> UUID:
    identity = finding_id if finding_id is not None else uuid4()
    session.add(
        Finding(
            id=identity,
            task_id=scope.task_id,
            step_id=scope.step_id,
            project_id=scope.project_id,
            tool_name=tool_name,
            finding_type=finding_type,
            target=target,
            title=target if title is None else title,
            severity=severity,
            port=port,
            protocol=protocol,
            url=url,
            status_code=status_code,
            details={"fixture": True} if details is None else details,
            raw_line=f"raw line for {target}" if raw_line is None else raw_line,
            dedup_key=_dedup_key(scope.task_id, identity),
            discovered_at=discovered_at,
        )
    )
    return identity


async def _query(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    task_id: UUID | None = None,
    filters: FindingFilterParams | None = None,
) -> PaginatedFindings:
    async with _guarded_session(session_factory) as session:
        return await query_findings_page(session, filters, task_id=task_id)


def _ids(page: PaginatedFindings) -> list[UUID]:
    return [item.id for item in page.items]


async def _snapshot_domain_tables(
    session_factory: async_sessionmaker[AsyncSession],
) -> dict[str, list[tuple[Any, ...]]]:
    snapshot: dict[str, list[tuple[Any, ...]]] = {}
    async with _guarded_session(session_factory) as session:
        for table in ("projects", "scan_templates", "scan_tasks", "task_steps", "findings"):
            rows = (await session.execute(text(f"SELECT * FROM {table} ORDER BY id"))).all()
            snapshot[table] = [tuple(row) for row in rows]
    return snapshot


async def test_global_query_orders_newest_first_with_id_tiebreak_and_paginates(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    ids = [UUID(int=value) for value in range(1, 6)]
    expected_order = [ids[3], ids[2], ids[1], ids[4], ids[0]]
    timestamps = {
        ids[0]: BASE_TIME,
        ids[1]: BASE_TIME + timedelta(seconds=1),
        ids[2]: BASE_TIME + timedelta(seconds=2),
        ids[3]: BASE_TIME + timedelta(seconds=2),
        ids[4]: BASE_TIME,
    }
    async with _guarded_session(guarded_factory) as session:
        first_project = await _create_project(session, "First project")
        first_scope = await _create_scope(session, first_project, "First task")
        second_project = await _create_project(session, "Second project")
        second_scope = await _create_scope(session, second_project, "Second task")
        for index, finding_id in enumerate(ids):
            if finding_id == ids[3]:
                _add_finding(
                    session,
                    second_scope,
                    finding_id=finding_id,
                    target="https://app.example.test/login",
                    title="Critical finding",
                    tool_name=ToolName.NUCLEI,
                    finding_type=FindingType.VULNERABILITY,
                    severity=Severity.CRITICAL,
                    port=443,
                    protocol="tcp",
                    url="https://app.example.test/login",
                    status_code=200,
                    details={"source": "fixture", "nested": {"rules": ["a"]}},
                    raw_line="raw line for rich finding",
                    discovered_at=timestamps[finding_id],
                )
                continue
            scope = first_scope if index % 2 == 0 else second_scope
            _add_finding(
                session,
                scope,
                finding_id=finding_id,
                target=f"finding-{index}.example.test",
                discovered_at=timestamps[finding_id],
            )
        await session.commit()

    page_one = await _query(guarded_factory, filters=FindingFilterParams(page=1, page_size=2))
    page_one_repeat = await _query(
        guarded_factory, filters=FindingFilterParams(page=1, page_size=2)
    )
    page_two = await _query(guarded_factory, filters=FindingFilterParams(page=2, page_size=2))
    page_three = await _query(guarded_factory, filters=FindingFilterParams(page=3, page_size=2))
    page_four = await _query(guarded_factory, filters=FindingFilterParams(page=4, page_size=2))

    assert page_one == page_one_repeat
    assert (page_one.total, page_one.pages, page_one.page, page_one.page_size) == (5, 3, 1, 2)
    assert _ids(page_one) == expected_order[:2]
    assert (page_two.total, page_two.pages, page_two.page) == (5, 3, 2)
    assert _ids(page_two) == expected_order[2:4]
    assert (page_three.total, page_three.pages, page_three.page) == (5, 3, 3)
    assert _ids(page_three) == expected_order[4:]
    assert page_four.items == []
    assert (page_four.total, page_four.pages, page_four.page) == (5, 3, 4)

    combined = [item.id for page in (page_one, page_two, page_three) for item in page.items]
    assert combined == expected_order
    assert len(set(combined)) == 5

    rich = next(item for item in page_one.items if item.id == ids[3])
    assert rich == FindingRead(
        id=ids[3],
        task_id=second_scope.task_id,
        project_id=second_scope.project_id,
        step_id=second_scope.step_id,
        tool_name=ToolName.NUCLEI,
        finding_type=FindingType.VULNERABILITY,
        target="https://app.example.test/login",
        title="Critical finding",
        severity=Severity.CRITICAL,
        port=443,
        protocol="tcp",
        url="https://app.example.test/login",
        status_code=200,
        details={"source": "fixture", "nested": {"rules": ["a"]}},
        raw_line="raw line for rich finding",
        dedup_key=_dedup_key(second_scope.task_id, ids[3]),
        discovered_at=timestamps[ids[3]],
    )

    default_page = await _query(guarded_factory)
    assert (
        default_page.page,
        default_page.page_size,
        default_page.pages,
        default_page.total,
    ) == (1, DEFAULT_PAGE_SIZE, 1, 5)
    assert _ids(default_page) == expected_order

    max_page = await _query(guarded_factory, filters=FindingFilterParams(page_size=MAX_PAGE_SIZE))
    assert max_page.page_size == MAX_PAGE_SIZE
    assert _ids(max_page) == expected_order

    huge_page = await _query(
        guarded_factory,
        filters=FindingFilterParams(page=10**30, page_size=MAX_PAGE_SIZE),
    )
    assert huge_page.items == []
    assert (huge_page.page, huge_page.total, huge_page.pages) == (10**30, 5, 1)


async def test_task_scope_isolates_findings_and_filtered_metadata(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_factory) as session:
        first_project = await _create_project(session, "Task isolation project")
        task_a = await _create_scope(session, first_project, "Task A")
        task_b = await _create_scope(session, first_project, "Task B")
        second_project = await _create_project(session, "Other project")
        task_c = await _create_scope(session, second_project, "Task C")
        a_new = _add_finding(
            session,
            task_a,
            target="a-new.example.test",
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(hours=1),
        )
        a_old = _add_finding(
            session,
            task_a,
            target="a-old.example.test",
            severity=Severity.LOW,
            discovered_at=BASE_TIME,
        )
        b_finding = _add_finding(
            session,
            task_b,
            target="b.example.test",
            tool_name=ToolName.NUCLEI,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(hours=2),
        )
        c_finding = _add_finding(
            session,
            task_c,
            target="c.example.test",
            tool_name=ToolName.NUCLEI,
            severity=Severity.CRITICAL,
            discovered_at=BASE_TIME + timedelta(hours=3),
        )
        await session.commit()

    task_a_page = await _query(guarded_factory, task_id=task_a.task_id)
    assert _ids(task_a_page) == [a_new, a_old]
    assert (task_a_page.total, task_a_page.pages) == (2, 1)

    task_b_page = await _query(guarded_factory, task_id=task_b.task_id)
    assert _ids(task_b_page) == [b_finding]
    assert (task_b_page.total, task_b_page.pages) == (1, 1)

    task_c_page = await _query(guarded_factory, task_id=task_c.task_id)
    assert _ids(task_c_page) == [c_finding]
    assert task_c_page.items[0].project_id == second_project

    global_page = await _query(guarded_factory)
    assert _ids(global_page) == [c_finding, b_finding, a_new, a_old]
    assert global_page.total == 4

    task_a_nuclei = await _query(
        guarded_factory,
        task_id=task_a.task_id,
        filters=FindingFilterParams(tool=ToolName.NUCLEI),
    )
    assert task_a_nuclei.items == []
    assert (task_a_nuclei.total, task_a_nuclei.pages) == (0, 0)

    global_nuclei = await _query(guarded_factory, filters=FindingFilterParams(tool=ToolName.NUCLEI))
    assert set(_ids(global_nuclei)) == {b_finding, c_finding}
    assert global_nuclei.total == 2

    task_a_high = await _query(
        guarded_factory,
        task_id=task_a.task_id,
        filters=FindingFilterParams(severity=Severity.HIGH),
    )
    assert _ids(task_a_high) == [a_new]
    assert task_a_high.total == 1

    missing_task = await _query(guarded_factory, task_id=uuid4())
    assert missing_task == PaginatedFindings(
        items=[],
        total=0,
        page=1,
        page_size=DEFAULT_PAGE_SIZE,
        pages=0,
    )


async def test_filters_combine_and_keep_filtered_pagination_metadata(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_factory) as session:
        project_id = await _create_project(session, "Filters project")
        scope = await _create_scope(session, project_id, "Filters task")
        other_scope = await _create_scope(session, project_id, "Other task")
        f1 = _add_finding(
            session,
            scope,
            target="10.0.0.10",
            title="Database exposed",
            tool_name=ToolName.NMAP,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=6),
        )
        f2 = _add_finding(
            session,
            scope,
            target="10.0.0.11",
            title="SSH service",
            tool_name=ToolName.NMAP,
            severity=Severity.MEDIUM,
            discovered_at=BASE_TIME + timedelta(seconds=5),
        )
        f3 = _add_finding(
            session,
            scope,
            target="https://admin.example.test",
            title="Web admin panel",
            tool_name=ToolName.NMAP,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=4),
        )
        f4 = _add_finding(
            session,
            scope,
            target="https://shop.example.test/login",
            title="SQL injection",
            tool_name=ToolName.NUCLEI,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=3),
        )
        f5 = _add_finding(
            session,
            scope,
            target="https://shop.example.test",
            title="Missing header",
            tool_name=ToolName.NUCLEI,
            severity=Severity.LOW,
            discovered_at=BASE_TIME + timedelta(seconds=2),
        )
        f6 = _add_finding(
            session,
            scope,
            target="https://shop.example.test/backup.zip",
            title="Interesting backup",
            tool_name=ToolName.DIRSEARCH,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=1),
        )
        f7 = _add_finding(
            session,
            scope,
            target="dev.example.test",
            title="Subdomain discovered",
            tool_name=ToolName.SUBFINDER,
            severity=Severity.INFO,
            discovered_at=BASE_TIME,
        )
        other_high = _add_finding(
            session,
            other_scope,
            target="https://shop.example.test/other",
            title="SQL injection duplicate",
            tool_name=ToolName.NMAP,
            severity=Severity.HIGH,
            discovered_at=BASE_TIME + timedelta(seconds=7),
        )
        await session.commit()

    nmap = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(tool=ToolName.NMAP),
    )
    assert _ids(nmap) == [f1, f2, f3]
    assert (nmap.total, nmap.pages) == (3, 1)

    high = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(severity=Severity.HIGH),
    )
    assert _ids(high) == [f1, f3, f4, f6]
    assert (high.total, high.pages) == (4, 1)

    query_shop = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(q="shop.example.test"),
    )
    assert _ids(query_shop) == [f4, f5, f6]
    assert (query_shop.total, query_shop.pages) == (3, 1)

    query_title = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(q="SSH"),
    )
    assert _ids(query_title) == [f2]

    combined = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(
            tool=ToolName.NMAP,
            severity=Severity.HIGH,
            q="admin",
        ),
    )
    assert _ids(combined) == [f3]
    assert (combined.total, combined.pages) == (1, 1)

    combined_nuclei = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(
            tool=ToolName.NUCLEI,
            severity=Severity.HIGH,
            q="sql",
        ),
    )
    assert _ids(combined_nuclei) == [f4]

    no_match = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(q="does-not-exist", page=7, page_size=2),
    )
    assert no_match == PaginatedFindings(
        items=[],
        total=0,
        page=7,
        page_size=2,
        pages=0,
    )

    filtered_page_one = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(
            severity=Severity.HIGH,
            page=1,
            page_size=2,
        ),
    )
    filtered_page_two = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(
            severity=Severity.HIGH,
            page=2,
            page_size=2,
        ),
    )
    assert filtered_page_one.total == 4
    assert filtered_page_one.pages == 2
    assert _ids(filtered_page_one) == [f1, f3]
    assert filtered_page_two.total == 4
    assert filtered_page_two.pages == 2
    assert _ids(filtered_page_two) == [f4, f6]

    global_high = await _query(guarded_factory, filters=FindingFilterParams(severity=Severity.HIGH))
    assert set(_ids(global_high)) == {f1, f3, f4, f6, other_high}
    assert global_high.total == 5

    all_global = await _query(guarded_factory)
    assert set(_ids(all_global)) == {f1, f2, f3, f4, f5, f6, f7, other_high}


async def test_query_filter_matches_title_or_target_case_insensitively_and_literally(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_factory) as session:
        project_id = await _create_project(session, "Literal query project")
        scope = await _create_scope(session, project_id, "Literal query task")
        sql_finding = _add_finding(
            session,
            scope,
            target="https://app.example.test/login",
            title="Critical SQL Injection",
            raw_line="raw unique_needle",
            url="https://app.example.test/url_needle",
            details={"needle": "details_needle"},
        )
        open_port = _add_finding(
            session,
            scope,
            target="10.0.0.5",
            title="Open Port 443",
        )
        percent = _add_finding(
            session,
            scope,
            target="percent.example.test",
            title="Percent 100% complete",
        )
        underscore = _add_finding(
            session,
            scope,
            target="underscore.example.test",
            title="Under_score",
        )
        backslash = _add_finding(
            session,
            scope,
            target="backslash.example.test",
            title="Back\\slash",
        )
        mixed = _add_finding(
            session,
            scope,
            target="mixed.example.test",
            title="Mixed %_\\ marker",
        )
        plain = _add_finding(
            session,
            scope,
            target="target.example.test",
            title="Plain finding",
        )
        await session.commit()

    async def query_ids(q: str) -> list[UUID]:
        page = await _query(
            guarded_factory,
            task_id=scope.task_id,
            filters=FindingFilterParams(q=q),
        )
        return _ids(page)

    assert await query_ids("critical sql") == [sql_finding]
    assert await query_ids("LOGIN") == [sql_finding]
    assert await query_ids("10.0.0.5") == [open_port]
    assert await query_ids("OPEN PORT") == [open_port]
    assert await query_ids("needle") == []
    assert set(await query_ids("%")) == {percent, mixed}
    assert set(await query_ids("_")) == {underscore, mixed}
    assert set(await query_ids("\\")) == {backslash, mixed}
    assert await query_ids("100%") == [percent]
    assert await query_ids("%_\\") == [mixed]
    assert await query_ids("' OR 1=1 --") == []
    assert set(await query_ids("")) == {
        sql_finding,
        open_port,
        percent,
        underscore,
        backslash,
        mixed,
        plain,
    }

    nul_page = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(q="a\x00b", page=3, page_size=10),
    )
    assert nul_page == PaginatedFindings(
        items=[],
        total=0,
        page=3,
        page_size=10,
        pages=0,
    )


async def test_query_is_read_only_disables_autoflush_and_reads_stored_values(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_factory) as session:
        project_id = await _create_project(session, "Read only project")
        scope = await _create_scope(session, project_id, "Read only task")
        stored_id = _add_finding(
            session,
            scope,
            target="stored.example.test",
            title="Stored original",
            discovered_at=BASE_TIME,
        )
        _add_finding(
            session,
            scope,
            target="second.example.test",
            title="Second stored",
            discovered_at=BASE_TIME + timedelta(seconds=1),
        )
        await session.commit()

    before = await _snapshot_domain_tables(guarded_factory)

    async with _guarded_session(guarded_factory) as session:
        stored_row = await session.get(Finding, stored_id)
        assert stored_row is not None
        stored_row.title = "Unflushed in-memory title"
        pending = Project()
        session.add(pending)
        assert stored_row in session.dirty
        assert pending in session.new

        global_page = await query_findings_page(session)
        task_page = await query_findings_page(session, task_id=scope.task_id)
        filtered_page = await query_findings_page(
            session,
            FindingFilterParams(tool=ToolName.NMAP, q="second"),
            task_id=scope.task_id,
        )

        assert pending in session.new
        assert stored_row in session.dirty
        assert stored_row.title == "Unflushed in-memory title"
        assert global_page.total == 2
        assert task_page.total == 2
        assert filtered_page.total == 1
        stored_item = next(item for item in task_page.items if item.id == stored_id)
        assert stored_item.title == "Stored original"
        assert await _snapshot_domain_tables(guarded_factory) == before

    assert await _snapshot_domain_tables(guarded_factory) == before


async def test_defaults_empty_state_and_bounded_filter_revalidation(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_factory) as session:
        assert await query_findings_page(session) == PaginatedFindings(
            items=[],
            total=0,
            page=1,
            page_size=DEFAULT_PAGE_SIZE,
            pages=0,
        )
        assert await query_findings_page(session, task_id=uuid4()) == PaginatedFindings(
            items=[],
            total=0,
            page=1,
            page_size=DEFAULT_PAGE_SIZE,
            pages=0,
        )

        project_id = await _create_project(session, "Bounds project")
        scope = await _create_scope(session, project_id, "Bounds task")
        _add_finding(session, scope, target="bounds.example.test")
        await session.commit()

        max_page = await query_findings_page(
            session,
            FindingFilterParams(page_size=MAX_PAGE_SIZE),
            task_id=scope.task_id,
        )
        assert max_page.page_size == MAX_PAGE_SIZE
        assert max_page.total == 1

        oversized = FindingFilterParams()
        oversized.page_size = MAX_PAGE_SIZE + 1
        with pytest.raises(ValidationError):
            await query_findings_page(session, oversized, task_id=scope.task_id)

        invalid_page = FindingFilterParams()
        invalid_page.page = 0
        with pytest.raises(ValidationError):
            await query_findings_page(session, invalid_page, task_id=scope.task_id)

        constructed = FindingFilterParams.model_construct(page=1, page_size=10_000)
        with pytest.raises(ValidationError):
            await query_findings_page(session, constructed, task_id=scope.task_id)


async def test_unchanged_dataset_is_deterministic_and_new_insert_appears_on_page_one(
    guarded_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with _guarded_session(guarded_factory) as session:
        project_id = await _create_project(session, "Paging stability project")
        scope = await _create_scope(session, project_id, "Paging stability task")
        old_ids = [
            _add_finding(
                session,
                scope,
                target=f"old-{index}.example.test",
                discovered_at=BASE_TIME + timedelta(minutes=index),
            )
            for index in range(5)
        ]
        await session.commit()

    first_page = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(page=1, page_size=2),
    )
    first_page_again = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(page=1, page_size=2),
    )
    second_page = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(page=2, page_size=2),
    )
    second_page_again = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(page=2, page_size=2),
    )

    assert first_page == first_page_again
    assert second_page == second_page_again
    assert _ids(first_page) == [old_ids[4], old_ids[3]]
    assert _ids(second_page) == [old_ids[2], old_ids[1]]
    assert (first_page.total, first_page.pages) == (5, 3)

    async with _guarded_session(guarded_factory) as session:
        newest_id = _add_finding(
            session,
            scope,
            target="newest.example.test",
            discovered_at=BASE_TIME + timedelta(minutes=10),
        )
        await session.commit()

    refreshed_first_page = await _query(
        guarded_factory,
        task_id=scope.task_id,
        filters=FindingFilterParams(page=1, page_size=2),
    )
    assert _ids(refreshed_first_page) == [newest_id, old_ids[4]]
    assert (refreshed_first_page.total, refreshed_first_page.pages) == (6, 3)
