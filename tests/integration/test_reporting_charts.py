"""Stored chart HTTP tests against the isolated PostgreSQL database."""

import asyncio
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from io import BytesIO
from os import utime
from pathlib import Path
from threading import get_ident
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import HTTPException
from PIL import Image
from sqlalchemy import ColumnElement, delete, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import reporting_charts
from app.analytics.charts import (
    PNG_SIGNATURE,
    ChartFinding,
    ChartPublication,
    ChartRenderer,
    ScopeType,
    Theme,
    read_chart_findings,
)
from app.main import create_app
from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask

_DASHBOARD = "/api/dashboard/charts"
_SEVERITY = f"{_DASHBOARD}/severity_breakdown"


@dataclass(frozen=True)
class _Scope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


async def _scope(session: AsyncSession) -> _Scope:
    target = "synthetic.example.test"
    project = Project(name=str(uuid4()), targets=[target], authorized_confirmed=True)
    session.add(project)
    await session.flush()
    task = ScanTask(
        project_id=project.id,
        name="Synthetic task",
        targets=[target],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config={},
        status=TaskStatus.PENDING,
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=[target],
        started_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    session.add(step)
    await session.flush()
    return _Scope(project.id, task.id, step.id)


def _finding(scope: _Scope, severity: Severity, *, port: int = 443) -> Finding:
    return Finding(
        task_id=scope.task_id,
        step_id=scope.step_id,
        project_id=scope.project_id,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="synthetic.example.test",
        port=port,
        title="Synthetic finding",
        severity=severity,
        raw_line="Synthetic fixture",
        dedup_key=uuid4().hex,
        discovered_at=datetime(2026, 12, 1, tzinfo=UTC),
    )


def _project(scope_id: UUID) -> str:
    return f"/api/projects/{scope_id}/charts"


def _task(scope_id: UUID) -> str:
    return f"/api/tasks/{scope_id}/charts"


class _RecordingRenderer(ChartRenderer):
    def __init__(self, charts_dir: Path) -> None:
        super().__init__(charts_dir)
        self.calls: list[tuple[ScopeType, UUID | None, tuple[ChartFinding, ...], int]] = []
        self.before_render: asyncio.Event | None = None
        self.resume_render: asyncio.Event | None = None

    async def render_scope(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
        *,
        revision: int,
        generation: int | None = None,
        final: bool = False,
    ) -> ChartPublication:
        self.calls.append((scope_type, scope_id, tuple(findings), revision))
        if self.before_render is not None and self.resume_render is not None:
            self.before_render.set()
            await self.resume_render.wait()
        return await super().render_scope(
            scope_type, scope_id, findings, revision=revision, generation=generation, final=final
        )


@pytest.fixture
def renderer(tmp_path: Path) -> _RecordingRenderer:
    return _RecordingRenderer(tmp_path / "configured-charts")


@pytest.fixture
def chart_service(
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> reporting_charts.StoredChartService:
    return reporting_charts.StoredChartService(session_factory, renderer)


@pytest.fixture
async def chart_client(
    chart_service: reporting_charts.StoredChartService,
    renderer: _RecordingRenderer,
) -> AsyncIterator[httpx.AsyncClient]:
    application = create_app()

    async def get_service() -> reporting_charts.StoredChartService:
        return chart_service

    application.dependency_overrides[reporting_charts.get_stored_chart_service] = get_service
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        yield client
    await renderer.drain()


def _png(response: httpx.Response, *, light: bool = False) -> bytes:
    assert response.status_code == 200, response.content[:300]
    assert response.headers["content-type"] == "image/png"
    assert response.headers["cache-control"] == "no-store"
    assert response.content.startswith(PNG_SIGNATURE)
    with Image.open(BytesIO(response.content)) as image:
        assert image.format == "PNG"
        assert image.size == (520, 320)
        image.load()
        assert image.convert("RGB").getpixel((0, 0)) == ((248, 250, 252) if light else (11, 18, 32))
    return response.content


async def test_all_chart_names_themes_and_empty_scopes(
    chart_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> None:
    async with session_factory.begin() as session:
        scope = await _scope(session)

    for url, scope_type, scope_id in (
        (_DASHBOARD, "dashboard", None),
        (_project(scope.project_id), "project", scope.project_id),
        (_task(scope.task_id), "task", scope.task_id),
    ):
        directory = renderer.charts_dir / scope_type
        if scope_id is not None:
            directory /= str(scope_id)
        for chart in ChartName:
            for theme in ("dark", "light"):
                path = f"{url}/{chart}"
                png = _png(
                    await chart_client.get(path, params={"theme": theme}), light=theme == "light"
                )
                assert (
                    _png(
                        await chart_client.get(f"{path}.png", params={"theme": theme}),
                        light=theme == "light",
                    )
                    == png
                )
                assert (directory / theme / f"{chart}.png").read_bytes() == png
        assert len(list(directory.rglob("*.*"))) == 8
    assert len(renderer.calls) == 3
    assert all(findings == () for _, _, findings, _ in renderer.calls)


async def test_presentation_uses_one_publication_for_all_chart_urls(
    chart_service: reporting_charts.StoredChartService,
    chart_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> None:
    async with session_factory.begin() as session:
        first = await _scope(session)
        second = await _scope(session)
        session.add_all([_finding(first, Severity.HIGH), _finding(second, Severity.LOW)])

    _png(await chart_client.get(_SEVERITY))
    scopes: tuple[tuple[ScopeType, UUID | None, str, set[Severity]], ...] = (
        ("global", None, _DASHBOARD, {Severity.HIGH, Severity.LOW}),
        ("project", first.project_id, _project(first.project_id), {Severity.HIGH}),
        ("task", second.task_id, _task(second.task_id), {Severity.LOW}),
    )
    themes: tuple[Theme, ...] = ("light", "dark")
    for expected_calls, (scope_type, scope_id, prefix, severities) in enumerate(scopes, 1):
        for theme in themes:
            metadata = await chart_service.presentation(scope_type, scope_id, theme)
            publication = renderer.current(scope_type, scope_id)
            assert publication is not None
            assert metadata.current_data_revision == metadata.artifact_input_revision
            assert metadata.artifact_input_revision == publication.input_revision
            assert set(metadata.chart_urls) == set(ChartName)
            for chart, url in metadata.chart_urls.items():
                path = renderer.chart_path(scope_type, scope_id, theme, chart)
                version = path.stat().st_mtime_ns
                assert url == f"{prefix}/{chart.value}.png?theme={theme}&v={version}"
                assert (
                    _png(await chart_client.get(url), light=theme == "light") == path.read_bytes()
                )
            assert len(renderer.calls) == expected_calls
        assert {row.severity for row in renderer.calls[-1][2]} == severities


async def test_presentation_repairs_artifacts_and_observes_committed_data_updates(
    chart_service: reporting_charts.StoredChartService,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> None:
    async with session_factory.begin() as session:
        first = await _scope(session)
        second = await _scope(session)
        changed = _finding(first, Severity.CRITICAL)
        session.add_all([changed, _finding(second, Severity.LOW)])
        await session.flush()
        finding_id = changed.id

    await chart_service.presentation("project", first.project_id, "light")
    current = await chart_service.presentation("global", None, "light")
    chart = ChartName.SEVERITY_BREAKDOWN
    path = renderer.chart_path("global", None, "light", chart)
    original = path.read_bytes()
    initial_revision = current.current_data_revision
    expected_calls = len(renderer.calls)

    for damage in ("missing", "corrupt", "stale"):
        info = path.stat()
        if damage == "missing":
            path.unlink()
        elif damage == "corrupt":
            # Preserve the recorded version and signature so validation checks the PNG itself.
            path.write_bytes(original[: len(original) // 2])
            utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        else:
            stale = renderer.chart_path("project", first.project_id, "light", chart)
            path.write_bytes(stale.read_bytes())
            utime(path, ns=(info.st_atime_ns, info.st_mtime_ns - 1_000_000_000))
        repaired = await chart_service.presentation("global", None, "light")
        expected_calls += 1
        assert len(renderer.calls) == expected_calls
        assert path.read_bytes() == original
        assert (
            repaired.current_data_revision == repaired.artifact_input_revision == initial_revision
        )
        assert repaired.chart_urls[chart] != current.chart_urls[chart]
        assert repaired.chart_urls[chart].endswith(f"&v={path.stat().st_mtime_ns}")
        current = repaired

    async with session_factory.begin() as session:
        await session.execute(
            update(Finding).where(Finding.id == finding_id).values(severity=Severity.HIGH)
        )
    updated = await chart_service.presentation("global", None, "light")
    updated_png = path.read_bytes()
    assert updated.current_data_revision == updated.artifact_input_revision > initial_revision
    assert updated_png != original

    async with session_factory.begin() as session:
        await session.execute(delete(Project).where(Project.id == first.project_id))
    remaining = await chart_service.presentation("global", None, "light")
    assert remaining.current_data_revision == remaining.artifact_input_revision
    assert remaining.current_data_revision > updated.current_data_revision
    assert path.read_bytes() != updated_png
    assert {row.severity for row in renderer.calls[-1][2]} == {Severity.LOW}
    with pytest.raises(HTTPException) as missing:
        await chart_service.presentation("project", first.project_id, "light")
    assert missing.value.status_code == 404
    assert len(renderer.calls) == expected_calls + 2


async def test_scope_filtering_and_unknown_or_deleted_scope_checks_precede_cache_reads(
    chart_client: httpx.AsyncClient,
    chart_service: reporting_charts.StoredChartService,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory.begin() as session:
        first = await _scope(session)
        second = await _scope(session)
        session.add_all([_finding(first, Severity.HIGH), _finding(second, Severity.LOW)])

    first_url = f"{_project(first.project_id)}/severity_breakdown"
    task_url = f"{_task(first.task_id)}/severity_breakdown"
    first_png = _png(await chart_client.get(first_url))
    assert _png(await chart_client.get(task_url)) == first_png
    global_png = _png(await chart_client.get(_SEVERITY))
    assert global_png != first_png
    assert [{row.severity for row in call[2]} for call in renderer.calls] == [
        {Severity.HIGH},
        {Severity.HIGH},
        {Severity.HIGH, Severity.LOW},
    ]

    async with session_factory.begin() as session:
        await session.execute(delete(Project).where(Project.id == first.project_id))

    refreshed = _png(await chart_client.get(_SEVERITY))
    assert refreshed != global_png
    assert refreshed == _png(
        await chart_client.get(f"{_project(second.project_id)}/severity_breakdown")
    )

    async def unexpected_read(*args: object) -> tuple[ChartFinding, ...]:
        pytest.fail("Unexpected findings projection for a missing scope")

    def unexpected_file_read(*args: object) -> bytes:
        pytest.fail("Unexpected chart file read for a missing scope")

    monkeypatch.setattr(reporting_charts, "read_chart_findings", unexpected_read)
    monkeypatch.setattr(reporting_charts.StoredChartService, "_read_artifact", unexpected_file_read)
    for path, detail in (
        (first_url, "Project not found"),
        (task_url, "Task not found"),
        (f"{_project(second.task_id)}/severity_breakdown", "Project not found"),
        (f"{_task(second.project_id)}/severity_breakdown", "Task not found"),
    ):
        response = await chart_client.get(path)
        assert response.status_code == 404
        assert response.json() == {"detail": detail}
    assert ("project", first.project_id) not in chart_service._freshness
    assert ("task", first.task_id) not in chart_service._freshness
    assert renderer.chart_path(
        "task", first.task_id, "dark", ChartName.SEVERITY_BREAKDOWN
    ).is_file()


async def test_task_chart_uses_executed_findings_and_keeps_stored_analytics_scope(
    chart_client: httpx.AsyncClient,
    chart_service: reporting_charts.StoredChartService,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> None:
    async with session_factory.begin() as session:
        task = await _scope(session)
        other = await _scope(session)
        pgid_only = TaskStep(
            task_id=task.task_id, tool_name=ToolName.NMAP, step_order=1, input_targets=[], pgid=42
        )
        never_launched = TaskStep(
            task_id=task.task_id,
            tool_name=ToolName.NMAP,
            step_order=2,
            input_targets=[],
            status=TaskStatus.STOPPED,
            finished_at=datetime(2026, 12, 1, tzinfo=UTC),
            checkpoint_data={"synthetic": True},
        )
        session.add_all([pgid_only, never_launched])
        await session.flush()
        session.add_all(
            [
                _finding(task, Severity.HIGH, port=101),
                _finding(replace(task, step_id=pgid_only.id), Severity.LOW, port=102),
                _finding(replace(task, step_id=never_launched.id), Severity.INFO, port=103),
                _finding(replace(task, project_id=other.project_id), Severity.INFO, port=104),
                _finding(replace(task, step_id=other.step_id), Severity.INFO, port=105),
                _finding(replace(other, project_id=task.project_id), Severity.INFO, port=106),
            ]
        )

    async with session_factory() as session:
        raw = await read_chart_findings(session, "task", task.task_id)
    assert {row.port for row in raw} == {101, 102, 103, 104, 105}

    url = f"{_task(task.task_id)}/severity_breakdown"
    initial = _png(await chart_client.get(url))
    assert {row.port for row in renderer.calls[-1][2]} == {101, 102}
    before = await chart_service.presentation("task", task.task_id, "dark")
    assert before.current_data_revision == before.artifact_input_revision
    assert len(renderer.calls) == 1

    _png(await chart_client.get(f"{_project(task.project_id)}/severity_breakdown"))
    assert {row.port for row in renderer.calls[-1][2]} == {101, 102, 103, 105, 106}
    _png(await chart_client.get(_SEVERITY))
    assert {row.port for row in renderer.calls[-1][2]} == {101, 102, 103, 104, 105, 106}

    async with session_factory.begin() as session:
        await session.execute(
            update(Finding).where(Finding.port == 103).values(severity=Severity.HIGH)
        )
    assert _png(await chart_client.get(url)) == initial
    assert await chart_service.presentation("task", task.task_id, "dark") == before
    assert len(renderer.calls) == 3

    async with session_factory.begin() as session:
        await session.execute(
            update(TaskStep).where(TaskStep.id == never_launched.id).values(exit_code=0)
        )
    assert _png(await chart_client.get(url)) != initial
    assert {row.port for row in renderer.calls[-1][2]} == {101, 102, 103}
    after = await chart_service.presentation("task", task.task_id, "dark")
    assert (
        after.current_data_revision == after.artifact_input_revision > before.current_data_revision
    )
    assert len(renderer.calls) == 4


async def test_freshness_ignores_row_order_and_preserves_multiplicity(
    chart_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory.begin() as session:
        scope = await _scope(session)
        changed = _finding(scope, Severity.HIGH)
        session.add_all([_finding(scope, Severity.HIGH), changed, _finding(scope, Severity.LOW)])
        await session.flush()
        finding_id = changed.id

    reverse_order = False

    async def ordered_projection(
        session: AsyncSession, scope_type: ScopeType, scope_id: UUID | None
    ) -> tuple[ChartFinding, ...]:
        findings = await read_chart_findings(session, scope_type, scope_id)
        return tuple(sorted(findings, key=lambda row: row.severity, reverse=reverse_order))

    event_loop_thread = get_ident()
    input_digest = reporting_charts._input_digest

    def check_digest_thread(findings: tuple[ChartFinding, ...]) -> bytes:
        assert get_ident() != event_loop_thread
        return input_digest(findings)

    monkeypatch.setattr(reporting_charts, "read_chart_findings", ordered_projection)
    monkeypatch.setattr(reporting_charts, "_input_digest", check_digest_thread)
    original = _png(await chart_client.get(_SEVERITY))
    reverse_order = True
    assert _png(await chart_client.get(_SEVERITY)) == original
    assert len(renderer.calls) == 1

    # Keep the same distinct rows, row count, and timestamps. Only the counts
    # of each projected row change, from two high and one low to the reverse.
    async with session_factory.begin() as session:
        await session.execute(
            update(Finding).where(Finding.id == finding_id).values(severity=Severity.LOW)
        )
    assert _png(await chart_client.get(_SEVERITY)) != original
    assert len(renderer.calls) == 2


async def test_freshness_retains_only_the_most_recent_scopes(
    chart_client: httpx.AsyncClient,
    chart_service: reporting_charts.StoredChartService,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reporting_charts, "_MAX_FRESHNESS_ENTRIES", 2)
    async with session_factory.begin() as session:
        first = await _scope(session)
        second = await _scope(session)
        third = await _scope(session)

    first_url = f"{_project(first.project_id)}/severity_breakdown"
    second_url = f"{_project(second.project_id)}/severity_breakdown"
    third_url = f"{_project(third.project_id)}/severity_breakdown"
    _png(await chart_client.get(first_url))
    second_png = _png(await chart_client.get(second_url))
    _png(await chart_client.get(first_url))
    _png(await chart_client.get(third_url))
    assert list(chart_service._freshness) == [
        ("project", first.project_id),
        ("project", third.project_id),
    ]
    _png(await chart_client.get(first_url))
    assert _png(await chart_client.get(second_url)) == second_png
    assert list(chart_service._freshness) == [
        ("project", first.project_id),
        ("project", second.project_id),
    ]
    assert [(scope_id, revision) for _, scope_id, _, revision in renderer.calls] == [
        (first.project_id, 1),
        (second.project_id, 2),
        (third.project_id, 3),
        (second.project_id, 4),
    ]


async def test_validation_keeps_chart_reads_inside_the_allowlist(
    chart_client: httpx.AsyncClient, renderer: _RecordingRenderer
) -> None:
    for path in (
        f"{_DASHBOARD}/unlisted",
        f"{_SEVERITY}.png.png",
        f"{_DASHBOARD}/%2e%2e%2flight%2fseverity_breakdown.png",
    ):
        assert (await chart_client.get(path)).status_code == 404
    assert (await chart_client.get(_SEVERITY, params={"theme": "../light"})).status_code == 422
    assert (
        await chart_client.get(f"/api/tasks/not-a-uuid/charts/{ChartName.PORT_DISTRIBUTION}")
    ).status_code == 422
    assert (await chart_client.post(_SEVERITY)).status_code == 405
    assert renderer.calls == []
    assert not renderer.charts_dir.exists()


async def test_restart_and_missing_persisted_artifact_are_regenerated(
    chart_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
) -> None:
    # Seed a valid, stale PNG from a separate renderer with no in-process proof.
    prior = ChartRenderer(renderer.charts_dir)
    publication = await prior.render_global(
        (
            ChartFinding(
                Severity.LOW, ToolName.NMAP, FindingType.PORT, 22, datetime(2026, 12, 1, tzinfo=UTC)
            ),
        ),
        revision=500,
    )
    persisted = publication.artifact(ChartName.SEVERITY_BREAKDOWN, "dark").path
    stale = persisted.read_bytes()

    async with session_factory.begin() as session:
        scope = await _scope(session)
        finding = _finding(scope, Severity.CRITICAL)
        session.add(finding)
        await session.flush()
        finding_id = finding.id

    current = _png(await chart_client.get(_SEVERITY))
    assert current != stale
    assert len(renderer.calls) == 1

    # A projected change with the same finding ID and row count invalidates the cache.
    async with session_factory.begin() as session:
        await session.execute(
            update(Finding).where(Finding.id == finding_id).values(severity=Severity.HIGH)
        )
    updated = _png(await chart_client.get(_SEVERITY))
    assert updated != current
    assert len(renderer.calls) == 2

    persisted.unlink()
    assert _png(await chart_client.get(_SEVERITY)) == updated
    assert persisted.read_bytes() == updated
    assert len(renderer.calls) == 3


async def test_symlinked_cache_directory_or_staging_file_is_rejected(
    chart_client: httpx.AsyncClient,
    renderer: _RecordingRenderer,
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel"
    sentinel.write_bytes(b"protected")
    scope = renderer.charts_dir / "dashboard"
    scope.mkdir(parents=True)
    dark = scope / "dark"
    dark.symlink_to(outside, target_is_directory=True)
    assert (await chart_client.get(_SEVERITY)).status_code == 500
    dark.unlink()
    dark.mkdir()
    (dark / "port_distribution.png.tmp").symlink_to(sentinel)
    assert (await chart_client.get(_SEVERITY)).status_code == 500
    assert renderer.calls == []
    assert list(outside.iterdir()) == [sentinel]
    assert sentinel.read_bytes() == b"protected"


async def test_same_scope_gets_use_committed_snapshots_and_release_db_before_rendering(
    chart_service: reporting_charts.StoredChartService,
    chart_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    renderer: _RecordingRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory.begin() as session:
        scope = await _scope(session)
        new_project = await _scope(session)
        finding = _finding(scope, Severity.CRITICAL)
        session.add(finding)
        await session.flush()
        finding_id = finding.id

    projecting = asyncio.Event()
    resume_projection = asyncio.Event()
    observed_sessions: list[AsyncSession] = []
    queued = asyncio.Event()
    png_request_count = 0
    serve_png = reporting_charts.StoredChartService.png

    async def observe_request(
        service: reporting_charts.StoredChartService,
        scope_type: ScopeType,
        scope_id: UUID | None,
        chart: ChartName,
        theme: Theme,
    ) -> bytes:
        nonlocal png_request_count
        png_request_count += 1
        if png_request_count == 2:
            queued.set()
        return await serve_png(service, scope_type, scope_id, chart, theme)

    async def observe_snapshot(
        session: AsyncSession,
        scope_type: ScopeType,
        scope_id: UUID | None,
        *,
        predicate: ColumnElement[bool] | None = None,
    ) -> tuple[ChartFinding, ...]:
        assert await session.scalar(text("SHOW transaction_read_only")) == "on"
        assert await session.scalar(text("SHOW transaction_isolation")) == "repeatable read"
        observed_sessions.append(session)
        projecting.set()
        await resume_projection.wait()
        return await read_chart_findings(session, scope_type, scope_id, predicate=predicate)

    monkeypatch.setattr(reporting_charts.StoredChartService, "png", observe_request)
    monkeypatch.setattr(reporting_charts, "read_chart_findings", observe_snapshot)
    renderer.before_render = asyncio.Event()
    renderer.resume_render = asyncio.Event()
    url = f"{_task(scope.task_id)}/severity_breakdown"

    async with asyncio.timeout(15), asyncio.TaskGroup() as requests:
        first = requests.create_task(chart_client.get(url))
        await projecting.wait()
        # This commits after the task lookup established the first snapshot.
        async with session_factory.begin() as session:
            await session.execute(
                update(ScanTask)
                .where(ScanTask.id == scope.task_id)
                .values(project_id=new_project.project_id)
            )
            await session.execute(
                update(Finding)
                .where(Finding.id == finding_id)
                .values(severity=Severity.LOW, project_id=new_project.project_id)
            )
        resume_projection.set()
        await renderer.before_render.wait()
        assert len(observed_sessions) == 1
        assert not observed_sessions[0].in_transaction()
        second = requests.create_task(chart_service.presentation("task", scope.task_id, "dark"))
        third = requests.create_task(chart_client.get(url))
        await queued.wait()
        assert len(observed_sessions) == 1
        renderer.resume_render.set()

    previous = _png(first.result())
    metadata = second.result()
    latest = _png(third.result())
    assert latest != previous
    assert metadata.current_data_revision == metadata.artifact_input_revision == 2
    assert _png(await chart_client.get(metadata.chart_urls[ChartName.SEVERITY_BREAKDOWN])) == latest
    assert [observed[2][0].severity for observed in renderer.calls] == [
        Severity.CRITICAL,
        Severity.LOW,
    ]
    assert [observed[3] for observed in renderer.calls] == [1, 2]
    assert all(not session.in_transaction() for session in observed_sessions)
    async with session_factory() as session:
        stored = await session.get(Finding, finding_id)
        assert stored is not None and stored.severity is Severity.LOW
