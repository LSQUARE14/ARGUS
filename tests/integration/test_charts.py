"""Integration checks for row 2.5 charts and throttled coordination."""

import asyncio
import logging
import threading
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import app.analytics.charts as charts_module
from app.analytics.charts import (
    CHARTS,
    GLOBAL_SCOPE_NAME,
    PNG_SIGNATURE,
    THEMES,
    ChartFinding,
    ChartName,
    ChartPublication,
    ChartRenderer,
    ChartSource,
    ScopeType,
    Theme,
    ThrottledChartCoordinator,
    read_chart_findings,
)
from app.config import get_settings
from app.models import Finding, Project, ScanTask, TaskStep
from app.models.enums import ExecutionMode, FindingType, Severity, ToolName

_ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 14, 12, tzinfo=UTC)
EARLIER = datetime(2026, 12, 13, 3, tzinfo=UTC)
TARGET = "example.test"


def _finding(
    severity: Severity = Severity.INFO,
    tool: ToolName = ToolName.NMAP,
    finding_type: FindingType = FindingType.PORT,
    port: int | None = 443,
    discovered_at: datetime = NOW,
) -> ChartFinding:
    return ChartFinding(severity, tool, finding_type, port, discovered_at)


def _snapshot(root: Path) -> dict[str, int]:
    if not root.exists():
        return {}
    return {
        str(path.relative_to(root)): path.stat().st_mtime_ns
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _expected_paths(root: Path, scope_type: ScopeType, scope_id: UUID | None) -> set[Path]:
    base = root / GLOBAL_SCOPE_NAME if scope_type == "global" else root / scope_type / str(scope_id)
    return {base / theme / f"{chart.value}.png" for theme in THEMES for chart in CHARTS}


def _assert_complete_png_set(
    publication: ChartPublication,
    root: Path,
    scope_type: ScopeType,
    scope_id: UUID | None,
) -> None:
    expected = _expected_paths(root, scope_type, scope_id)
    assert publication.published is True
    assert len(publication.artifacts) == len(CHARTS) * len(THEMES) == 8
    assert {artifact.path for artifact in publication.artifacts} == expected
    for path in expected:
        data = path.read_bytes()
        assert data.startswith(PNG_SIGNATURE), path
        assert len(data) > len(PNG_SIGNATURE)
    for artifact in publication.artifacts:
        assert artifact.file_version == artifact.path.stat().st_mtime_ns
        assert artifact.input_revision == publication.input_revision
    assert not list(root.rglob("*.tmp"))


async def _create_scope(session: AsyncSession, name: str) -> tuple[Project, ScanTask, TaskStep]:
    project = Project(name=name, targets=[TARGET], authorized_confirmed=True)
    session.add(project)
    await session.flush()
    task = ScanTask(
        project_id=project.id,
        name=f"{name} task",
        targets=[TARGET],
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config={},
    )
    session.add(task)
    await session.flush()
    step = TaskStep(
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=[TARGET],
    )
    session.add(step)
    await session.flush()
    return project, task, step


def _finding_row(
    project: Project,
    task: ScanTask,
    step: TaskStep,
    key: str,
    *,
    severity: Severity = Severity.INFO,
    tool: ToolName = ToolName.NMAP,
    finding_type: FindingType = FindingType.PORT,
    port: int | None = 443,
    discovered_at: datetime = NOW,
) -> Finding:
    return Finding(
        task_id=task.id,
        project_id=project.id,
        step_id=step.id,
        tool_name=tool,
        finding_type=finding_type,
        dedup_key=key * 64,
        target=TARGET,
        title="Persisted finding",
        severity=severity,
        port=port,
        discovered_at=discovered_at,
        raw_line="Persisted finding only",
        details={"source": "charts-test"},
    )


def _database_loader(
    session_factory: async_sessionmaker[AsyncSession],
    revision: dict[str, int],
) -> charts_module.ChartSourceLoader:
    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        async with session_factory() as session:
            findings = await read_chart_findings(session, scope_type, scope_id)
        return ChartSource(revision=revision["value"], findings=findings)

    return loader


class _RecordingSink:
    def __init__(self) -> None:
        self.publications: list[ChartPublication] = []
        self._event = asyncio.Event()

    async def __call__(self, publication: ChartPublication) -> None:
        self.publications.append(publication)
        self._event.set()

    async def wait(self) -> None:
        async with asyncio.timeout(2.0):
            await self._event.wait()


class _CountingRenderer(ChartRenderer):
    def __init__(self, charts_dir: Path, *, delay: float = 0.05) -> None:
        super().__init__(charts_dir)
        self._guard = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.delay = delay

    def _render_scope_files(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
    ) -> tuple[tuple[ChartName, Theme, Path], ...]:
        with self._guard:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            time.sleep(self.delay)
            return super()._render_scope_files(scope_type, scope_id, findings)
        finally:
            with self._guard:
                self.active -= 1


class _GatedRenderer(ChartRenderer):
    def __init__(self, charts_dir: Path) -> None:
        super().__init__(charts_dir)
        self.first_entered = threading.Event()
        self.release_first = threading.Event()
        self.first_finished = threading.Event()
        self.later_entered = threading.Event()
        self._guard = threading.Lock()
        self._calls = 0
        self.active = 0
        self.max_active = 0

    def _render_scope_files(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
    ) -> tuple[tuple[ChartName, Theme, Path], ...]:
        with self._guard:
            self._calls += 1
            call_number = self._calls
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if call_number == 1:
                self.first_entered.set()
                self.release_first.wait(timeout=5.0)
            else:
                self.later_entered.set()
            return super()._render_scope_files(scope_type, scope_id, findings)
        finally:
            with self._guard:
                self.active -= 1
            if call_number == 1:
                self.first_finished.set()


class _CapturingRenderer(ChartRenderer):
    """Record the actual finding snapshots that reached the render worker."""

    def __init__(self, charts_dir: Path) -> None:
        super().__init__(charts_dir)
        self.captured: list[tuple[ChartFinding, ...]] = []
        self._guard = threading.Lock()

    def _render_scope_files(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
    ) -> tuple[tuple[ChartName, Theme, Path], ...]:
        with self._guard:
            self.captured.append(tuple(findings))
        return super()._render_scope_files(scope_type, scope_id, findings)


class _SlowRenderer(ChartRenderer):
    def __init__(self, charts_dir: Path, *, delay: float = 0.2) -> None:
        super().__init__(charts_dir)
        self.delay = delay

    def _render_scope_files(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
    ) -> tuple[tuple[ChartName, Theme, Path], ...]:
        time.sleep(self.delay)
        return super()._render_scope_files(scope_type, scope_id, findings)


@pytest.fixture(autouse=True)
def _restore_charts_logger() -> Iterator[None]:
    """Undo Alembic ``fileConfig`` disabling loggers created before session setup."""
    previous_disabled = charts_module.logger.disabled
    charts_module.logger.disabled = False
    try:
        yield
    finally:
        charts_module.logger.disabled = previous_disabled


@pytest.fixture()
def renderer(tmp_path: Path) -> ChartRenderer:
    return ChartRenderer(tmp_path / "charts")


async def test_exact_four_by_two_png_set_for_task_project_and_global(
    renderer: ChartRenderer,
) -> None:
    findings = (
        _finding(Severity.HIGH, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),
        _finding(Severity.LOW, ToolName.NMAP, FindingType.PORT, 22, EARLIER),
        _finding(Severity.INFO, ToolName.SUBFINDER, FindingType.SUBDOMAIN, None),
    )
    task_id, project_id = uuid4(), uuid4()
    for scope_type, scope_id in (("task", task_id), ("project", project_id)):
        publication = await renderer.render_scope(scope_type, scope_id, findings, revision=7)
        _assert_complete_png_set(publication, renderer.charts_dir, scope_type, scope_id)
        assert publication.input_revision == 7
        assert publication.publication_cursor == 1
        assert publication.final is False
        assert publication.cache_version == max(
            artifact.file_version for artifact in publication.artifacts
        )

    global_publication = await renderer.render_global(findings, revision=8)
    _assert_complete_png_set(global_publication, renderer.charts_dir, "global", None)
    assert global_publication.scope_id is None
    assert global_publication.input_revision == 8
    assert {artifact.path.parent.name for artifact in global_publication.artifacts} == set(THEMES)


async def test_plain_string_projection_is_accepted(tmp_path: Path) -> None:
    renderer = ChartRenderer(tmp_path / "charts")
    task_id = uuid4()
    findings = (
        ChartFinding("high", "nuclei", "vulnerability", 8443, NOW),
        ChartFinding("info", "nmap", "port", 443, NOW),
    )
    publication = await renderer.render_scope("task", task_id, findings, revision=1)
    _assert_complete_png_set(publication, renderer.charts_dir, "task", task_id)


async def test_empty_input_renders_the_full_set_for_all_scopes(
    renderer: ChartRenderer,
) -> None:
    for scope_type, scope_id in (
        ("task", uuid4()),
        ("project", uuid4()),
        ("global", None),
    ):
        publication = await renderer.render_scope(scope_type, scope_id, (), revision=0)
        _assert_complete_png_set(publication, renderer.charts_dir, scope_type, scope_id)
        assert publication.published is True


async def test_global_charts_regenerate_from_changed_persisted_data(
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    renderer = ChartRenderer(tmp_path / "charts")
    revision = {"value": 1}
    loader = _database_loader(session_factory, revision)
    async with session_factory() as session:
        project, task, step = await _create_scope(session, "Global scope")
        session.add(
            _finding_row(
                project,
                task,
                step,
                "a",
                severity=Severity.INFO,
                finding_type=FindingType.PORT,
                port=443,
            )
        )
        await session.commit()

    first_source = await loader("global", None)
    assert len(first_source.findings) == 1
    first = await renderer.render_global(first_source.findings, revision=first_source.revision)
    _assert_complete_png_set(first, renderer.charts_dir, "global", None)
    first_bytes = {artifact.path: artifact.path.read_bytes() for artifact in first.artifacts}
    first_versions = {artifact.path: artifact.file_version for artifact in first.artifacts}

    revision["value"] = 2
    async with session_factory() as session:
        session.add(
            _finding_row(
                project,
                task,
                step,
                "b",
                severity=Severity.CRITICAL,
                tool=ToolName.NUCLEI,
                finding_type=FindingType.VULNERABILITY,
                port=8443,
                discovered_at=EARLIER,
            )
        )
        await session.commit()

    second_source = await loader("global", None)
    assert second_source.revision == 2
    assert len(second_source.findings) == 2
    second = await renderer.render_global(second_source.findings, revision=second_source.revision)
    assert second.publication_cursor == first.publication_cursor + 1
    assert second.input_revision == 2
    assert second.cache_version >= first.cache_version
    assert any(path.read_bytes() != payload for path, payload in first_bytes.items())
    for artifact in second.artifacts:
        assert artifact.file_version == artifact.path.stat().st_mtime_ns
        assert artifact.file_version >= first_versions[artifact.path]

    task_source = await loader("task", task.id)
    project_source = await loader("project", project.id)
    assert len(task_source.findings) == len(project_source.findings) == 2


async def test_read_chart_findings_projects_scalar_fields_per_scope(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with session_factory() as session:
        first_project, first_task, first_step = await _create_scope(session, "First")
        second_project, second_task, second_step = await _create_scope(session, "Second")
        session.add_all(
            [
                _finding_row(first_project, first_task, first_step, "a"),
                _finding_row(
                    first_project,
                    first_task,
                    first_step,
                    "b",
                    severity=Severity.HIGH,
                    tool=ToolName.NUCLEI,
                    finding_type=FindingType.VULNERABILITY,
                    port=8443,
                    discovered_at=EARLIER,
                ),
                _finding_row(
                    second_project,
                    second_task,
                    second_step,
                    "c",
                    severity=Severity.LOW,
                    tool=ToolName.SUBFINDER,
                    finding_type=FindingType.SUBDOMAIN,
                    port=None,
                ),
            ]
        )
        await session.commit()

        task_rows = await read_chart_findings(session, "task", first_task.id)
        project_rows = await read_chart_findings(session, "project", first_project.id)
        global_rows = await read_chart_findings(session, "global", None)

    assert set(task_rows) == {
        _finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 443, NOW),
        _finding(
            Severity.HIGH,
            ToolName.NUCLEI,
            FindingType.VULNERABILITY,
            8443,
            EARLIER,
        ),
    }
    assert set(project_rows) == set(task_rows)
    assert set(global_rows) == {
        *task_rows,
        _finding(
            Severity.LOW,
            ToolName.SUBFINDER,
            FindingType.SUBDOMAIN,
            None,
            NOW,
        ),
    }
    async with session_factory() as session:
        with pytest.raises(ValueError):
            await read_chart_findings(session, "task", None)
        with pytest.raises(ValueError):
            await read_chart_findings(session, "global", uuid4())


async def test_idle_tail_timer_renders_below_threshold_update(
    renderer: ChartRenderer,
) -> None:
    task_id = uuid4()
    source = ChartSource(1, (_finding(),))
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return source

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=0.15,
        finding_threshold=10,
    )
    started = time.monotonic()
    try:
        coordinator.mark_dirty("task", task_id, revision=1, finding_count=3)
        await asyncio.sleep(0.05)
        assert sink.publications == []
        await sink.wait()
        elapsed = time.monotonic() - started
        await asyncio.sleep(0.1)
    finally:
        await coordinator.close()

    assert elapsed >= 0.12
    assert len(sink.publications) == 1
    assert sink.publications[0].input_revision == 1


async def test_burst_marks_coalesce_into_one_quiet_render(
    renderer: ChartRenderer,
) -> None:
    task_id = uuid4()
    revision = {"value": 0}
    source = {"findings": (_finding(),)}
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return ChartSource(revision["value"], source["findings"])

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=0.2,
        finding_threshold=100,
    )
    try:
        for _ in range(9):
            revision["value"] += 1
            coordinator.mark_dirty("task", task_id, revision=revision["value"], finding_count=1)
            await asyncio.sleep(0.01)
        await sink.wait()
        await asyncio.sleep(0.1)
    finally:
        await coordinator.close()

    assert len(sink.publications) == 1
    assert sink.publications[0].input_revision == 9


async def test_finding_threshold_renders_before_quiet_tail(
    renderer: ChartRenderer,
) -> None:
    task_id = uuid4()
    revision = {"value": 0}
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return ChartSource(revision["value"], (_finding(),))

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=10.0,
        finding_threshold=10,
    )
    started = time.monotonic()
    try:
        for _ in range(10):
            revision["value"] += 1
            coordinator.mark_dirty("task", task_id, revision=revision["value"], finding_count=1)
        await sink.wait()
        elapsed = time.monotonic() - started
    finally:
        await coordinator.close()

    assert elapsed < 5.0
    assert len(sink.publications) == 1
    assert sink.publications[0].input_revision == 10


async def test_global_semaphore_bounds_concurrent_renders_to_one(
    tmp_path: Path,
) -> None:
    renderer = _CountingRenderer(tmp_path / "charts", delay=0.05)
    task_ids = [uuid4(), uuid4(), uuid4()]
    publications = await asyncio.gather(
        *(
            renderer.render_scope("task", task_id, (_finding(),), revision=1)
            for task_id in task_ids
        ),
        renderer.render_scope("project", uuid4(), (_finding(),), revision=1),
    )

    assert renderer.max_active == 1
    assert all(publication.published for publication in publications)
    assert len(publications) == 4


async def test_out_of_order_generation_cannot_replace_newer_pngs(
    renderer: ChartRenderer,
) -> None:
    task_id = uuid4()
    newer = await renderer.render_scope(
        "task",
        task_id,
        (_finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),),
        revision=2,
        generation=2,
    )
    newer_bytes = {artifact.path: artifact.path.read_bytes() for artifact in newer.artifacts}
    newer_versions = {artifact.path: artifact.file_version for artifact in newer.artifacts}

    stale = await renderer.render_scope(
        "task",
        task_id,
        (_finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),),
        revision=1,
        generation=1,
    )
    same_revision_older_generation = await renderer.render_scope(
        "task",
        task_id,
        (_finding(Severity.LOW, ToolName.NMAP, FindingType.PORT, 22),),
        revision=2,
        generation=1,
    )

    assert stale.published is False
    assert stale.input_revision == 1
    assert all(artifact.input_revision == 1 for artifact in stale.artifacts)
    assert all(
        artifact.publication_cursor == newer.publication_cursor for artifact in stale.artifacts
    )
    assert same_revision_older_generation.published is False
    assert renderer.current("task", task_id) is newer
    for path, payload in newer_bytes.items():
        assert path.read_bytes() == payload
    for path, version in newer_versions.items():
        assert path.stat().st_mtime_ns == version
    assert not list(renderer.charts_dir.rglob("*.tmp"))


async def test_terminal_render_waits_for_prior_work_and_final_inputs(
    tmp_path: Path,
) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    task_id = uuid4()
    committed = {
        "revision": 1,
        "findings": (_finding(Severity.LOW, ToolName.NMAP, FindingType.PORT, 22),),
    }
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return ChartSource(committed["revision"], committed["findings"])

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=5.0,
        finding_threshold=1,
    )
    try:
        coordinator.mark_dirty("task", task_id, revision=1, finding_count=1)
        entered = await asyncio.wait_for(
            asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0
        )
        assert entered is True

        committed["revision"] = 2
        committed["findings"] = (
            _finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),
        )
        finalize_task = asyncio.create_task(coordinator.finalize_scope("task", task_id, revision=2))
        await asyncio.sleep(0.05)
        assert finalize_task.done() is False
        renderer.release_first.set()
        final = await asyncio.wait_for(finalize_task, timeout=5.0)
    finally:
        renderer.release_first.set()
        await coordinator.close()

    assert final.published is True
    assert final.final is True
    assert final.input_revision == 2
    assert [publication.input_revision for publication in sink.publications] == [1, 2]
    assert sink.publications[-1].final is True
    assert all(
        artifact.file_version == artifact.path.stat().st_mtime_ns for artifact in final.artifacts
    )


async def test_close_drains_pending_renders(
    renderer: ChartRenderer,
) -> None:
    task_id, project_id = uuid4(), uuid4()
    sources = {
        ("task", task_id): ChartSource(3, (_finding(),)),
        ("project", project_id): ChartSource(4, (_finding(Severity.HIGH, port=8443),)),
    }
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return sources[(scope_type, scope_id)]

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=30.0,
        finding_threshold=10,
    )
    coordinator.mark_dirty("task", task_id, revision=3, finding_count=1)
    coordinator.mark_dirty("project", project_id, revision=4, finding_count=0)
    await coordinator.close()

    assert coordinator.closed is True
    assert len(sink.publications) == 2
    assert {publication.scope_type for publication in sink.publications} == {
        "task",
        "project",
    }
    for publication in sink.publications:
        _assert_complete_png_set(
            publication,
            renderer.charts_dir,
            publication.scope_type,
            publication.scope_id,
        )
    with pytest.raises(RuntimeError):
        coordinator.mark_dirty("task", task_id, revision=5)
    with pytest.raises(RuntimeError):
        await coordinator.finalize_scope("task", task_id, revision=5)


async def test_close_awaits_in_flight_render(tmp_path: Path) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    task_id = uuid4()
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return ChartSource(5, (_finding(),))

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=5.0,
        finding_threshold=1,
    )
    coordinator.mark_dirty("task", task_id, revision=5, finding_count=1)
    entered = await asyncio.wait_for(
        asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0
    )
    assert entered is True

    close_task = asyncio.create_task(coordinator.close())
    await asyncio.sleep(0.05)
    assert close_task.done() is False
    renderer.release_first.set()
    await asyncio.wait_for(close_task, timeout=5.0)

    assert coordinator.closed is True
    assert len(sink.publications) == 1
    assert sink.publications[0].input_revision == 5
    _assert_complete_png_set(sink.publications[0], renderer.charts_dir, "task", task_id)


async def test_cancelled_render_holds_guards_until_worker_publishes(
    tmp_path: Path,
) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    task_id = uuid4()
    first_findings = (_finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),)
    second_findings = (
        _finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),
    )

    first = asyncio.create_task(
        renderer.render_scope("task", task_id, first_findings, revision=1, generation=1)
    )
    assert await asyncio.wait_for(asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first

    second = asyncio.create_task(
        renderer.render_scope("task", task_id, second_findings, revision=2, generation=2)
    )
    try:
        await asyncio.sleep(0.1)
        assert renderer.later_entered.is_set() is False
        assert renderer.first_finished.is_set() is False
    finally:
        renderer.release_first.set()

    publication = await asyncio.wait_for(second, timeout=5.0)
    await renderer.drain()

    assert renderer.first_finished.is_set() is True
    assert renderer.max_active == 1
    assert publication.published is True
    assert publication.input_revision == 2
    assert renderer.current("task", task_id) is publication
    _assert_complete_png_set(publication, renderer.charts_dir, "task", task_id)
    saved = {
        artifact.path: (artifact.path.read_bytes(), artifact.file_version)
        for artifact in publication.artifacts
    }
    await asyncio.sleep(0.05)
    for path, (payload, version) in saved.items():
        assert path.read_bytes() == payload
        assert path.stat().st_mtime_ns == version
    assert not list(renderer.charts_dir.rglob("*.tmp"))


async def test_cancelled_render_serializes_other_scopes_and_drains(
    tmp_path: Path,
) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    cancelled_scope, other_scope = uuid4(), uuid4()

    first = asyncio.create_task(
        renderer.render_scope(
            "task",
            cancelled_scope,
            (_finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),),
            revision=1,
            generation=1,
        )
    )
    assert await asyncio.wait_for(asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first

    second = asyncio.create_task(
        renderer.render_scope(
            "project",
            other_scope,
            (_finding(Severity.HIGH, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),),
            revision=2,
            generation=2,
        )
    )
    try:
        await asyncio.sleep(0.1)
        assert renderer.later_entered.is_set() is False
    finally:
        renderer.release_first.set()

    publication = await asyncio.wait_for(second, timeout=5.0)
    await renderer.drain()

    assert renderer.max_active == 1
    detached = renderer.current("task", cancelled_scope)
    assert detached is not None
    assert detached.published is True
    assert detached.input_revision == 1
    _assert_complete_png_set(detached, renderer.charts_dir, "task", cancelled_scope)
    assert publication.published is True
    assert publication.input_revision == 2
    _assert_complete_png_set(publication, renderer.charts_dir, "project", other_scope)
    assert not list(renderer.charts_dir.rglob("*.tmp"))


async def test_repeated_cancellation_keeps_single_owner_and_newest_wins(
    tmp_path: Path,
) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    task_id = uuid4()

    first = asyncio.create_task(
        renderer.render_scope(
            "task",
            task_id,
            (_finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),),
            revision=1,
            generation=1,
        )
    )
    assert await asyncio.wait_for(asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first

    second = asyncio.create_task(
        renderer.render_scope(
            "task",
            task_id,
            (_finding(Severity.LOW, ToolName.NMAP, FindingType.PORT, 22),),
            revision=2,
            generation=2,
        )
    )
    await asyncio.sleep(0.05)
    assert renderer.later_entered.is_set() is False
    second.cancel()
    with pytest.raises(asyncio.CancelledError):
        await second

    third = asyncio.create_task(
        renderer.render_scope(
            "task",
            task_id,
            (_finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),),
            revision=3,
            generation=3,
        )
    )
    try:
        await asyncio.sleep(0.1)
        assert renderer.later_entered.is_set() is False
    finally:
        renderer.release_first.set()

    publication = await asyncio.wait_for(third, timeout=5.0)
    await renderer.drain()

    assert renderer.max_active == 1
    current = renderer.current("task", task_id)
    assert current is not None
    assert current.published is True
    assert current.input_revision == 3
    assert publication.published is True
    assert publication.input_revision == 3
    _assert_complete_png_set(current, renderer.charts_dir, "task", task_id)
    saved = {
        artifact.path: (artifact.path.read_bytes(), artifact.file_version)
        for artifact in current.artifacts
    }
    await asyncio.sleep(0.05)
    for path, (payload, version) in saved.items():
        assert path.read_bytes() == payload
        assert path.stat().st_mtime_ns == version
    assert not list(renderer.charts_dir.rglob("*.tmp"))


async def test_close_drains_render_whose_caller_was_cancelled(
    tmp_path: Path,
) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    task_id = uuid4()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        raise AssertionError("no coordinator work was marked dirty")

    coordinator = ThrottledChartCoordinator(renderer, loader)
    render_task = asyncio.create_task(
        renderer.render_scope("task", task_id, (_finding(),), revision=1)
    )
    assert await asyncio.wait_for(asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0)
    render_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await render_task

    close_task = asyncio.create_task(coordinator.close())
    try:
        await asyncio.sleep(0.1)
        assert close_task.done() is False
    finally:
        renderer.release_first.set()
    await asyncio.wait_for(close_task, timeout=5.0)

    assert coordinator.closed is True
    assert renderer.first_finished.is_set() is True
    current = renderer.current("task", task_id)
    assert current is not None
    assert current.published is True
    assert current.input_revision == 1
    _assert_complete_png_set(current, renderer.charts_dir, "task", task_id)
    assert not list(renderer.charts_dir.rglob("*.tmp"))


async def test_finalize_retries_stale_loader_without_relabelling_revision(
    tmp_path: Path,
) -> None:
    renderer = _CapturingRenderer(tmp_path / "charts")
    task_id = uuid4()
    stale_findings = (_finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),)
    fresh_findings = (
        _finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),
    )
    sources = [ChartSource(1, stale_findings), ChartSource(3, fresh_findings)]
    loads = {"count": 0}

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        index = min(loads["count"], len(sources) - 1)
        loads["count"] += 1
        return sources[index]

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        source_reload_attempts=2,
        source_reload_delay=0.0,
    )
    try:
        publication = await coordinator.finalize_scope("task", task_id, revision=2)
    finally:
        await coordinator.close()

    assert loads["count"] == 2
    assert publication.published is True
    assert publication.final is True
    assert publication.input_revision == 3
    assert renderer.captured == [fresh_findings]
    _assert_complete_png_set(publication, renderer.charts_dir, "task", task_id)
    assert publication.cache_version == max(
        artifact.file_version for artifact in publication.artifacts
    )


async def test_repeated_finalize_requires_newer_source_freshness(
    tmp_path: Path,
) -> None:
    renderer = ChartRenderer(tmp_path / "charts")
    task_id = uuid4()
    source_revision = 1
    source_findings: tuple[ChartFinding, ...] = (
        _finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),
    )

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return ChartSource(source_revision, source_findings)

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        source_reload_attempts=2,
        source_reload_delay=0.0,
    )
    try:
        first = await coordinator.finalize_scope("task", task_id, revision=1)
        source_revision = 2
        source_findings = (
            _finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),
        )
        second = await coordinator.finalize_scope("task", task_id, revision=2)
    finally:
        await coordinator.close()

    assert first.input_revision == 1
    assert second.published is True
    assert second.final is True
    assert second.input_revision == 2
    assert second.publication_cursor == first.publication_cursor + 1
    _assert_complete_png_set(second, renderer.charts_dir, "task", task_id)


async def test_reopen_scope_renders_new_project_and_resumed_task_work(
    tmp_path: Path,
) -> None:
    renderer = ChartRenderer(tmp_path / "charts")
    task_id, project_id = uuid4(), uuid4()
    initial = (_finding(Severity.LOW, ToolName.NMAP, FindingType.PORT, 22),)
    updated = (_finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),)
    sources: dict[tuple[ScopeType, UUID | None], ChartSource] = {
        ("project", project_id): ChartSource(1, initial),
        ("task", task_id): ChartSource(1, initial),
    }
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return sources[(scope_type, scope_id)]

    async def wait_for_revision(
        scope_type: ScopeType, scope_id: UUID, revision: int
    ) -> ChartPublication:
        async with asyncio.timeout(5.0):
            while True:
                current = renderer.current(scope_type, scope_id)
                if current is not None and current.published and current.input_revision >= revision:
                    return current
                await asyncio.sleep(0.01)

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=0.0,
        finding_threshold=1,
    )
    try:
        project_path = renderer.chart_path(
            "project", project_id, "dark", ChartName.SEVERITY_BREAKDOWN
        )
        task_path = renderer.chart_path("task", task_id, "dark", ChartName.SEVERITY_BREAKDOWN)
        first_project = await coordinator.finalize_scope("project", project_id, revision=1)
        first_task = await coordinator.finalize_scope("task", task_id, revision=1)
        assert first_project.published and first_project.final
        assert first_task.published and first_task.final
        project_bytes = project_path.read_bytes()
        task_bytes = task_path.read_bytes()

        # Another task in the same project commits a new finding after the
        # project scope was finalized by the first task.
        sources[("project", project_id)] = ChartSource(2, updated)
        coordinator.reopen_scope("project", project_id)
        coordinator.mark_dirty("project", project_id, revision=2, finding_count=1)
        second_project = await wait_for_revision("project", project_id, 2)
        assert second_project.published is True
        assert second_project.final is False
        assert project_path.read_bytes() != project_bytes
        assert any(
            publication.scope_type == "project" and publication.input_revision == 2
            for publication in sink.publications
        )

        # A task that was Stopped (finalized) is resumed and commits a finding.
        sources[("task", task_id)] = ChartSource(2, updated)
        coordinator.reopen_scope("task", task_id)
        coordinator.mark_dirty("task", task_id, revision=2, finding_count=1)
        second_task = await wait_for_revision("task", task_id, 2)
        assert second_task.published is True
        assert second_task.final is False
        assert task_path.read_bytes() != task_bytes
        assert any(
            publication.scope_type == "task"
            and publication.input_revision == 2
            and publication.final is False
            for publication in sink.publications
        )
    finally:
        await coordinator.close()


async def test_reopen_during_in_flight_finalize_does_not_relatch_scope(
    tmp_path: Path,
) -> None:
    renderer = _GatedRenderer(tmp_path / "charts")
    task_id = uuid4()
    sources = {
        "current": ChartSource(1, (_finding(Severity.LOW, ToolName.NMAP, FindingType.PORT, 22),))
    }
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return sources["current"]

    async def wait_for_revision(revision: int) -> None:
        async with asyncio.timeout(5.0):
            while True:
                current = renderer.current("task", task_id)
                if current is not None and current.input_revision >= revision:
                    return
                await asyncio.sleep(0.01)

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        throttle_seconds=0.0,
        finding_threshold=1,
    )
    try:
        coordinator.mark_dirty("task", task_id, revision=1, finding_count=1)
        entered = await asyncio.wait_for(
            asyncio.to_thread(renderer.first_entered.wait, 5.0), timeout=6.0
        )
        assert entered is True
        finalize_task = asyncio.create_task(coordinator.finalize_scope("task", task_id, revision=1))
        await asyncio.sleep(0.05)
        assert finalize_task.done() is False

        sources["current"] = ChartSource(
            2, (_finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),)
        )
        coordinator.reopen_scope("task", task_id)
        coordinator.mark_dirty("task", task_id, revision=2, finding_count=1)
        renderer.release_first.set()
        publication = await asyncio.wait_for(finalize_task, timeout=5.0)
        assert publication.published is True
        await wait_for_revision(2)
        assert any(item.input_revision == 2 for item in sink.publications)

        sources["current"] = ChartSource(
            3, (_finding(Severity.HIGH, ToolName.NMAP, FindingType.PORT, 80),)
        )
        coordinator.reopen_scope("task", task_id)
        coordinator.mark_dirty("task", task_id, revision=3, finding_count=1)
        await wait_for_revision(3)
        assert any(item.input_revision == 3 for item in sink.publications)
    finally:
        renderer.release_first.set()
        await coordinator.close()


async def test_stale_final_source_raises_retryable_and_later_fresh_load_publishes(
    tmp_path: Path,
) -> None:
    renderer = ChartRenderer(tmp_path / "charts")
    task_id = uuid4()
    stale_findings = (_finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),)
    fresh_findings = (_finding(Severity.HIGH, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),)
    source_revision = 1
    source_findings: tuple[ChartFinding, ...] = stale_findings
    loads = {"count": 0}

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        loads["count"] += 1
        return ChartSource(source_revision, source_findings)

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        source_reload_attempts=2,
        source_reload_delay=0.0,
    )
    try:
        with pytest.raises(charts_module.ChartSourceStaleError) as excinfo:
            await coordinator.finalize_scope("task", task_id, revision=2)
        error = excinfo.value
        assert error.retryable is True
        assert error.scope_type == "task"
        assert error.scope_id == task_id
        assert error.source_revision == 1
        assert error.required_revision == 2
        assert loads["count"] == 2
        assert renderer.current("task", task_id) is None
        assert not list(renderer.charts_dir.rglob("*.png"))
        assert not list(renderer.charts_dir.rglob("*.tmp"))

        source_revision = 2
        source_findings = fresh_findings
        publication = await coordinator.finalize_scope("task", task_id, revision=2)
    finally:
        await coordinator.close()

    assert publication.published is True
    assert publication.final is True
    assert publication.input_revision == 2
    _assert_complete_png_set(publication, renderer.charts_dir, "task", task_id)


async def test_close_retries_pending_stale_final_with_fresh_source(
    tmp_path: Path,
) -> None:
    renderer = ChartRenderer(tmp_path / "charts")
    task_id = uuid4()
    source_revision = 1
    source_findings: tuple[ChartFinding, ...] = (
        _finding(Severity.INFO, ToolName.NMAP, FindingType.PORT, 80),
    )
    sink = _RecordingSink()

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        return ChartSource(source_revision, source_findings)

    coordinator = ThrottledChartCoordinator(
        renderer,
        loader,
        sink=sink,
        source_reload_attempts=1,
        source_reload_delay=0.0,
    )
    with pytest.raises(charts_module.ChartSourceStaleError):
        await coordinator.finalize_scope("task", task_id, revision=2)

    source_revision = 2
    source_findings = (
        _finding(Severity.CRITICAL, ToolName.NUCLEI, FindingType.VULNERABILITY, 8443),
    )
    await coordinator.close()

    assert coordinator.closed is True
    assert len(sink.publications) == 1
    publication = sink.publications[0]
    assert publication.published is True
    assert publication.final is True
    assert publication.input_revision == 2
    _assert_complete_png_set(publication, renderer.charts_dir, "task", task_id)


async def test_render_work_runs_outside_the_event_loop(tmp_path: Path) -> None:
    renderer = _SlowRenderer(tmp_path / "charts", delay=0.2)
    ticks = {"count": 0}
    stop = asyncio.Event()

    async def heartbeat() -> None:
        while not stop.is_set():
            ticks["count"] += 1
            await asyncio.sleep(0.005)

    beat = asyncio.create_task(heartbeat())
    try:
        await renderer.render_scope("task", uuid4(), (_finding(),), revision=1)
    finally:
        stop.set()
        await beat

    assert ticks["count"] >= 10


async def test_failed_render_keeps_previous_artifacts_and_cleans_temps(
    renderer: ChartRenderer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    task_id = uuid4()
    first = await renderer.render_scope("task", task_id, (_finding(),), revision=1)
    before = {
        artifact.path: (
            artifact.path.read_bytes(),
            artifact.path.stat().st_mtime_ns,
        )
        for artifact in first.artifacts
    }
    original = charts_module._render_chart_png
    calls = {"count": 0}

    def failing(
        chart: ChartName,
        data: charts_module._ChartData,
        theme: Theme,
        destination: Path,
    ) -> None:
        calls["count"] += 1
        if calls["count"] == 3:
            destination.write_bytes(b"partial")
            raise RuntimeError("simulated render failure")
        original(chart, data, theme, destination)

    monkeypatch.setattr(charts_module, "_render_chart_png", failing)

    with pytest.raises(RuntimeError, match="simulated render failure"):
        await renderer.render_scope(
            "task", task_id, (_finding(Severity.HIGH, port=8443),), revision=2
        )

    for path, (payload, version) in before.items():
        assert path.read_bytes() == payload
        assert path.stat().st_mtime_ns == version
    assert not list(renderer.charts_dir.rglob("*.tmp"))
    assert renderer.current("task", task_id) is first


async def test_temporary_chart_dir_is_isolated_from_application_and_ui_paths(
    renderer: ChartRenderer,
) -> None:
    settings_dir = get_settings().CHARTS_DIR
    application_before = _snapshot(settings_dir)
    templates_dir = _ROOT / "app" / "templates"
    static_dir = _ROOT / "app" / "static"
    templates_before = _snapshot(templates_dir)
    static_before = _snapshot(static_dir)

    publications = []
    for scope_type, scope_id in (
        ("task", uuid4()),
        ("project", uuid4()),
        ("global", None),
    ):
        publications.append(
            await renderer.render_scope(scope_type, scope_id, (_finding(),), revision=1)
        )

    assert _snapshot(settings_dir) == application_before
    assert _snapshot(templates_dir) == templates_before
    assert _snapshot(static_dir) == static_before
    assert renderer.charts_dir != settings_dir
    assert all(
        artifact.path.is_relative_to(renderer.charts_dir)
        for publication in publications
        for artifact in publication.artifacts
    )


async def test_render_logs_pinned_structured_keys(
    renderer: ChartRenderer,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="app.analytics.charts")
    task_id = uuid4()
    await renderer.render_scope("task", task_id, (_finding(),), revision=1)
    await renderer.render_global((_finding(),), revision=1)

    records = [
        record for record in caplog.records if getattr(record, "event", None) == "chart_render"
    ]
    assert len(records) == 2
    task_record, global_record = records
    assert task_record.scope_type == "task"
    assert task_record.scope_id == str(task_id)
    assert isinstance(task_record.duration_ms, int)
    assert task_record.duration_ms >= 0
    assert global_record.scope_type == "global"
    assert global_record.scope_id == GLOBAL_SCOPE_NAME
    assert isinstance(global_record.duration_ms, int)
    assert global_record.duration_ms >= 0


async def test_defaults_follow_pinned_settings(
    tmp_path: Path,
) -> None:
    settings = get_settings()
    renderer = ChartRenderer(tmp_path / "charts")

    async def loader(scope_type: ScopeType, scope_id: UUID | None) -> ChartSource:
        raise AssertionError("loader must not run without a dirty mark")

    coordinator = ThrottledChartCoordinator(renderer, loader)
    try:
        assert coordinator.throttle_seconds == settings.CHART_THROTTLE_SECONDS == 2.0
        assert coordinator.finding_threshold == settings.CHART_THROTTLE_FINDINGS == 10
        assert ChartRenderer().charts_dir == settings.CHARTS_DIR
    finally:
        await coordinator.close()
