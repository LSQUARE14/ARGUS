"""Guarded live task stream integration with stored data and chart recovery."""

from __future__ import annotations

import asyncio
import hashlib
import io
from collections.abc import AsyncIterator, Iterator
from contextlib import redirect_stderr
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from os import utime
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.types import Message, Scope

from app.analytics.charts import PNG_SIGNATURE, THEMES, Theme
from app.config import get_settings
from app.db import session as db_session
from app.main import create_app
from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.reporting_charts import StoredChartService, TaskChartMetadata
from app.reporting_task_snapshot import read_task_snapshot
from app.runtime import build_runtime
from app.schemas.reporting_live import TaskSnapshotEvent
from app.schemas.scanner import PRESET_CONFIGS

_ROOT = Path(__file__).resolve().parents[2]
_UI_ROOTS = (_ROOT / "app" / "templates", _ROOT / "app" / "static")
_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
_TARGET = "live-stream.example.invalid"
_QUICK_CONFIG = PRESET_CONFIGS["Quick"].model_dump(mode="json")


def _ui_paths() -> set[Path]:
    paths: set[Path] = set()
    for root in _UI_ROOTS:
        if root.exists():
            paths.update(root.rglob("*"))
    return paths


@dataclass(frozen=True)
class _StoredTask:
    project_id: UUID
    task_id: UUID
    step_id: UUID
    finding_ids: tuple[UUID, ...]


@dataclass(frozen=True)
class _LiveEnvironment:
    application: FastAPI
    charts_dir: Path
    service: StoredChartService


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    async with session_factory() as session:
        assert await session.scalar(text("SELECT current_database()")) == "recon_test"
    yield session_factory


@pytest.fixture()
async def stored_task(
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> _StoredTask:
    project_id = uuid4()
    task_id = uuid4()
    step_id = uuid4()
    sibling_task_id = uuid4()
    sibling_step_id = uuid4()
    finding_ids = (uuid4(), uuid4())
    project = Project(
        id=project_id,
        name="Live stream project",
        targets=[_TARGET],
        authorized_confirmed=True,
        created_at=_TIME,
        updated_at=_TIME,
    )
    task = ScanTask(
        id=task_id,
        project_id=project_id,
        name="Live stream terminal task",
        targets=[_TARGET],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=_QUICK_CONFIG,
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        completed_at=_TIME + timedelta(minutes=1),
        created_at=_TIME,
        updated_at=_TIME + timedelta(minutes=1),
    )
    sibling_task = ScanTask(
        id=sibling_task_id,
        project_id=project_id,
        name="Sibling task",
        targets=[_TARGET],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=_QUICK_CONFIG,
        status=TaskStatus.RUNNING,
        started_at=_TIME,
        created_at=_TIME,
        updated_at=_TIME,
    )
    step = TaskStep(
        id=step_id,
        task_id=task_id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=[_TARGET],
        status=TaskStatus.COMPLETED,
        started_at=_TIME,
        finished_at=_TIME + timedelta(seconds=30),
        exit_code=0,
        checkpoint_data={},
    )
    sibling_step = TaskStep(
        id=sibling_step_id,
        task_id=sibling_task_id,
        tool_name=ToolName.NMAP,
        step_order=0,
        input_targets=[_TARGET],
        status=TaskStatus.RUNNING,
        started_at=_TIME,
        checkpoint_data={},
    )

    def make_finding(
        finding_id: UUID,
        *,
        finding_task_id: UUID,
        finding_step_id: UUID,
        severity: Severity,
        port: int,
        discovered_at: datetime,
        title: str,
    ) -> Finding:
        return Finding(
            id=finding_id,
            task_id=finding_task_id,
            project_id=project_id,
            step_id=finding_step_id,
            tool_name=ToolName.NMAP,
            finding_type=FindingType.PORT,
            target=_TARGET,
            title=title,
            severity=severity,
            port=port,
            protocol="tcp",
            details={"source": "stored"},
            raw_line=f"stored observation {title}",
            dedup_key=hashlib.sha256(finding_id.bytes).hexdigest(),
            discovered_at=discovered_at,
        )

    async with guarded_session_factory.begin() as session:
        session.add(project)
        await session.flush()
        session.add_all([task, sibling_task])
        await session.flush()
        session.add_all([step, sibling_step])
        await session.flush()
        session.add_all(
            [
                make_finding(
                    finding_ids[0],
                    finding_task_id=task_id,
                    finding_step_id=step_id,
                    severity=Severity.HIGH,
                    port=443,
                    discovered_at=_TIME + timedelta(minutes=2),
                    title="HTTPS service",
                ),
                make_finding(
                    finding_ids[1],
                    finding_task_id=task_id,
                    finding_step_id=step_id,
                    severity=Severity.MEDIUM,
                    port=80,
                    discovered_at=_TIME + timedelta(minutes=1),
                    title="HTTP service",
                ),
                make_finding(
                    uuid4(),
                    finding_task_id=sibling_task_id,
                    finding_step_id=sibling_step_id,
                    severity=Severity.INFO,
                    port=22,
                    discovered_at=_TIME + timedelta(minutes=3),
                    title="Sibling service",
                ),
            ]
        )

    return _StoredTask(
        project_id=project_id,
        task_id=task_id,
        step_id=step_id,
        finding_ids=finding_ids,
    )


@pytest.fixture()
def live_environment(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[_LiveEnvironment]:
    charts_dir = tmp_path / "charts"
    monkeypatch.setenv("CHARTS_DIR", str(charts_dir))
    get_settings.cache_clear()
    assert db_session.async_session_maker is guarded_session_factory
    application = create_app()
    service = application.state.runtime.stored_chart_service
    try:
        yield _LiveEnvironment(application=application, charts_dir=charts_dir, service=service)
    finally:
        get_settings.cache_clear()


class _StreamProbe:
    """Drive the ASGI stream request and disconnect after the first data frame."""

    def __init__(self) -> None:
        self.messages: list[Message] = []
        self._receive: asyncio.Queue[Message] = asyncio.Queue()
        self._receive.put_nowait({"type": "http.request", "body": b"", "more_body": False})
        self._disconnect_sent = False

    async def request(self, application: FastAPI, path: str) -> None:
        scope: Scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": path,
            "root_path": "",
            "query_string": b"",
            "headers": [],
        }

        async def receive() -> Message:
            return await self._receive.get()

        async def send(message: Message) -> None:
            self.messages.append(message)
            if (
                message["type"] == "http.response.body"
                and message.get("body")
                and not self._disconnect_sent
            ):
                self._disconnect_sent = True
                self._receive.put_nowait({"type": "http.disconnect"})

        await application(scope, receive, send)


def _decode_snapshot(probe: _StreamProbe) -> TaskSnapshotEvent:
    assert probe.messages, "stream request produced no ASGI messages"
    start, *rest = probe.messages
    assert start["type"] == "http.response.start"
    assert start["status"] == 200
    headers = dict(cast(list[tuple[bytes, bytes]], start["headers"]))
    assert headers[b"content-type"].split(b";")[0] == b"text/event-stream"
    frames = [
        message
        for message in rest
        if message["type"] == "http.response.body" and message.get("body")
    ]
    assert frames, probe.messages
    frame = frames[0]
    assert frame["type"] == "http.response.body"
    assert frame["more_body"] is True
    event_line, data_line, terminator = frame["body"].split(b"\n", 2)
    assert event_line == b"event: snapshot"
    assert data_line.startswith(b"data: ")
    assert terminator == b"\n"
    return TaskSnapshotEvent.model_validate_json(data_line[6:])


async def _fetch_snapshot(application: FastAPI, task_id: UUID) -> TaskSnapshotEvent:
    probe = _StreamProbe()
    async with asyncio.timeout(30):
        await probe.request(application, f"/partials/tasks/{task_id}/stream")
    return _decode_snapshot(probe)


def _chart_path(charts_dir: Path, task_id: UUID, theme: Theme, chart: ChartName) -> Path:
    return charts_dir / "task" / str(task_id) / theme / f"{chart.value}.png"


def _expected_artifact_url(task_id: UUID, chart: ChartName, theme: Theme, version: int) -> str:
    return f"/api/tasks/{task_id}/charts/{chart.value}.png?theme={theme}&v={version}"


def _assert_snapshot_chart_metadata(
    metadata: TaskChartMetadata,
    *,
    charts_dir: Path,
    task_id: UUID,
) -> dict[tuple[ChartName, Theme], int]:
    versions: dict[tuple[ChartName, Theme], int] = {}
    assert len(metadata.chart_artifacts) == 8
    assert {(artifact.chart, artifact.theme) for artifact in metadata.chart_artifacts} == {
        (chart, theme) for chart in ChartName for theme in THEMES
    }
    assert metadata.artifact_input_revision == metadata.current_data_revision
    for artifact in metadata.chart_artifacts:
        path = _chart_path(charts_dir, task_id, artifact.theme, artifact.chart)
        assert path.is_file()
        file_version = path.stat().st_mtime_ns
        assert artifact.file_version == file_version
        assert artifact.input_revision == metadata.artifact_input_revision
        assert artifact.publication_cursor >= 1
        assert artifact.url == _expected_artifact_url(
            task_id, artifact.chart, artifact.theme, file_version
        )
        versions[(artifact.chart, artifact.theme)] = file_version

    dark_versions = {chart: versions[(chart, "dark")] for chart in ChartName}
    assert metadata.chart_urls == {
        chart: _expected_artifact_url(task_id, chart, "dark", version)
        for chart, version in dark_versions.items()
    }
    assert metadata.cache_version == max(dark_versions.values())
    assert all(
        artifact.publication_cursor == metadata.chart_artifacts[0].publication_cursor
        for artifact in metadata.chart_artifacts
    )
    return versions


def _task_chart_metadata(snapshot: TaskSnapshotEvent) -> TaskChartMetadata:
    return TaskChartMetadata(
        current_data_revision=snapshot.current_data_revision,
        artifact_input_revision=snapshot.artifact_input_revision,
        cache_version=snapshot.cache_version,
        chart_urls=snapshot.chart_urls,
        chart_artifacts=snapshot.chart_artifacts,
    )


async def test_mounted_stream_emits_complete_snapshot_and_missing_task_is_plain_404(
    live_environment: _LiveEnvironment,
    stored_task: _StoredTask,
    guarded_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    before = datetime.now(UTC)
    snapshot = await _fetch_snapshot(live_environment.application, stored_task.task_id)
    after = datetime.now(UTC)

    data = await read_task_snapshot(guarded_session_factory, stored_task.task_id)
    assert data is not None
    assert snapshot.event == "snapshot"
    assert snapshot.task_id == stored_task.task_id
    assert snapshot.snapshot_cursor == 0
    assert snapshot.timestamp.tzinfo is not None
    assert snapshot.timestamp.utcoffset() == timedelta(0)
    assert before <= snapshot.timestamp <= after
    assert snapshot.task == data.task
    assert snapshot.steps == data.steps
    assert snapshot.findings == data.findings
    assert snapshot.analytics == data.analytics
    assert snapshot.allowed_actions == data.allowed_actions
    assert snapshot.can_export is data.can_export is True
    assert snapshot.task.status is TaskStatus.COMPLETED
    assert snapshot.task.findings_count == 2
    assert [finding.id for finding in snapshot.findings] == list(stored_task.finding_ids)
    assert [finding.title for finding in snapshot.findings] == ["HTTPS service", "HTTP service"]
    assert snapshot.analytics.total_findings == 2
    assert set(snapshot.chart_urls) == set(ChartName)

    metadata = _task_chart_metadata(snapshot)
    versions = _assert_snapshot_chart_metadata(
        metadata, charts_dir=live_environment.charts_dir, task_id=stored_task.task_id
    )
    for theme in THEMES:
        for chart in ChartName:
            path = _chart_path(live_environment.charts_dir, stored_task.task_id, theme, chart)
            assert path.stat().st_mtime_ns == versions[(chart, theme)]
            assert path.read_bytes().startswith(PNG_SIGNATURE)

    dark = await live_environment.service.presentation("task", stored_task.task_id, "dark")
    light = await live_environment.service.presentation("task", stored_task.task_id, "light")
    assert snapshot.current_data_revision == dark.current_data_revision
    assert snapshot.artifact_input_revision == dark.artifact_input_revision
    assert snapshot.cache_version == dark.cache_version
    assert snapshot.chart_urls == dark.chart_urls
    assert snapshot.current_data_revision == light.current_data_revision
    assert snapshot.artifact_input_revision == light.artifact_input_revision
    light_artifacts = [
        artifact for artifact in snapshot.chart_artifacts if artifact.theme == "light"
    ]
    assert light.chart_urls == {
        artifact.chart: _expected_artifact_url(
            stored_task.task_id, artifact.chart, "light", artifact.file_version
        )
        for artifact in light_artifacts
    }
    assert light.cache_version == max(artifact.file_version for artifact in light_artifacts)
    assert snapshot.current_data_revision == snapshot.artifact_input_revision == 1

    missing_id = uuid4()
    missing_probe = _StreamProbe()
    async with asyncio.timeout(15):
        await missing_probe.request(
            live_environment.application,
            f"/partials/tasks/{missing_id}/stream",
        )
    start, *body_messages = missing_probe.messages
    assert start["type"] == "http.response.start"
    assert start["status"] == 404
    headers = dict(cast(list[tuple[bytes, bytes]], start["headers"]))
    assert headers[b"content-type"] == b"application/json"
    assert b"text/event-stream" not in headers.values()
    body = next(
        message["body"]
        for message in body_messages
        if message["type"] == "http.response.body" and message.get("body")
    )
    assert httpx.Response(404, content=body).json() == {"detail": "Task not found"}
    assert not any(
        _chart_path(live_environment.charts_dir, missing_id, theme, chart).exists()
        for theme in THEMES
        for chart in ChartName
    )


async def test_deleted_chart_files_regenerate_via_chart_get_and_new_observation_is_consistent(
    live_environment: _LiveEnvironment,
    stored_task: _StoredTask,
) -> None:
    first = await _fetch_snapshot(live_environment.application, stored_task.task_id)
    first_versions = _assert_snapshot_chart_metadata(
        _task_chart_metadata(first),
        charts_dir=live_environment.charts_dir,
        task_id=stored_task.task_id,
    )

    task_directory = live_environment.charts_dir / "task" / str(stored_task.task_id)
    pngs = list(task_directory.rglob("*.png"))
    assert len(pngs) == 8
    for path in pngs:
        path.unlink()
    assert not list(task_directory.rglob("*.png"))

    chart = ChartName.SEVERITY_BREAKDOWN
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=live_environment.application),
        base_url="http://test",
    ) as client:
        response = await client.get(
            f"/api/tasks/{stored_task.task_id}/charts/{chart.value}.png",
            params={"theme": "dark"},
        )
    assert response.status_code == 200, response.content[:300]
    assert response.headers["content-type"] == "image/png"
    assert response.content.startswith(PNG_SIGNATURE)
    regenerated = list(task_directory.rglob("*.png"))
    assert len(regenerated) == 8

    second = await _fetch_snapshot(live_environment.application, stored_task.task_id)
    second_versions = _assert_snapshot_chart_metadata(
        _task_chart_metadata(second),
        charts_dir=live_environment.charts_dir,
        task_id=stored_task.task_id,
    )
    assert second.current_data_revision == first.current_data_revision
    assert second.artifact_input_revision == first.artifact_input_revision
    first_cursor = first.chart_artifacts[0].publication_cursor
    assert all(
        artifact.publication_cursor == first_cursor + 1 for artifact in second.chart_artifacts
    )
    assert second_versions == {
        (chart_name, theme): _chart_path(
            live_environment.charts_dir, stored_task.task_id, theme, chart_name
        )
        .stat()
        .st_mtime_ns
        for chart_name in ChartName
        for theme in THEMES
    }
    assert all(version > 0 for version in second_versions.values())
    assert first_versions.keys() == second_versions.keys()

    dark = await live_environment.service.presentation("task", stored_task.task_id, "dark")
    light = await live_environment.service.presentation("task", stored_task.task_id, "light")
    assert second.current_data_revision == dark.current_data_revision
    assert second.artifact_input_revision == dark.artifact_input_revision
    assert second.cache_version == dark.cache_version
    assert second.chart_urls == dark.chart_urls
    assert second.current_data_revision == light.current_data_revision
    assert second.artifact_input_revision == light.artifact_input_revision
    light_artifacts = [artifact for artifact in second.chart_artifacts if artifact.theme == "light"]
    assert light.cache_version == max(artifact.file_version for artifact in light_artifacts)
    assert dark.cache_version == max(
        _chart_path(live_environment.charts_dir, stored_task.task_id, "dark", chart_name)
        .stat()
        .st_mtime_ns
        for chart_name in ChartName
    )


async def test_task_metadata_verifies_light_theme_and_rebuilds_missing_or_corrupt_png(
    live_environment: _LiveEnvironment,
    stored_task: _StoredTask,
) -> None:
    initial = await _fetch_snapshot(live_environment.application, stored_task.task_id)
    initial_versions = _assert_snapshot_chart_metadata(
        _task_chart_metadata(initial),
        charts_dir=live_environment.charts_dir,
        task_id=stored_task.task_id,
    )

    light_chart = ChartName.DISCOVERY_TIMELINE
    light_path = _chart_path(live_environment.charts_dir, stored_task.task_id, "light", light_chart)
    light_path.unlink()

    rebuilt = await live_environment.service.task_metadata(stored_task.task_id)
    rebuilt_versions = _assert_snapshot_chart_metadata(
        rebuilt,
        charts_dir=live_environment.charts_dir,
        task_id=stored_task.task_id,
    )
    assert rebuilt.current_data_revision == initial.current_data_revision
    assert rebuilt.artifact_input_revision == initial.artifact_input_revision
    initial_cursor = initial.chart_artifacts[0].publication_cursor
    assert all(
        artifact.publication_cursor == initial_cursor + 1 for artifact in rebuilt.chart_artifacts
    )
    assert rebuilt_versions[(light_chart, "light")] == light_path.stat().st_mtime_ns
    assert light_path.stat().st_mtime_ns > 0
    assert initial_versions.keys() == rebuilt_versions.keys()

    original = light_path.read_bytes()
    info = light_path.stat()
    light_path.write_bytes(original[: len(original) // 2])
    utime(light_path, ns=(info.st_atime_ns, info.st_mtime_ns))
    repaired = await live_environment.service.task_metadata(stored_task.task_id)
    repaired_versions = _assert_snapshot_chart_metadata(
        repaired,
        charts_dir=live_environment.charts_dir,
        task_id=stored_task.task_id,
    )
    assert repaired.current_data_revision == initial.current_data_revision
    assert repaired.artifact_input_revision == initial.artifact_input_revision
    assert all(
        artifact.publication_cursor == initial_cursor + 2 for artifact in repaired.chart_artifacts
    )
    assert repaired_versions[(light_chart, "light")] == light_path.stat().st_mtime_ns
    assert light_path.read_bytes().startswith(PNG_SIGNATURE)
    assert len(list(light_path.parent.glob("*.png"))) == 4


async def test_create_app_boots_without_database_access_or_ui_mutation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    before_ui = _ui_paths()
    assert before_ui
    monkeypatch.chdir(tmp_path)

    class _ForbiddenDatabase:
        def __getattr__(self, attribute: str) -> object:
            raise AssertionError(
                f"application construction touched database attribute {attribute!r}"
            )

    monkeypatch.setattr(db_session, "engine", _ForbiddenDatabase())
    monkeypatch.setattr(db_session, "async_session_maker", _ForbiddenDatabase())

    # Construction stays database-free even while the global session factory is guarded.
    application = create_app()
    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])
    assert set(paths["/partials/tasks/{task_id}/stream"]) == {"get"}

    guarded_application = create_app(
        runtime_factory=lambda: build_runtime(
            session_factory=session_factory,
            charts_dir=tmp_path / "charts",
        )
    )
    with redirect_stderr(io.StringIO()):
        async with guarded_application.router.lifespan_context(guarded_application):
            transport = httpx.ASGITransport(app=guarded_application)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert _ui_paths() == before_ui
