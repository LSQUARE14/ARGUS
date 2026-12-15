"""Unit coverage for the application runtime dependency provider surface."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.requests import Request

from app.api import deps
from app.db import session as db_session
from app.main import create_app
from app.reporting_charts import get_stored_chart_service
from app.reporting_exports import get_export_service
from app.reporting_summary_pages import get_session_factory as summary_get_session_factory
from app.runtime import AppRuntime, RuntimeChartService, build_runtime


class _FakeSession:
    pass


class _FakeFactory:
    def __init__(self) -> None:
        self.sessions: list[_FakeSession] = []

    def __call__(self) -> _FakeSessionContext:
        session = _FakeSession()
        self.sessions.append(session)
        return _FakeSessionContext(session)


class _FakeSessionContext:
    def __init__(self, session: _FakeSession) -> None:
        self._session = session

    async def __aenter__(self) -> _FakeSession:
        return self._session

    async def __aexit__(self, *exc_info: object) -> None:
        return None


def _request_for(application: FastAPI) -> Request:
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "root_path": "",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
            "app": application,
        }
    )


def _runtime(tmp_path: Path) -> AppRuntime:
    factory = _FakeFactory()
    return build_runtime(
        session_factory=cast("async_sessionmaker[AsyncSession]", factory),
        charts_dir=tmp_path / "charts",
        scanner_resolver=lambda _tool: cast("Any", None),
    )


def test_build_runtime_constructs_shared_collaborators_without_io(tmp_path: Path) -> None:
    charts_dir = tmp_path / "charts"
    runtime = _runtime(tmp_path)

    assert isinstance(runtime.stored_chart_service, RuntimeChartService)
    assert runtime.chart_renderer.charts_dir == charts_dir
    assert runtime.stored_chart_service._renderer is runtime.chart_renderer
    assert runtime.chart_source_loader._revisions is runtime.chart_revisions
    assert runtime.runner.event_bus is runtime.event_bus
    assert runtime.sink._coordinator is runtime.chart_coordinator
    assert not charts_dir.exists()


def test_providers_resolve_every_runtime_collaborator_from_app_state(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    request = _request_for(application)

    assert deps.get_runtime(request) is runtime
    assert deps.get_runner(runtime) is runtime.runner
    assert deps.get_event_bus(runtime) is runtime.event_bus
    assert deps.get_chart_coordinator(runtime) is runtime.chart_coordinator
    assert deps.get_task_feed(runtime) is runtime.task_feed
    assert deps.get_session_factory(runtime) is runtime.session_factory
    assert deps.get_chart_renderer(runtime) is runtime.chart_renderer
    assert deps.get_chart_service(runtime) is runtime.stored_chart_service

    templates = deps.get_templates()
    assert isinstance(templates, Jinja2Templates)
    expected_dir = str(Path(deps.__file__).resolve().parent.parent / "templates")
    assert templates.env.loader.searchpath == [expected_dir]


def test_get_runtime_requires_attached_runtime() -> None:
    application = FastAPI()
    with pytest.raises(RuntimeError, match=r"app\.state\.runtime"):
        deps.get_runtime(_request_for(application))


async def test_get_db_yields_and_closes_sessions_from_runtime_factory(tmp_path: Path) -> None:
    factory = _FakeFactory()
    stream: AsyncIterator[AsyncSession] = deps.get_db(
        cast("async_sessionmaker[AsyncSession]", factory)
    )
    session = await anext(stream)
    assert isinstance(session, _FakeSession)
    assert factory.sessions == [session]
    with pytest.raises(StopAsyncIteration):
        await anext(stream)


def test_create_app_binds_dependency_overrides_to_runtime_and_allows_replacement(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    application = create_app(runtime_factory=lambda: runtime)
    overrides = application.dependency_overrides

    assert overrides[db_session.get_db].__closure__ is not None
    assert overrides[summary_get_session_factory]() is runtime.session_factory
    assert overrides[get_stored_chart_service]() is runtime.stored_chart_service
    export_service = overrides[get_export_service]()
    assert export_service._session_factory is runtime.session_factory

    replacement = object()

    def replacement_chart_service() -> object:
        return replacement

    application.dependency_overrides[get_stored_chart_service] = replacement_chart_service
    assert application.dependency_overrides[get_stored_chart_service]() is replacement
