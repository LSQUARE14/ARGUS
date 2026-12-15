"""Focused startup and lifespan checks for structured application logging."""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
from collections.abc import Iterator
from contextlib import redirect_stderr
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import FastAPI

from app.config import get_settings
from app.logging_config import JsonLogFormatter, configure_logging
from app.main import create_app
from app.runtime import build_runtime

_ROOT = Path(__file__).resolve().parents[2]
_LOGGER_NAMES = ("app", "", "uvicorn", "uvicorn.error", "uvicorn.access", "unrelated")
_EXPECTED_GET_PATHS = {
    "/health",
    "/api/projects/{project_id}/pending-review",
    "/api/dashboard/analytics",
    "/api/projects/{project_id}/analytics",
    "/api/tasks/{task_id}/analytics",
    "/api/projects/{project_id}/export",
    "/api/tasks/{task_id}/export",
    "/api/dashboard/charts/{chart_name}",
    "/api/projects/{project_id}/charts/{chart_name}",
    "/api/tasks/{task_id}/charts/{chart_name}",
    "/",
    "/projects",
    "/projects/{project_id}",
    "/templates",
    "/tasks/{task_id}",
    "/partials/tasks/{task_id}/findings",
    "/partials/tasks/{task_id}/status",
    "/partials/tasks/{task_id}/charts",
    "/partials/tasks/{task_id}/stream",
}
_EXPECTED_PROJECT_RECORD_METHODS = {
    "/api/projects": {"get", "post"},
    "/api/projects/{project_id}": {"get", "patch", "delete"},
}
_EXPECTED_DEMO_TASK_METHODS = {
    "/api/projects/{project_id}/tasks": {"get", "post"},
    "/api/tasks/{task_id}": {"get", "patch", "delete"},
    "/api/tasks/{task_id}/pause": {"post"},
    "/api/tasks/{task_id}/stop": {"post"},
    "/api/tasks/{task_id}/resume": {"post"},
    "/api/tasks/{task_id}/restart": {"post"},
    "/api/templates": {"get", "post"},
    "/api/templates/{template_id}": {"patch", "delete"},
}

_IMPORT_PROBE = """
import logging

root = logging.getLogger()
root_handler = logging.StreamHandler()
root.handlers = [root_handler]
root.setLevel(logging.WARNING)
root.propagate = True
root.disabled = False

app_logger = logging.getLogger("app")
app_handler = logging.StreamHandler()
app_logger.handlers = [app_handler]
app_logger.setLevel(logging.ERROR)
app_logger.propagate = True
app_logger.disabled = False

uvicorn_logger = logging.getLogger("uvicorn")
uvicorn_handler = logging.StreamHandler()
uvicorn_logger.handlers = [uvicorn_handler]
uvicorn_logger.setLevel(logging.WARNING)
uvicorn_logger.propagate = False
uvicorn_logger.disabled = False


def capture(logger):
    return (list(logger.handlers), logger.level, logger.propagate, logger.disabled)


app_before = capture(app_logger)
root_before = capture(root)
uvicorn_before = capture(uvicorn_logger)

import app.main
from fastapi import FastAPI

factory_app = app.main.create_app()
second_app = app.main.create_app()

assert capture(app_logger) == app_before
assert capture(root) == root_before
assert capture(uvicorn_logger) == uvicorn_before
assert app_logger.handlers == [app_handler]
assert isinstance(factory_app, FastAPI)
assert isinstance(second_app, FastAPI)
print("OK")
"""


@dataclass(frozen=True)
class _LoggerState:
    handlers: list[logging.Handler]
    level: int
    propagate: bool
    disabled: bool


def _snapshot_logger(logger: logging.Logger) -> _LoggerState:
    return _LoggerState(
        handlers=list(logger.handlers),
        level=logger.level,
        propagate=logger.propagate,
        disabled=logger.disabled,
    )


def _restore_logger(logger: logging.Logger, state: _LoggerState) -> None:
    for handler in list(logger.handlers):
        if handler not in state.handlers:
            logger.removeHandler(handler)
    for handler in state.handlers:
        if handler not in logger.handlers:
            logger.addHandler(handler)
    logger.setLevel(state.level)
    logger.propagate = state.propagate
    logger.disabled = state.disabled


def _reset_logger(logger: logging.Logger, *, level: int, propagate: bool, disabled: bool) -> None:
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    logger.setLevel(level)
    logger.propagate = propagate
    logger.disabled = disabled


def _other_logger_states() -> dict[str, _LoggerState]:
    return {
        name: _snapshot_logger(logging.getLogger(name)) for name in _LOGGER_NAMES if name != "app"
    }


@pytest.fixture(autouse=True)
def _restore_global_logging_state() -> Iterator[None]:
    snapshots = {name: _snapshot_logger(logging.getLogger(name)) for name in _LOGGER_NAMES}
    try:
        yield
    finally:
        for name, snapshot in snapshots.items():
            _restore_logger(logging.getLogger(name), snapshot)
        get_settings.cache_clear()


def test_import_and_create_app_do_not_configure_logging() -> None:
    result = subprocess.run(
        [sys.executable, "-c", _IMPORT_PROBE],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"


def test_create_app_preserves_mounted_route_method_surface() -> None:
    application = create_app()

    paths = cast("dict[str, dict[str, Any]]", application.openapi()["paths"])
    expected_methods = _EXPECTED_PROJECT_RECORD_METHODS | _EXPECTED_DEMO_TASK_METHODS

    assert set(paths) == _EXPECTED_GET_PATHS | set(expected_methods)
    assert all(
        set(methods) == expected_methods.get(path, {"get"}) for path, methods in paths.items()
    )


async def test_lifespan_configures_app_logger_from_settings_and_restores_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_logger = logging.getLogger("app")
    _reset_logger(app_logger, level=logging.ERROR, propagate=True, disabled=True)
    foreign_stream = io.StringIO()
    foreign_handler = logging.StreamHandler(foreign_stream)
    app_logger.addHandler(foreign_handler)
    other_before = _other_logger_states()

    monkeypatch.setenv("LOG_LEVEL", "WARNING")
    get_settings.cache_clear()

    application = create_app()
    initial_state = _snapshot_logger(app_logger)
    assert initial_state.handlers == [foreign_handler]
    assert initial_state.level == logging.ERROR
    assert initial_state.propagate is True
    assert initial_state.disabled is True

    captured = io.StringIO()
    try:
        with redirect_stderr(captured):
            async with application.router.lifespan_context(application):
                state = _snapshot_logger(app_logger)
                owned_handlers = [
                    handler for handler in state.handlers if handler is not foreign_handler
                ]
                assert len(owned_handlers) == 1
                assert isinstance(owned_handlers[0].formatter, JsonLogFormatter)
                assert foreign_handler in state.handlers
                assert state.level == logging.WARNING
                assert state.propagate is False
                assert state.disabled is False
                assert _other_logger_states() == other_before

                child_logger = logging.getLogger("app.startup_probe")
                child_logger.info("filtered info", extra={"event": "filtered"})
                assert captured.getvalue() == ""

                child_logger.warning(
                    "application ready",
                    extra={
                        "event": "application.startup",
                        "task_id": None,
                        "step_id": None,
                        "finding_count": 0,
                    },
                )

                lines = captured.getvalue().splitlines()
                assert len(lines) == 1
                payload = cast("dict[str, Any]", json.loads(lines[0]))
                assert payload["logger"] == "app.startup_probe"
                assert payload["level"] == "WARNING"
                assert payload["message"] == "application ready"
                assert payload["event"] == "application.startup"
                assert payload["task_id"] is None
                assert payload["step_id"] is None
                assert payload["finding_count"] == 0
                assert _other_logger_states() == other_before

        restored_state = _snapshot_logger(app_logger)
        assert restored_state.handlers == [foreign_handler]
        assert restored_state.level == logging.ERROR
        assert restored_state.propagate is True
        assert restored_state.disabled is True
        assert _other_logger_states() == other_before
    finally:
        get_settings.cache_clear()


async def test_repeated_lifespans_replace_owned_handler_without_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_logger = logging.getLogger("app")
    _reset_logger(app_logger, level=logging.NOTSET, propagate=True, disabled=False)
    application = create_app()

    first_stream = io.StringIO()
    try:
        monkeypatch.setenv("LOG_LEVEL", "WARNING")
        get_settings.cache_clear()
        with redirect_stderr(first_stream):
            async with application.router.lifespan_context(application):
                first_owned = [
                    handler
                    for handler in app_logger.handlers
                    if isinstance(handler.formatter, JsonLogFormatter)
                ]
                assert len(first_owned) == 1
                assert app_logger.level == logging.WARNING

        first_restored = _snapshot_logger(app_logger)
        assert first_restored.handlers == []
        assert first_restored.level == logging.NOTSET
        assert first_restored.propagate is True
        assert first_restored.disabled is False

        monkeypatch.setenv("LOG_LEVEL", "DEBUG")
        get_settings.cache_clear()
        second_stream = io.StringIO()
        with redirect_stderr(second_stream):
            async with application.router.lifespan_context(application):
                second_state = _snapshot_logger(app_logger)
                second_owned = [
                    handler
                    for handler in second_state.handlers
                    if isinstance(handler.formatter, JsonLogFormatter)
                ]
                assert len(second_state.handlers) == 1
                assert len(second_owned) == 1
                assert second_owned[0] is not first_owned[0]
                assert second_state.level == logging.DEBUG

                logging.getLogger("app.repeat_probe").debug(
                    "repeat startup",
                    extra={
                        "event": "repeat.startup",
                        "task_id": None,
                        "step_id": None,
                    },
                )

        second_restored = _snapshot_logger(app_logger)
        assert second_restored.handlers == []
        assert second_restored.level == logging.NOTSET
        assert first_stream.getvalue() == ""
        lines = second_stream.getvalue().splitlines()
        payloads = [cast("dict[str, Any]", json.loads(line)) for line in lines]
        events = [payload["event"] for payload in payloads]
        assert events == ["application.startup", "repeat.startup", "application.shutdown"]
        startup = payloads[0]
        assert startup["logger"] == "app"
        assert startup["level"] == "INFO"
        assert startup["task_id"] is None
        assert startup["step_id"] is None
        assert startup["reconciled_count"] == 0
        shutdown = payloads[2]
        assert shutdown["logger"] == "app"
        assert shutdown["level"] == "INFO"
        assert shutdown["task_id"] is None
        assert shutdown["step_id"] is None
        assert shutdown["stopped_task_count"] == 0
        payload = payloads[1]
        assert payload["logger"] == "app.repeat_probe"
        assert payload["level"] == "DEBUG"
        assert payload["message"] == "repeat startup"
        assert payload["event"] == "repeat.startup"
    finally:
        get_settings.cache_clear()


async def test_lifespan_construction_does_not_access_database(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    session_factory: Any,
) -> None:
    from app.db import session as database_session

    class _ForbiddenDatabase:
        def __getattr__(self, attribute: str) -> object:
            raise AssertionError(f"application touched database attribute {attribute!r}")

    monkeypatch.setattr(database_session, "engine", _ForbiddenDatabase())
    monkeypatch.setattr(database_session, "async_session_maker", _ForbiddenDatabase())

    # Construction must succeed without touching the database.
    construction_app: FastAPI = create_app()
    assert isinstance(construction_app, FastAPI)

    # Lifespan startup performs seeding/reconciliation against the guarded test DB.
    application: FastAPI = create_app(
        runtime_factory=lambda: build_runtime(
            session_factory=session_factory,
            charts_dir=tmp_path / "charts",
        )
    )
    with redirect_stderr(io.StringIO()):
        async with application.router.lifespan_context(application):
            pass


async def test_lifespan_restores_handler_order_after_error() -> None:
    logger = configure_logging(logger_name="app", stream=io.StringIO())
    logger.addHandler(logging.NullHandler())
    before = _snapshot_logger(logger)
    late_handler = logging.NullHandler()
    application = create_app()
    with pytest.raises(RuntimeError, match="lifespan failure"):
        async with application.router.lifespan_context(application):
            logger.addHandler(late_handler)
            raise RuntimeError("lifespan failure")
    assert _snapshot_logger(logger).handlers == [*before.handlers, late_handler]
