"""Focused unit checks for the structured logging helper (Phase 2 row 2.7)."""

from __future__ import annotations

import io
import json
import logging
import subprocess
import sys
import textwrap
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.logging_config import (
    LOG_FORMAT_JSON,
    LOG_FORMAT_KV,
    JsonLogFormatter,
    KeyValueLogFormatter,
    build_formatter,
    configure_logging,
    resolve_log_level,
)

_IMPORT_PROBE = """
import logging

sentinel = logging.StreamHandler()
root = logging.getLogger()
root.handlers = [sentinel]
root.setLevel(logging.WARNING)
root.disabled = False
root.propagate = True
root_before = (list(root.handlers), root.level, root.disabled, root.propagate)

import app.logging_config

assert (list(root.handlers), root.level, root.disabled, root.propagate) == root_before
assert root.handlers == [sentinel]
app_logger = logging.getLogger("app")
assert app_logger.handlers == []
assert app_logger.level == logging.NOTSET
assert app_logger.propagate is True
assert app_logger.disabled is False
"""


class _BrokenStr:
    def __str__(self) -> str:
        raise RuntimeError("cannot render")


class _BrokenError(Exception):
    def __str__(self) -> str:
        raise RuntimeError("broken exception string")


class _Color(Enum):
    RED = "red"


def _make_record(
    *,
    name: str = "app.orchestrator.state_machine",
    level: int = logging.INFO,
    msg: str = "state machine event",
    args: tuple[object, ...] = (),
    exc_info: Any = None,
    created: float = 1_700_000_000.0,
    extra: Mapping[str, object] | None = None,
) -> logging.LogRecord:
    record = logging.LogRecord(
        name,
        level,
        "/workspace/app/example.py",
        42,
        msg,
        args,
        exc_info,
    )
    record.created = created
    record.msecs = 0.0
    if extra is not None:
        for key, value in extra.items():
            record.__dict__[key] = value
    return record


def _pinned_fields(task_id: UUID, step_id: UUID) -> dict[str, object]:
    return {
        "event": "state_transition",
        "task_id": str(task_id),
        "step_id": str(step_id),
        "from_status": "Running",
        "to_status": "Pausing",
        "changed": True,
        "pid": 4321,
        "pgid": 4321,
        "signal": "SIGSTOP",
        "finding_count": 3,
        "scope_type": "task",
        "scope_id": str(task_id),
        "duration_ms": 17,
    }


@pytest.fixture()
def isolated_logger_name() -> Iterator[str]:
    """Provide a unique logger name and restore its state after the test."""
    name = f"app.test.logging_config.{uuid4().hex}"
    logger = logging.getLogger(name)
    original_handlers = list(logger.handlers)
    original_level = logger.level
    original_disabled = logger.disabled
    original_propagate = logger.propagate
    try:
        yield name
    finally:
        for handler in list(logger.handlers):
            if handler not in original_handlers:
                logger.removeHandler(handler)
        for handler in original_handlers:
            if handler not in logger.handlers:
                logger.addHandler(handler)
        logger.setLevel(original_level)
        logger.disabled = original_disabled
        logger.propagate = original_propagate


def test_import_does_not_configure_logging() -> None:
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(_IMPORT_PROBE)],
        cwd=root,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"stdout={result.stdout!r} stderr={result.stderr!r}"


def test_json_formatter_preserves_pinned_fields_and_envelope() -> None:
    task_id = uuid4()
    step_id = uuid4()
    extra = _pinned_fields(task_id, step_id)
    record = _make_record(extra=extra)

    formatted = JsonLogFormatter().format(record)
    payload: dict[str, Any] = json.loads(formatted)

    assert payload["timestamp"] == "2023-11-14T22:13:20.000000Z"
    assert payload["level"] == "INFO"
    assert payload["logger"] == "app.orchestrator.state_machine"
    assert payload["message"] == "state machine event"
    assert list(payload)[:4] == ["timestamp", "level", "logger", "message"]
    for key, value in extra.items():
        assert payload[key] == value
    for standard_attribute in (
        "name",
        "levelno",
        "msg",
        "args",
        "pathname",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "thread",
        "process",
    ):
        assert standard_attribute not in payload
    assert "exception" not in payload


def test_kv_formatter_preserves_pinned_fields_on_one_line() -> None:
    task_id = UUID("11111111-2222-3333-4444-555555555555")
    step_id = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    extra = _pinned_fields(task_id, step_id)

    formatted = KeyValueLogFormatter().format(_make_record(extra=extra))

    assert "\n" not in formatted
    assert formatted == (
        "timestamp=2023-11-14T22:13:20.000000Z "
        "level=INFO "
        "logger=app.orchestrator.state_machine "
        'message="state machine event" '
        "event=state_transition "
        f"task_id={task_id} "
        f"step_id={step_id} "
        "from_status=Running "
        "to_status=Pausing "
        "changed=true "
        "pid=4321 "
        "pgid=4321 "
        "signal=SIGSTOP "
        "finding_count=3 "
        "scope_type=task "
        f"scope_id={task_id} "
        "duration_ms=17"
    )


def test_formatters_preserve_interpolated_message_and_null_ids() -> None:
    task_id = uuid4()
    record = _make_record(
        msg="%s task_id=%s step_id=%s",
        args=("state_transition", task_id, None),
        extra={
            "event": "state_transition",
            "task_id": str(task_id),
            "step_id": None,
        },
    )

    payload: dict[str, Any] = json.loads(JsonLogFormatter().format(record))
    assert payload["message"] == f"state_transition task_id={task_id} step_id=None"
    assert payload["task_id"] == str(task_id)
    assert payload["step_id"] is None

    kv_line = KeyValueLogFormatter().format(record)
    assert f"task_id={task_id}" in kv_line
    assert "step_id=null" in kv_line
    assert f'message="state_transition task_id={task_id} step_id=None"' in kv_line


def test_kv_formatter_escapes_and_quotes_untrusted_values() -> None:
    record = _make_record(
        extra={
            "event": "unsafe",
            "note": 'line1\nline2\t"quote"=x',
            "reserved": "null",
            "numeric_text": "42",
            "none_value": None,
            "truth": False,
            "ratio": 1.5,
            "nested": {"inner": "two words", "count": 2},
            "weird key\n": "value",
        }
    )

    line = KeyValueLogFormatter().format(record)

    assert "\n" not in line
    assert "\t" not in line
    assert r'note="line1\nline2\t\"quote\"=x"' in line
    assert r'reserved="null"' in line
    assert r'numeric_text="42"' in line
    assert "none_value=null" in line
    assert "truth=false" in line
    assert "ratio=1.5" in line
    assert 'nested="{\\"inner\\":\\"two words\\",\\"count\\":2}"' in line
    assert r'"weird key\n"=value' in line


def test_json_and_kv_safely_serialize_ids_and_unusual_values() -> None:
    item_id = UUID("12345678-1234-5678-1234-567812345678")
    circular: list[object] = []
    circular.append(circular)
    nested_cycle: dict[str, object] = {}
    nested_cycle["self"] = nested_cycle
    extra: dict[str, object] = {
        "uuid_value": item_id,
        "color": _Color.RED,
        "when": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        "payload": {"ordered": [1, True], 2: "two"},
        "raw_bytes": b"ok\xff",
        "item_set": {3, 1, 2},
        "not_a_number": float("nan"),
        "negative_infinity": float("-inf"),
        "broken": _BrokenStr(),
        "circular_list": circular,
        "circular_map": nested_cycle,
    }
    record = _make_record(extra=extra)

    payload: dict[str, Any] = json.loads(JsonLogFormatter().format(record))
    assert payload["uuid_value"] == str(item_id)
    assert payload["color"] == "red"
    assert payload["when"] == "2026-01-02T03:04:05+00:00"
    assert payload["payload"] == {"ordered": [1, True], "2": "two"}
    assert payload["raw_bytes"] == "ok�"
    assert payload["item_set"] == [1, 2, 3]
    assert payload["not_a_number"] == "nan"
    assert payload["negative_infinity"] == "-inf"
    assert payload["broken"] == "<unprintable _BrokenStr>"
    assert payload["circular_list"] == ["<circular>"]
    assert payload["circular_map"] == {"self": "<circular>"}

    kv_line = KeyValueLogFormatter().format(record)
    assert "\n" not in kv_line
    assert f"uuid_value={item_id}" in kv_line
    assert "color=red" in kv_line
    assert 'broken="<unprintable _BrokenStr>"' in kv_line


def test_json_formatter_bounds_deeply_nested_values() -> None:
    nested: object = "leaf"
    for _ in range(40):
        nested = [nested]
    record = _make_record(extra={"deep": nested})

    formatted = JsonLogFormatter().format(record)

    assert "<max-depth>" in formatted
    json.loads(formatted)


@pytest.mark.parametrize("formatter", [JsonLogFormatter(), KeyValueLogFormatter()])
def test_formatters_do_not_mutate_records(formatter: logging.Formatter) -> None:
    with pytest.raises(ValueError) as captured:
        raise ValueError("boom")
    error = captured.value
    record = _make_record(
        extra={
            "event": "state_transition",
            "task_id": str(uuid4()),
            "step_id": None,
        },
        exc_info=(type(error), error, error.__traceback__),
    )
    before = dict(record.__dict__)

    formatter.format(record)

    assert record.__dict__ == before
    assert "message" not in record.__dict__
    assert "asctime" not in record.__dict__
    assert record.exc_text is None


def test_json_formatter_includes_exception_context() -> None:
    with pytest.raises(ValueError) as captured:
        raise ValueError("boom during scan")
    error = captured.value
    record = _make_record(
        level=logging.ERROR,
        msg="step failed",
        exc_info=(type(error), error, error.__traceback__),
        extra={
            "event": "runner.step_failed",
            "task_id": None,
            "step_id": None,
        },
    )

    payload: dict[str, Any] = json.loads(JsonLogFormatter().format(record))

    assert payload["level"] == "ERROR"
    assert payload["logger"] == "app.orchestrator.state_machine"
    assert payload["message"] == "step failed"
    assert payload["event"] == "runner.step_failed"
    exception = payload["exception"]
    assert exception["type"] == "ValueError"
    assert exception["message"] == "boom during scan"
    assert "Traceback (most recent call last):" in exception["traceback"]
    assert "ValueError: boom during scan" in exception["traceback"]
    assert not exception["traceback"].endswith("\n")
    assert "exc_info" not in payload
    assert "exc_text" not in payload


def test_kv_formatter_flattens_exception_context_on_one_line() -> None:
    with pytest.raises(RuntimeError) as captured:
        raise RuntimeError("boom during scan")
    error = captured.value
    record = _make_record(
        level=logging.ERROR,
        msg="step failed",
        exc_info=(type(error), error, error.__traceback__),
        extra={
            "event": "runner.step_failed",
            "task_id": "t-1",
            "step_id": None,
        },
    )

    line = KeyValueLogFormatter().format(record)

    assert "\n" not in line
    assert "event=runner.step_failed" in line
    assert "task_id=t-1" in line
    assert "step_id=null" in line
    assert "exception.type=RuntimeError" in line
    assert 'exception.message="boom during scan"' in line
    assert "exception.traceback=" in line
    assert "Traceback (most recent call last):" in line
    assert "RuntimeError: boom during scan" in line
    assert 'exception="' not in line


def test_exception_context_fallbacks_are_safe() -> None:
    cached = _make_record()
    cached.exc_text = "cached traceback text"
    payload: dict[str, Any] = json.loads(JsonLogFormatter().format(cached))
    assert payload["exception"] == {
        "type": None,
        "message": None,
        "traceback": "cached traceback text",
    }

    empty = _make_record(exc_info=(None, None, None))
    empty_payload: dict[str, Any] = json.loads(JsonLogFormatter().format(empty))
    assert "exception" not in empty_payload

    broken_error = _BrokenError("secret")
    broken = _make_record(
        level=logging.ERROR,
        exc_info=(type(broken_error), broken_error, broken_error.__traceback__),
    )
    broken_payload: dict[str, Any] = json.loads(JsonLogFormatter().format(broken))
    assert broken_payload["exception"]["type"] == "_BrokenError"
    assert broken_payload["exception"]["message"] == "<unprintable _BrokenError>"
    assert broken_payload["exception"]["traceback"]
    broken_kv = KeyValueLogFormatter().format(broken)
    assert "\n" not in broken_kv
    assert "exception.type=_BrokenError" in broken_kv
    assert 'exception.message="<unprintable _BrokenError>"' in broken_kv


def test_core_fields_cannot_be_overwritten_by_extra() -> None:
    task_id = uuid4()
    record = _make_record(
        msg="source event",
        extra={
            "event": "state_transition",
            "task_id": str(task_id),
            "step_id": None,
            "level": "SPOOFED",
            "logger": "spoofed.logger",
            "timestamp": "spoofed-time",
            "message": "spoofed-message",
            "exception": "spoofed-exception",
            "extra": "existing-extra",
        },
    )

    payload: dict[str, Any] = json.loads(JsonLogFormatter().format(record))

    assert payload["level"] == "INFO"
    assert payload["logger"] == "app.orchestrator.state_machine"
    assert payload["timestamp"] == "2023-11-14T22:13:20.000000Z"
    assert payload["message"] == "source event"
    assert payload["event"] == "state_transition"
    assert payload["task_id"] == str(task_id)
    assert payload["step_id"] is None
    assert "exception" not in payload
    assert payload["extra"] == "existing-extra"
    assert payload["extra_2"] == {
        "timestamp": "spoofed-time",
        "level": "SPOOFED",
        "logger": "spoofed.logger",
        "exception": "spoofed-exception",
    }
    assert "message" not in payload["extra_2"]


def test_configure_logging_attaches_one_structured_handler(
    isolated_logger_name: str,
) -> None:
    stream = io.StringIO()

    logger = configure_logging(
        level="DEBUG",
        log_format=LOG_FORMAT_JSON,
        stream=stream,
        logger_name=isolated_logger_name,
    )

    assert logger is logging.getLogger(isolated_logger_name)
    assert logger.level == logging.DEBUG
    assert logger.disabled is False
    assert logger.propagate is False
    assert len(logger.handlers) == 1
    assert isinstance(logger.handlers[0].formatter, JsonLogFormatter)
    task_id = uuid4()
    logger.debug(
        "debug message",
        extra={
            "event": "debug_probe",
            "task_id": str(task_id),
            "step_id": None,
        },
    )
    logger.info("info message", extra={"event": "info_probe"})
    lines = stream.getvalue().splitlines()
    assert len(lines) == 2
    first: dict[str, Any] = json.loads(lines[0])
    assert first["event"] == "debug_probe"
    assert first["task_id"] == str(task_id)
    assert first["step_id"] is None
    assert first["level"] == "DEBUG"
    assert first["message"] == "debug message"
    second: dict[str, Any] = json.loads(lines[1])
    assert second["event"] == "info_probe"


def test_configure_logging_replaces_own_handler_without_duplicates(
    isolated_logger_name: str,
) -> None:
    logger = logging.getLogger(isolated_logger_name)
    foreign_stream = io.StringIO()
    foreign_handler = logging.StreamHandler(foreign_stream)
    logger.addHandler(foreign_handler)
    first_stream = io.StringIO()
    configure_logging(
        level="INFO",
        stream=first_stream,
        logger_name=isolated_logger_name,
    )
    second_stream = io.StringIO()

    configure_logging(
        level="INFO",
        log_format=LOG_FORMAT_KV,
        stream=second_stream,
        logger_name=isolated_logger_name,
    )

    assert foreign_handler in logger.handlers
    assert len(logger.handlers) == 2
    assert isinstance(logger.handlers[1].formatter, KeyValueLogFormatter)
    logger.info(
        "reconfigured",
        extra={"event": "config_probe", "task_id": None, "step_id": None},
    )
    assert first_stream.getvalue() == ""
    assert second_stream.getvalue().count("\n") == 1
    assert "event=config_probe" in second_stream.getvalue()
    assert "task_id=null" in second_stream.getvalue()


def test_configure_logging_validates_before_mutating(isolated_logger_name: str) -> None:
    logger = logging.getLogger(isolated_logger_name)
    logger.setLevel(logging.WARNING)
    logger.propagate = True
    original_handlers = list(logger.handlers)
    original_disabled = logger.disabled

    with pytest.raises(ValueError, match="unknown log level"):
        configure_logging(level="LOUD", logger_name=isolated_logger_name)
    with pytest.raises(ValueError, match="invalid log level"):
        configure_logging(level=True, logger_name=isolated_logger_name)
    with pytest.raises(ValueError, match="invalid log level"):
        configure_logging(level=-1, logger_name=isolated_logger_name)
    with pytest.raises(ValueError, match="unsupported log format"):
        configure_logging(log_format="xml", logger_name=isolated_logger_name)
    with pytest.raises(ValueError, match="logger_name"):
        configure_logging(logger_name="   ")

    assert logger.level == logging.WARNING
    assert logger.propagate is True
    assert logger.disabled == original_disabled
    assert logger.handlers == original_handlers


def test_resolve_log_level_and_build_formatter() -> None:
    assert resolve_log_level("debug") == logging.DEBUG
    assert resolve_log_level(" INFO ") == logging.INFO
    assert resolve_log_level(15) == 15
    assert resolve_log_level("WARN") == logging.WARNING
    assert isinstance(build_formatter(LOG_FORMAT_JSON), JsonLogFormatter)
    assert isinstance(build_formatter(" KV "), KeyValueLogFormatter)
    for invalid_level in ("LOUD", "10", -1, True):
        with pytest.raises(ValueError):
            resolve_log_level(invalid_level)
    with pytest.raises(ValueError, match="unsupported log format"):
        build_formatter("xml")


def test_configure_logging_configures_root_only_when_called() -> None:
    root = logging.getLogger()
    original_handlers = list(root.handlers)
    original_level = root.level
    original_disabled = root.disabled
    stream = io.StringIO()
    try:
        for handler in list(root.handlers):
            root.removeHandler(handler)
        root.setLevel(logging.WARNING)
        root.disabled = False

        configured = configure_logging(
            level="INFO",
            log_format=LOG_FORMAT_JSON,
            stream=stream,
        )

        assert configured is root
        assert root.level == logging.INFO
        assert len(root.handlers) == 1
        assert isinstance(root.handlers[0].formatter, JsonLogFormatter)
        root.info(
            "root probe",
            extra={"event": "root_probe", "task_id": None, "step_id": None},
        )
        lines = stream.getvalue().splitlines()
        assert len(lines) == 1
        payload: dict[str, Any] = json.loads(lines[0])
        assert payload["logger"] == "root"
        assert payload["event"] == "root_probe"
        assert payload["task_id"] is None
    finally:
        for handler in list(root.handlers):
            root.removeHandler(handler)
        for handler in original_handlers:
            if handler not in root.handlers:
                root.addHandler(handler)
        root.setLevel(original_level)
        root.disabled = original_disabled


def test_configured_logger_emits_single_line_exception_record(
    isolated_logger_name: str,
) -> None:
    stream = io.StringIO()
    logger = configure_logging(
        level="INFO",
        log_format=LOG_FORMAT_JSON,
        stream=stream,
        logger_name=isolated_logger_name,
    )
    try:
        raise RuntimeError("scan failed")
    except RuntimeError:
        logger.exception(
            "step failed",
            extra={
                "event": "runner.step_failed",
                "task_id": str(uuid4()),
                "step_id": None,
            },
        )

    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    payload: dict[str, Any] = json.loads(lines[0])
    assert payload["event"] == "runner.step_failed"
    assert payload["step_id"] is None
    assert payload["exception"]["type"] == "RuntimeError"
    assert payload["exception"]["message"] == "scan failed"
    assert "RuntimeError: scan failed" in payload["exception"]["traceback"]


def test_kv_exception_fields_preserve_colliding_extras(isolated_logger_name: str) -> None:
    stream = io.StringIO()
    logger = configure_logging(
        level="INFO", log_format="kv", stream=stream, logger_name=isolated_logger_name
    )
    try:
        raise ValueError("actual error")
    except ValueError:
        logger.exception(
            "operation failed", extra={"extra": "occupied", "exception.type": "custom"}
        )

    (line,) = stream.getvalue().splitlines()
    assert line.count(" exception.type=") == 1
    assert " exception.type=ValueError" in line
    assert " extra=occupied" in line
    assert ' extra_2="{\\"exception.type\\":\\"custom\\"}"' in line
