"""Structured logging formatters and explicit configuration.

Application services emit structured fields through ``logging``'s
``extra=...`` argument, including the keys pinned by Phase 2 rows 2.1-2.5
(``event``, ``task_id``, ``step_id``, ``from_status``, ``to_status``,
``changed``, ``pid``, ``pgid``, ``signal``, ``finding_count``, ``scope_type``,
``scope_id`` and ``duration_ms``). This module renders those fields without
renaming or dropping them.

Importing this module is side-effect free: it creates no handlers, reads no
settings and does not touch the root logger. Call :func:`configure_logging`
explicitly (for example during application startup) to install one structured
handler. Reconfiguration replaces only the handler previously installed by this
module for the target logger.
"""

from __future__ import annotations

import json
import logging
import math
import re
import sys
import traceback
from collections.abc import Mapping
from datetime import UTC, date, datetime, time, timedelta
from enum import Enum
from types import TracebackType
from typing import Final, TextIO, cast
from uuid import UUID

LOG_FORMAT_JSON: Final = "json"
LOG_FORMAT_KV: Final = "kv"
SUPPORTED_LOG_FORMATS: Final = (LOG_FORMAT_JSON, LOG_FORMAT_KV)

_CORE_FIELDS: Final = frozenset({"timestamp", "level", "logger", "message", "exception"})
_STANDARD_RECORD_ATTRIBUTES: Final = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)
_MAX_SERIALIZATION_DEPTH: Final = 32
_KV_SAFE_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_KV_SAFE_STRING = re.compile(r"^[A-Za-z0-9_.:/+@-]+$")
_KV_NUMERIC_STRING = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_KV_RESERVED_STRINGS: Final = frozenset({"null", "true", "false"})


def _safe_str(value: object) -> str:
    """Return a string representation without letting broken objects escape."""
    try:
        return str(value)
    except Exception:
        return f"<unprintable {type(value).__name__}>"


def _sort_key(value: object) -> str:
    """Return a deterministic comparison key for already-sanitized JSON values."""
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True)


def _json_safe(
    value: object,
    *,
    _seen: set[int] | None = None,
    _depth: int = 0,
) -> object:
    """Convert an arbitrary value into a strict JSON-compatible value.

    IDs and other scalar-like objects become strings; non-finite floats become
    readable strings; containers are copied with cycle and depth protection.
    """
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        if math.isnan(value):
            return "nan"
        return "inf" if value > 0 else "-inf"
    if _depth >= _MAX_SERIALIZATION_DEPTH:
        return "<max-depth>"
    if isinstance(value, Enum):
        return _json_safe(value.value, _seen=_seen, _depth=_depth + 1)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        try:
            return value.isoformat()
        except Exception:
            return _safe_str(value)
    if isinstance(value, timedelta):
        return _safe_str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace")
    if _seen is None:
        _seen = set()
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in _seen:
            return "<circular>"
        _seen.add(identity)
        try:
            nested: dict[str, object] = {}
            for raw_key, item in cast("Mapping[object, object]", value).items():
                key = raw_key if isinstance(raw_key, str) else _safe_str(raw_key)
                nested[key] = _json_safe(item, _seen=_seen, _depth=_depth + 1)
            return nested
        finally:
            _seen.discard(identity)
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in _seen:
            return "<circular>"
        _seen.add(identity)
        try:
            return [
                _json_safe(item, _seen=_seen, _depth=_depth + 1)
                for item in cast("list[object] | tuple[object, ...]", value)
            ]
        finally:
            _seen.discard(identity)
    if isinstance(value, (set, frozenset)):
        identity = id(value)
        if identity in _seen:
            return "<circular>"
        _seen.add(identity)
        try:
            items = [
                _json_safe(item, _seen=_seen, _depth=_depth + 1)
                for item in cast("set[object] | frozenset[object]", value)
            ]
        finally:
            _seen.discard(identity)
        return sorted(items, key=_sort_key)
    return _safe_str(value)


def _format_timestamp(created: float) -> str:
    """Format a LogRecord creation time as an ISO-8601 UTC timestamp."""
    try:
        moment = datetime.fromtimestamp(created, tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return _safe_str(created)
    return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _record_message(record: logging.LogRecord) -> str:
    """Return the interpolated record message without mutating the record."""
    try:
        return record.getMessage()
    except Exception:
        return f"<unformattable message: {type(record.msg).__name__}>"


def _exception_type_name(exc_type: object, exc_value: object) -> str:
    if isinstance(exc_type, type):
        name = getattr(exc_type, "__name__", None)
        if isinstance(name, str) and name:
            return name
    if exc_value is not None:
        return type(exc_value).__name__
    if exc_type is None:
        return "Exception"
    return type(exc_type).__name__


def _exception_context(exc_type: object, exc_value: object, exc_tb: object) -> dict[str, object]:
    type_name = _exception_type_name(exc_type, exc_value)
    message = "" if exc_value is None else _safe_str(exc_value)
    try:
        rendered_traceback = "".join(
            traceback.format_exception(
                cast("type[BaseException] | None", exc_type),
                cast("BaseException | None", exc_value),
                cast("TracebackType | None", exc_tb),
            )
        )
    except Exception:
        rendered_traceback = f"{type_name}: {message}" if message else type_name
    return {
        "type": type_name,
        "message": message,
        "traceback": rendered_traceback.rstrip("\n"),
    }


def _exception_payload(record: logging.LogRecord) -> dict[str, object] | None:
    """Build exception context without relying on or mutating Formatter caches."""
    raw_exc_info: object = record.exc_info
    if isinstance(raw_exc_info, BaseException):
        return _exception_context(
            type(raw_exc_info),
            raw_exc_info,
            raw_exc_info.__traceback__,
        )
    if isinstance(raw_exc_info, tuple) and len(raw_exc_info) == 3:
        exc_type, exc_value, exc_tb = raw_exc_info
        if exc_type is not None or exc_value is not None or exc_tb is not None:
            return _exception_context(exc_type, exc_value, exc_tb)
    exc_text = record.exc_text
    if isinstance(exc_text, str) and exc_text:
        return {"type": None, "message": None, "traceback": exc_text}
    return None


def _collision_container(payload: Mapping[str, object]) -> str:
    candidate = "extra"
    index = 1
    while candidate in payload:
        index += 1
        candidate = f"extra_{index}"
    return candidate


def _record_payload(record: logging.LogRecord) -> dict[str, object]:
    """Create a read-only structured payload from a LogRecord."""
    payload: dict[str, object] = {
        "timestamp": _format_timestamp(record.created),
        "level": record.levelname,
        "logger": record.name,
        "message": _record_message(record),
    }
    colliding_fields: dict[str, object] = {}
    for raw_key, raw_value in record.__dict__.items():
        key = raw_key if isinstance(raw_key, str) else _safe_str(raw_key)
        if key in _STANDARD_RECORD_ATTRIBUTES:
            continue
        if key in _CORE_FIELDS:
            colliding_fields[key] = _json_safe(raw_value)
            continue
        payload[key] = _json_safe(raw_value)
    if colliding_fields:
        payload[_collision_container(payload)] = colliding_fields
    exception_payload = _exception_payload(record)
    if exception_payload is not None:
        payload["exception"] = exception_payload
    return payload


def _encode_kv_key(key: str) -> str:
    if _KV_SAFE_KEY.fullmatch(key):
        return key
    return json.dumps(key, ensure_ascii=True)


def _encode_kv_value(value: object) -> str:
    if isinstance(value, str):
        if (
            _KV_SAFE_STRING.fullmatch(value)
            and value not in _KV_RESERVED_STRINGS
            and _KV_NUMERIC_STRING.fullmatch(value) is None
        ):
            return value
        return json.dumps(value, ensure_ascii=True)
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return json.dumps(value, ensure_ascii=True, allow_nan=False)
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    )
    return json.dumps(encoded, ensure_ascii=True)


class _StructuredLogFormatter(logging.Formatter):
    """Base formatter that renders a fresh payload without mutating records."""

    def format(self, record: logging.LogRecord) -> str:
        """Render one record as a structured single-line string."""
        return self._render_payload(_record_payload(record))

    def _render_payload(self, payload: Mapping[str, object]) -> str:
        raise NotImplementedError


class JsonLogFormatter(_StructuredLogFormatter):
    """Render one JSON object per log record with unrenamed extra fields."""

    def _render_payload(self, payload: Mapping[str, object]) -> str:
        return json.dumps(
            payload,
            ensure_ascii=True,
            allow_nan=False,
            separators=(",", ":"),
        )


class KeyValueLogFormatter(_StructuredLogFormatter):
    """Render space-separated ``key=value`` pairs on a single line.

    Safe keys and string values are emitted bare; other keys and string values
    are JSON-quoted and escaped (including newlines and tabs). Structured values
    are double-encoded JSON strings. Exception context is flattened into
    ``exception.type``, ``exception.message`` and ``exception.traceback``
    fields.
    """

    def _render_payload(self, payload: Mapping[str, object]) -> str:
        fields = dict(payload)
        exception = fields.get("exception")
        if isinstance(exception, Mapping):
            del fields["exception"]
            flattened = {
                f"exception.{_safe_str(key)}": value
                for key, value in cast("Mapping[object, object]", exception).items()
            }
            collisions = {key: fields.pop(key) for key in flattened if key in fields}
            if collisions:
                fields[_collision_container(fields)] = collisions
            fields.update(flattened)
        return " ".join(
            f"{_encode_kv_key(key)}={_encode_kv_value(value)}" for key, value in fields.items()
        )


class _StructuredStreamHandler(logging.StreamHandler[TextIO]):
    """Marker subclass for the single handler installed by this module."""


def build_formatter(
    log_format: str = LOG_FORMAT_JSON,
) -> JsonLogFormatter | KeyValueLogFormatter:
    """Build a stateless structured formatter for ``json`` or ``kv`` output."""
    normalized = log_format.strip().lower()
    if normalized == LOG_FORMAT_JSON:
        return JsonLogFormatter()
    if normalized == LOG_FORMAT_KV:
        return KeyValueLogFormatter()
    supported = ", ".join(SUPPORTED_LOG_FORMATS)
    raise ValueError(f"unsupported log format {log_format!r}; expected one of: {supported}")


def resolve_log_level(level: str | int) -> int:
    """Resolve a level name or numeric level, rejecting unknown values."""
    if isinstance(level, bool):
        raise ValueError(f"invalid log level: {level!r}")
    if isinstance(level, int):
        if level < 0:
            raise ValueError(f"invalid log level: {level!r}")
        return level
    if not isinstance(level, str):
        raise ValueError(f"invalid log level: {level!r}")
    normalized = level.strip().upper()
    resolved = logging.getLevelNamesMapping().get(normalized)
    if resolved is None:
        raise ValueError(f"unknown log level: {level!r}")
    return resolved


def configure_logging(
    level: str | int = "INFO",
    *,
    log_format: str = LOG_FORMAT_JSON,
    stream: TextIO | None = None,
    logger_name: str | None = None,
) -> logging.Logger:
    """Explicitly attach one structured handler to the root or named logger.

    ``logger_name=None`` targets the root logger; a named logger is configured
    with propagation disabled to avoid duplicate output through root handlers.
    Only handlers previously installed by this function are replaced, so
    repeated calls do not accumulate handlers. Validation happens before any
    logger state is changed.
    """
    resolved_level = resolve_log_level(level)
    if logger_name is not None and not logger_name.strip():
        raise ValueError("logger_name must be a non-empty string or None")
    formatter = build_formatter(log_format)
    root_logger = logging.getLogger()
    target = root_logger if logger_name is None else logging.getLogger(logger_name)
    for existing in list(target.handlers):
        if isinstance(existing, _StructuredStreamHandler):
            target.removeHandler(existing)
    stream_handler = _StructuredStreamHandler(sys.stderr if stream is None else stream)
    stream_handler.setFormatter(formatter)
    target.setLevel(resolved_level)
    target.disabled = False
    if target is not root_logger:
        target.propagate = False
    target.addHandler(stream_handler)
    return target
