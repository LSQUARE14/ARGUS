"""Write-origin guard for unsafe API writes.

`create_app` installs this ASGI middleware around the application. Every
POST/PATCH/PUT/DELETE request under `/api` is checked; GET/HEAD requests and
every route outside `/api` pass through unchanged. Unsafe writes require one
loopback Host (localhost, 127.0.0.1 or ::1, with an optional valid port) and,
when present, an Origin that exactly matches the request scheme, host and
port plus a Fetch Metadata Sec-Fetch-Site value of same-origin or none.
Forwarded host/proto headers are never consulted. Rejections return HTTP 403
before routing or dependency resolution, so no database session is opened.
"""

from __future__ import annotations

from typing import Final, cast

from starlette._utils import get_route_path
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

_HOST_HEADER: Final = b"host"
_ORIGIN_HEADER: Final = b"origin"
_FETCH_SITE_HEADER: Final = b"sec-fetch-site"
_LOOPBACK_NAMES: Final = frozenset({"localhost", "127.0.0.1"})
_LOOPBACK_SCHEMES: Final = frozenset({"http", "https"})
_ALLOWED_FETCH_SITE_VALUES: Final = frozenset({"same-origin", "none"})
_PORT_CHARS: Final = frozenset("0123456789")


_UNSAFE_METHODS: Final = frozenset({"POST", "PATCH", "PUT", "DELETE"})


def _is_api_write(method: str, path: str) -> bool:
    if method not in _UNSAFE_METHODS:
        return False
    return path == "/api" or path.startswith("/api/")


def _parse_port(raw_port: str) -> int | None:
    if not raw_port or len(raw_port) > 5 or any(char not in _PORT_CHARS for char in raw_port):
        return None
    port = int(raw_port)
    return port if 1 <= port <= 65535 else None


def _parse_loopback_authority(raw: str) -> tuple[str, int | None] | None:
    if not raw or raw != raw.strip():
        return None
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in raw):
        return None
    if any(char in raw for char in "@ /\\?#,"):
        return None
    if raw.startswith("["):
        closing = raw.find("]")
        if closing == -1:
            return None
        host_part = raw[1:closing]
        if host_part.lower() != "::1":
            return None
        remainder = raw[closing + 1 :]
        if not remainder:
            return ("::1", None)
        if not remainder.startswith(":"):
            return None
        port = _parse_port(remainder[1:])
        if port is None:
            return None
        return ("::1", port)
    if "[" in raw or "]" in raw:
        return None
    if raw.count(":") > 1:
        return None
    if ":" in raw:
        host_part, port_part = raw.split(":", 1)
        port = _parse_port(port_part)
        if port is None:
            return None
    else:
        host_part, port = raw, None
    host = host_part.lower()
    if host not in _LOOPBACK_NAMES:
        return None
    return (host, port)


def _parse_loopback_origin(raw: str) -> tuple[str, str, int | None] | None:
    if "://" not in raw:
        return None
    scheme_part, authority = raw.split("://", 1)
    scheme = scheme_part.lower()
    if scheme not in _LOOPBACK_SCHEMES:
        return None
    parsed_authority = _parse_loopback_authority(authority)
    if parsed_authority is None:
        return None
    host, port = parsed_authority
    return (scheme, host, port)


def _effective_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def _header_values(scope: Scope, name: bytes) -> list[str]:
    headers = cast("list[tuple[bytes, bytes]]", scope.get("headers", []))
    return [
        raw_value.decode("latin-1") for raw_name, raw_value in headers if raw_name.lower() == name
    ]


def _write_rejection(scope: Scope) -> str | None:
    host_values = _header_values(scope, _HOST_HEADER)
    if len(host_values) != 1:
        return "Write requests require exactly one loopback Host header"
    request_authority = _parse_loopback_authority(host_values[0])
    if request_authority is None:
        return "Write requests require a loopback Host header"
    request_host, request_port = request_authority

    scheme = scope.get("scheme")
    if not isinstance(scheme, str) or scheme not in _LOOPBACK_SCHEMES:
        return "Write requests require an HTTP loopback request scheme"
    request_port_value = _effective_port(scheme, request_port)

    origin_values = _header_values(scope, _ORIGIN_HEADER)
    if len(origin_values) > 1:
        return "Write requests must not repeat the Origin header"
    if origin_values:
        origin_authority = _parse_loopback_origin(origin_values[0])
        if origin_authority is None:
            return "Write request Origin must be a loopback origin"
        origin_scheme, origin_host, origin_port = origin_authority
        if (
            origin_scheme != scheme
            or origin_host != request_host
            or _effective_port(origin_scheme, origin_port) != request_port_value
        ):
            return "Write request Origin must match the request scheme, host and port"

    fetch_site_values = _header_values(scope, _FETCH_SITE_HEADER)
    if len(fetch_site_values) > 1:
        return "Write requests must not repeat the Sec-Fetch-Site header"
    if fetch_site_values and fetch_site_values[0] not in _ALLOWED_FETCH_SITE_VALUES:
        return "Write request Sec-Fetch-Site must be same-origin"
    return None


class ProjectRecordWriteAccessMiddleware:
    """Fail closed for cross-origin or non-loopback project record writes."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            method = scope.get("method")
            if isinstance(method, str) and _is_api_write(method, get_route_path(scope)):
                rejection = _write_rejection(scope)
                if rejection is not None:
                    response = JSONResponse(
                        {"detail": rejection},
                        status_code=403,
                    )
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)
