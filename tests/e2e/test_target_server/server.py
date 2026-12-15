"""Deterministic HTTP fixture service for Phase 2 real-tool E2E tests.

Listens on ``TEST_TARGET_HOST:TEST_TARGET_PORT`` (default ``0.0.0.0:8080``) and is
reachable in the Compose test profile as ``http://test-target:8080``. The server is
threaded, quiet, and independent of the application runtime dependencies.

Responses are deterministic for supported and unsupported HTTP methods, and every
response carries explicit ``Content-Type``, ``Content-Length``, and
``Cache-Control: no-store`` headers. ``BaseHTTPRequestHandler`` also emits its standard
``Server`` and ``Date`` headers.

Endpoint contract
-----------------

The paths below respond to GET (HEAD returns the same status and headers without a
body):

* ``GET /health`` -> 200 ``application/json`` body ``{"status": "ok"}\\n``.
* ``GET /`` -> 200 ``text/plain; charset=utf-8`` body ``e2e-marker\\n``. This
  matches the baked nuclei template ``/opt/nuclei-templates/local/e2e-marker.yaml``.
* ``GET /known`` -> 200 ``text/plain; charset=utf-8`` body ``known endpoint\\n``.
* ``GET /redirect`` -> 301 with ``Location: /known`` and body
  ``redirect to /known\\n``.
* ``GET /robots.txt`` -> 200 ``text/plain; charset=utf-8`` body
  ``User-agent: *\\nAllow: /\\n``.
* ``GET /forbidden`` and ``GET /admin`` -> 403 ``text/plain; charset=utf-8`` body
  ``forbidden\\n``.
* ``GET /slow/<id>`` -> 200 ``text/plain; charset=utf-8`` body ``slow <id>\\n``
  after a bounded delay. The default delay is 250 ms. Optional query
  ``delay_ms=<int>`` overrides it, clamped to ``0..5000`` ms; a non-integer value
  returns 400 ``text/plain; charset=utf-8`` body ``invalid delay_ms\\n``.
* ``GET /missing`` and any other non-control path -> 404
  ``text/plain; charset=utf-8`` body ``not found\\n``.
* Any method other than GET/HEAD on a normal path (including PUT, DELETE, OPTIONS,
  PATCH, TRACE, and arbitrary method tokens) -> 405 ``text/plain; charset=utf-8``
  body ``method not allowed\\n`` with ``Allow: GET, HEAD``. These requests are
  observed and counted like other normal-path requests. ``POST /__reset`` is the
  only supported non-GET method.
* Control/health method behavior: ``/__stats`` and ``/health`` accept only
  GET/HEAD; ``/__reset`` accepts only GET/POST. Other methods return 405
  ``method not allowed\\n`` with ``Allow: GET, HEAD`` or ``Allow: GET, POST`` as
  appropriate, and remain subject to the unobserved-path rule below.

Observation and barrier contract
--------------------------------

* ``GET /__stats`` -> 200 ``application/json`` (sorted keys) with exactly:

  .. code-block:: json

      {
        "active_requests": 0,
        "method_counts": {"GET": 1},
        "path_counts": {"/known": 1},
        "status_counts": {"200": 1},
        "total_requests": 1
      }

  ``total_requests``, ``path_counts``, and ``method_counts`` are recorded when a
  request arrives; ``path_counts`` keys are request paths without query strings.
  ``status_counts`` keys are decimal status codes as strings and are recorded when
  a response status is chosen. ``active_requests`` is the number of observed
  requests still executing, including a sleeping ``/slow/<id>`` request. If
  ``/__reset`` occurs while a request is in flight, that stale request's status is
  not added to the cleared counters when it later finishes; its ``active_requests``
  slot still decrements normally, and requests arriving after the reset are counted
  normally.
* ``POST /__reset`` (``GET`` is also accepted) -> 200 ``application/json`` body
  ``{"reset": true}\\n``. It clears ``total_requests``, ``path_counts``,
  ``method_counts``, and ``status_counts`` without changing ``active_requests``.
* The control paths ``/__stats`` and ``/__reset`` and Docker's health probe path
  ``/health`` are excluded from every counter, so polling and healthchecks never
  perturb E2E request barriers.
"""

from __future__ import annotations

import http.server
import json
import os
import signal
import threading
import time
from types import FrameType
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

TEXT_CONTENT_TYPE = "text/plain; charset=utf-8"
JSON_CONTENT_TYPE = "application/json"
DEFAULT_SLOW_DELAY_MS = 250
MAX_SLOW_DELAY_MS = 5000
UNOBSERVED_PATHS = frozenset({"/health", "/__stats", "/__reset"})


def _json_bytes(payload: dict[str, object]) -> bytes:
    return (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")


class TestTargetServer(http.server.ThreadingHTTPServer):
    """Threaded HTTP server with locked request-observation counters."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int]) -> None:
        super().__init__(server_address, TestTargetHandler)
        self._lock = threading.Lock()
        self._generation = 0
        self._active_requests = 0
        self._total_requests = 0
        self._path_counts: dict[str, int] = {}
        self._method_counts: dict[str, int] = {}
        self._status_counts: dict[str, int] = {}

    def begin_request(self, method: str, path: str) -> int:
        with self._lock:
            self._active_requests += 1
            self._total_requests += 1
            self._path_counts[path] = self._path_counts.get(path, 0) + 1
            self._method_counts[method] = self._method_counts.get(method, 0) + 1
            return self._generation

    def record_status(self, status: int, generation: int) -> None:
        key = str(status)
        with self._lock:
            if generation != self._generation:
                return
            self._status_counts[key] = self._status_counts.get(key, 0) + 1

    def end_request(self) -> None:
        with self._lock:
            self._active_requests = max(0, self._active_requests - 1)

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "active_requests": self._active_requests,
                "method_counts": dict(self._method_counts),
                "path_counts": dict(self._path_counts),
                "status_counts": dict(self._status_counts),
                "total_requests": self._total_requests,
            }

    def reset(self) -> None:
        with self._lock:
            self._generation += 1
            self._total_requests = 0
            self._path_counts.clear()
            self._method_counts.clear()
            self._status_counts.clear()

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


class TestTargetHandler(http.server.BaseHTTPRequestHandler):
    """Serve deterministic fixture endpoints and the observation controls."""

    def do_GET(self) -> None:
        self._handle("GET", head_only=False)

    def do_HEAD(self) -> None:
        self._handle("HEAD", head_only=True)

    def do_POST(self) -> None:
        self._handle("POST", head_only=False)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("do_") and len(name) > 3:
            method = name[3:]
            return lambda: self._handle(method, head_only=False)
        raise AttributeError(name)

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def _handle(self, method: str, *, head_only: bool) -> None:
        server = cast(TestTargetServer, self.server)
        parsed = urlsplit(self.path)
        path = parsed.path or "/"
        generation = None if path in UNOBSERVED_PATHS else server.begin_request(method, path)
        try:
            self._dispatch(server, method, path, parsed.query, generation, head_only)
        finally:
            if generation is not None:
                server.end_request()

    def _dispatch(
        self,
        server: TestTargetServer,
        method: str,
        path: str,
        query: str,
        generation: int | None,
        head_only: bool,
    ) -> None:
        if path == "/__reset":
            if method not in {"GET", "POST"}:
                self._respond(
                    405,
                    b"method not allowed\n",
                    head_only=head_only,
                    extra_headers={"Allow": "GET, POST"},
                )
                return
            server.reset()
            self._respond(
                200,
                _json_bytes({"reset": True}),
                JSON_CONTENT_TYPE,
                head_only=head_only,
            )
            return
        if path == "/__stats":
            if method not in {"GET", "HEAD"}:
                self._respond(
                    405,
                    b"method not allowed\n",
                    head_only=head_only,
                    extra_headers={"Allow": "GET, HEAD"},
                )
                return
            self._respond(
                200,
                _json_bytes(server.snapshot()),
                JSON_CONTENT_TYPE,
                head_only=head_only,
            )
            return
        if method not in {"GET", "HEAD"}:
            self._respond(
                405,
                b"method not allowed\n",
                generation=generation,
                head_only=head_only,
                extra_headers={"Allow": "GET, HEAD"},
            )
            return
        if path == "/health":
            self._respond(
                200,
                _json_bytes({"status": "ok"}),
                JSON_CONTENT_TYPE,
                generation=generation,
                head_only=head_only,
            )
        elif path == "/":
            self._respond(200, b"e2e-marker\n", generation=generation, head_only=head_only)
        elif path == "/known":
            self._respond(200, b"known endpoint\n", generation=generation, head_only=head_only)
        elif path == "/redirect":
            self._respond(
                301,
                b"redirect to /known\n",
                generation=generation,
                head_only=head_only,
                extra_headers={"Location": "/known"},
            )
        elif path == "/robots.txt":
            self._respond(
                200,
                b"User-agent: *\nAllow: /\n",
                generation=generation,
                head_only=head_only,
            )
        elif path in {"/forbidden", "/admin"}:
            self._respond(403, b"forbidden\n", generation=generation, head_only=head_only)
        elif path.startswith("/slow/") and len(path) > len("/slow/"):
            self._handle_slow(path[len("/slow/") :], query, generation, head_only)
        else:
            self._respond(404, b"not found\n", generation=generation, head_only=head_only)

    def _handle_slow(
        self,
        slow_id: str,
        query: str,
        generation: int | None,
        head_only: bool,
    ) -> None:
        delay_ms = DEFAULT_SLOW_DELAY_MS
        requested = parse_qs(query, keep_blank_values=True).get("delay_ms")
        if requested is not None:
            try:
                delay_ms = int(requested[0])
            except ValueError:
                self._respond(
                    400,
                    b"invalid delay_ms\n",
                    generation=generation,
                    head_only=head_only,
                )
                return
            delay_ms = max(0, min(MAX_SLOW_DELAY_MS, delay_ms))
        if delay_ms:
            time.sleep(delay_ms / 1000.0)
        self._respond(
            200,
            f"slow {slow_id}\n".encode(),
            generation=generation,
            head_only=head_only,
        )

    def _respond(
        self,
        status: int,
        body: bytes,
        content_type: str = TEXT_CONTENT_TYPE,
        *,
        head_only: bool,
        generation: int | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        if generation is not None:
            cast(TestTargetServer, self.server).record_status(status, generation)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)


def _stop_on_signal(signum: int, frame: FrameType | None) -> None:
    raise KeyboardInterrupt


def main() -> None:
    host = os.environ.get("TEST_TARGET_HOST", "0.0.0.0")
    port = int(os.environ.get("TEST_TARGET_PORT", "8080"))
    signal.signal(signal.SIGTERM, _stop_on_signal)
    signal.signal(signal.SIGINT, _stop_on_signal)
    server = TestTargetServer((host, port))
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
