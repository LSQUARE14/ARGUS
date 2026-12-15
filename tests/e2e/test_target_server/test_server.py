"""Regression checks for the test-target fixture HTTP server."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator

import httpx
import pytest

from .server import TestTargetServer as TargetServer


@pytest.fixture()
def base_url() -> Iterator[str]:
    server = TargetServer(("127.0.0.1", 0))
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_reset_during_inflight_slow_request_does_not_leak_stale_statuses(
    base_url: str,
) -> None:
    with httpx.Client(base_url=base_url, timeout=5.0, follow_redirects=False) as client:
        assert client.post("/__reset").status_code == 200
        response_holder: dict[str, httpx.Response] = {}

        def slow_request() -> None:
            with httpx.Client(
                base_url=base_url,
                timeout=5.0,
                follow_redirects=False,
            ) as slow_client:
                response_holder["response"] = slow_client.get("/slow/inflight?delay_ms=1500")

        thread = threading.Thread(target=slow_request)
        thread.start()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            stats = client.get("/__stats").json()
            if stats["path_counts"].get("/slow/inflight", 0) == 1 and stats["active_requests"] >= 1:
                break
            time.sleep(0.02)
        else:
            pytest.fail("slow request never became observable")

        reset = client.post("/__reset")
        assert reset.status_code == 200 and reset.json() == {"reset": True}
        during = client.get("/__stats").json()
        assert during == {
            "active_requests": 1,
            "method_counts": {},
            "path_counts": {},
            "status_counts": {},
            "total_requests": 0,
        }, during

        thread.join(timeout=5.0)
        assert not thread.is_alive()
        response = response_holder["response"]
        assert response.status_code == 200 and response.content == b"slow inflight\n"
        after_old = client.get("/__stats").json()
        assert after_old == {
            "active_requests": 0,
            "method_counts": {},
            "path_counts": {},
            "status_counts": {},
            "total_requests": 0,
        }, after_old

        assert client.get("/known").status_code == 200
        fresh = client.get("/__stats").json()
        assert fresh == {
            "active_requests": 0,
            "method_counts": {"GET": 1},
            "path_counts": {"/known": 1},
            "status_counts": {"200": 1},
            "total_requests": 1,
        }, fresh


def test_unsupported_methods_route_through_observed_deterministic_405(base_url: str) -> None:
    methods = ["PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "BREW"]
    body = b"method not allowed\n"
    with httpx.Client(base_url=base_url, timeout=5.0, follow_redirects=False) as client:
        assert client.post("/__reset").status_code == 200
        for method in methods:
            response = client.request(method, "/known")
            assert response.status_code == 405, (method, response.status_code)
            assert response.content == body
            assert response.headers["content-type"] == "text/plain; charset=utf-8"
            assert response.headers["content-length"] == str(len(body))
            assert response.headers["cache-control"] == "no-store"
            assert response.headers["allow"] == "GET, HEAD"
        stats = client.get("/__stats").json()
        assert stats == {
            "active_requests": 0,
            "method_counts": dict.fromkeys(methods, 1),
            "path_counts": {"/known": len(methods)},
            "status_counts": {"405": len(methods)},
            "total_requests": len(methods),
        }, stats

        reset_put = client.request("PUT", "/__reset")
        assert reset_put.status_code == 405
        assert reset_put.headers["allow"] == "GET, POST"
        assert reset_put.headers["cache-control"] == "no-store"
        stats_post = client.request("POST", "/__stats")
        assert stats_post.status_code == 405
        assert stats_post.headers["allow"] == "GET, HEAD"
        assert stats_post.headers["cache-control"] == "no-store"
        health_put = client.request("PUT", "/health")
        assert health_put.status_code == 405
        assert health_put.headers["allow"] == "GET, HEAD"
        assert health_put.headers["cache-control"] == "no-store"
        assert client.get("/__stats").json() == stats
