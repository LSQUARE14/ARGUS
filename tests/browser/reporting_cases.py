"""Approved real-reporting matrix inventory and real-app browser acceptance cases."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import csv
import importlib
import json
import re
import time
import traceback
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast
from uuid import UUID

from tests.browser import project_record_cases

CASES = (
    ("project-record-create", "Create from an empty list with delayed real POST and readback"),
    ("page-scopes", "All5 real routes,2 populated projects/sibling tasks and empty scope"),
    ("template-inventory", "Real stored preset/custom inventories, keyboard and390px layout"),
    ("filters-pagination", "Combined filters/reset/retained page/global paging/Back/no-JS GET"),
    (
        "projection-races",
        "Old HTML cannot revert newer filter intent/loading/error or accepted SSE",
    ),
    (
        "theme-charts",
        "Both themes,3 scopes,URL/cache versions,loading/error/retry and data revisions",
    ),
    ("exports", "Task/project JSON+CSV,empty project,disabled active children,409 revalidation"),
    (
        "live-snapshot",
        "Complete real SSE snapshot; reconnect lower cursor/filter page retain+clamp",
    ),
    ("live-deltas", "Task-only ordered updates,same-ID replacement,escaping,latest eligibility"),
    (
        "live-fallback",
        "Disconnect polls; only valid snapshot stops; late polls/analytics discarded",
    ),
    (
        "cache-recovery",
        "Terminal restart without events regenerates cache; pending/error stays honest",
    ),
    ("warm-theme-races", "Obsolete warm abort,new theme progresses,late completion harmless"),
    ("navigation", "Streams/timers close,queued callbacks ignored,persisted-page restart"),
    ("observability", "Both-theme screenshots,no unexpected console/JS/chart request errors"),
    ("project-record-edit", "Delayed PATCH, omission, clearing, lossless targets, both themes"),
    ("project-record-errors", "Real 422, stale 404 and origin 403 preserve draft and stored rows"),
)

PROJECT_A = "00000000-0000-0000-0000-000000000065"
PROJECT_B = "00000000-0000-0000-0000-000000000066"
PROJECT_EMPTY = "00000000-0000-0000-0000-000000000067"
TASK_A = "00000000-0000-0000-0000-0000000000c9"
TASK_SIBLING = "00000000-0000-0000-0000-0000000000ca"
TASK_B = "00000000-0000-0000-0000-0000000000cb"
CHART_NAMES = (
    "port_distribution",
    "severity_breakdown",
    "discoveries_by_tool",
    "discovery_timeline",
)

FAKE_SOURCE = """(() => {
  window.__matrixSources = [];
  window.EventSource = class {
    constructor(url) {
      this.url = url; this.closed = false; this.readyState = 0; this.handlers = {};
      window.__matrixSources.push(this);
    }
    addEventListener(name, handler) { (this.handlers[name] ||= []).push(handler); }
    close() { this.closed = true; this.readyState = 2; }
    emit(name, json) {
      for (const handler of this.handlers[name] || []) {
        handler({ data: typeof json === "string" ? json : JSON.stringify(json) });
      }
    }
  };
})();"""


def _canonical(identity: int) -> str:
    return str(UUID(int=identity))


def _url(base: str, path: str) -> str:
    return base.rstrip("/") + path


def _query(path: str, params: dict[str, object]) -> str:
    clean = {key: str(value) for key, value in params.items() if value is not None}
    separator = "&" if "?" in path else "?"
    return path + separator + urllib.parse.urlencode(clean)


def _parse_query(url: str) -> dict[str, str]:
    parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items()}


def _relative_url(url: str, base: str) -> str:
    parts = urllib.parse.urlsplit(url)
    base_parts = urllib.parse.urlsplit(base)
    if (parts.scheme, parts.netloc) == (base_parts.scheme, base_parts.netloc):
        query = "?" + parts.query if parts.query else ""
        return parts.path + query
    return url


def _is_chart_url(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path
    return "/charts/" in path or path.endswith("/charts")


class Diagnostics:
    """Collect browser console, JS, HTTP and chart-request diagnostics."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.console: list[dict[str, Any]] = []
        self.pageerrors: list[dict[str, Any]] = []
        self.requestfailed: list[dict[str, Any]] = []
        self.responses: list[dict[str, Any]] = []
        self.expected_http: list[dict[str, Any]] = []
        self.expected_console: list[dict[str, Any]] = []
        self.expected_requestfailed: list[dict[str, Any]] = []
        self.suspended = False

    def clean_url(self, url: str) -> str:
        if url.startswith("blob:") or url.startswith("data:"):
            return url.split(":", 1)[0] + ":<local>"
        parts = urllib.parse.urlsplit(url)
        if not parts.scheme:
            return url
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin == self.base_url:
            query = "?" + parts.query if parts.query else ""
            return parts.path + query
        return "<external-origin>" + parts.path

    def expect_http(self, case: str, url_substring: str, status: int, reason: str) -> None:
        self.expected_http.append(
            {"case": case, "url_substring": url_substring, "status": status, "reason": reason}
        )

    def expect_console(self, case: str, url_substring: str, text: str, reason: str) -> None:
        self.expected_console.append(
            {"case": case, "url_substring": url_substring, "text": text, "reason": reason}
        )

    def expect_requestfailed(self, case: str, url_substring: str, reason: str) -> None:
        self.expected_requestfailed.append(
            {"case": case, "url_substring": url_substring, "reason": reason}
        )

    def attach(self, page: Any, case: str) -> None:
        page.on("pageerror", lambda error: self._pageerror(case, page, error))
        page.on("console", lambda message: self._console(case, page, message))
        page.on("requestfailed", lambda request: self._requestfailed(case, request))
        page.on("response", lambda response: self._response(case, response))

    def _pageerror(self, case: str, page: Any, error: Any) -> None:
        if self.suspended:
            return
        self.pageerrors.append(
            {"case": case, "message": str(error), "page": self.clean_url(page.url)}
        )

    def _console(self, case: str, page: Any, message: Any) -> None:
        if self.suspended or message.type != "error":
            return
        location = message.location or {}
        raw_url = location.get("url") or page.url
        self.console.append(
            {
                "case": case,
                "text": message.text,
                "raw_url": raw_url,
                "url": self.clean_url(raw_url),
            }
        )

    def _requestfailed(self, case: str, request: Any) -> None:
        if self.suspended:
            return
        raw_url = request.url
        self.requestfailed.append(
            {
                "case": case,
                "raw_url": raw_url,
                "url": self.clean_url(raw_url),
                "resource_type": request.resource_type,
                "failure": request.failure or "",
            }
        )

    def _response(self, case: str, response: Any) -> None:
        if self.suspended or response.status < 400:
            return
        raw_url = response.url
        self.responses.append(
            {
                "case": case,
                "raw_url": raw_url,
                "url": self.clean_url(raw_url),
                "status": response.status,
                "resource_type": response.request.resource_type,
            }
        )

    def _matches_url(self, raw_url: str, clean_url: str, substring: str) -> bool:
        return substring in raw_url or substring in clean_url

    def _expected_http_match(
        self, case: str, raw_url: str, clean_url: str, status: int | None
    ) -> dict[str, Any] | None:
        for entry in self.expected_http:
            if entry["case"] != case:
                continue
            if status is not None and entry["status"] != status:
                continue
            if self._matches_url(raw_url, clean_url, entry["url_substring"]):
                return entry
        return None

    def classify(self) -> dict[str, Any]:
        expected_console: list[dict[str, Any]] = []
        unexpected_console: list[dict[str, Any]] = []
        for entry in self.console:
            sanitized = {key: value for key, value in entry.items() if key != "raw_url"}
            match = None
            for exp in self.expected_console:
                if (
                    exp["case"] == entry["case"]
                    and self._matches_url(entry["raw_url"], entry["url"], exp["url_substring"])
                    and exp["text"] in entry["text"]
                ):
                    match = exp
                    break
            if match is None:
                found = re.search(r"status of (\d+)", entry["text"])
                status = int(found.group(1)) if found else None
                match = self._expected_http_match(
                    entry["case"], entry["raw_url"], entry["url"], status
                )
            if match is not None:
                sanitized.update({"expected": True, "reason": match["reason"]})
                expected_console.append(sanitized)
            else:
                sanitized["expected"] = False
                unexpected_console.append(sanitized)
        pageerrors = [dict(entry) for entry in self.pageerrors]
        expected_requestfailed: list[dict[str, Any]] = []
        unexpected_requestfailed: list[dict[str, Any]] = []
        expected_chart_failures: list[dict[str, Any]] = []
        unexpected_chart_failures: list[dict[str, Any]] = []
        for entry in self.requestfailed:
            sanitized = {key: value for key, value in entry.items() if key != "raw_url"}
            match = None
            for exp in self.expected_requestfailed:
                if exp["case"] == entry["case"] and self._matches_url(
                    entry["raw_url"], entry["url"], exp["url_substring"]
                ):
                    match = exp
                    break
            if (
                match is None
                and "/partials/tasks/" in entry["url"]
                and entry["url"].endswith("/stream")
            ):
                failure = str(entry["failure"]).upper()
                if "ABORTED" in failure or "CANCELLED" in failure or "NS_BINDING" in failure:
                    match = {"reason": "SSE stream closed by page navigation or teardown"}
            if _is_chart_url(entry["raw_url"]):
                if match is not None:
                    sanitized.update({"expected": True, "reason": match["reason"]})
                    expected_chart_failures.append(sanitized)
                else:
                    sanitized["expected"] = False
                    unexpected_chart_failures.append(sanitized)
            elif match is not None:
                sanitized.update({"expected": True, "reason": match["reason"]})
                expected_requestfailed.append(sanitized)
            else:
                sanitized["expected"] = False
                unexpected_requestfailed.append(sanitized)
        expected_responses: list[dict[str, Any]] = []
        unexpected_responses: list[dict[str, Any]] = []
        for entry in self.responses:
            sanitized = {key: value for key, value in entry.items() if key != "raw_url"}
            match = self._expected_http_match(
                entry["case"], entry["raw_url"], entry["url"], entry["status"]
            )
            chart_related = _is_chart_url(entry["raw_url"])
            if match is not None:
                sanitized.update({"expected": True, "reason": match["reason"]})
                if chart_related:
                    expected_chart_failures.append(sanitized)
                expected_responses.append(sanitized)
            elif chart_related:
                sanitized["expected"] = False
                unexpected_chart_failures.append(sanitized)
            else:
                sanitized["expected"] = False
                unexpected_responses.append(sanitized)
        return {
            "expected_console": expected_console,
            "unexpected_console": unexpected_console,
            "pageerrors": pageerrors,
            "expected_requestfailed": expected_requestfailed,
            "unexpected_requestfailed": unexpected_requestfailed,
            "expected_chart_failures": expected_chart_failures,
            "unexpected_chart_failures": unexpected_chart_failures,
            "expected_responses": expected_responses,
            "unexpected_responses": unexpected_responses,
        }


class HeldRequests:
    """Fetch real responses, hold them, then release them on explicit barriers."""

    def __init__(self) -> None:
        self.items: list[tuple[Any, Any, bytes]] = []
        self.released: set[int] = set()
        self.arrived = asyncio.Condition()

    async def hold(self, route: Any) -> None:
        response = await route.fetch()
        body = await response.body()
        await self._store(route, response, body)

    async def _store(self, route: Any, response: Any, body: bytes) -> None:
        async with self.arrived:
            self.items.append((route, response, body))
            self.arrived.notify_all()

    async def wait(self, count: int, seconds: float = 20) -> None:
        async with self.arrived:
            await asyncio.wait_for(self.arrived.wait_for(lambda: len(self.items) >= count), seconds)

    async def release(self, index: int, body: bytes | str | None = None) -> None:
        route, response, original = self.items[index]
        self.released.add(index)
        await route.fulfill(response=response, body=original if body is None else body)

    async def release_pending(self) -> None:
        for index, (route, response, original) in enumerate(self.items):
            if index in self.released:
                continue
            self.released.add(index)
            with contextlib.suppress(Exception):
                await route.fulfill(response=response, body=original)


@dataclass
class Matrix:
    base_url: str
    evidence: Path
    fixtures: dict[str, Any]
    chart_dir: Path
    browser: Any
    diagnostics: Diagnostics
    snapshot: dict[str, Any]
    fixture_action: Callable[..., dict[str, Any]]
    case_checks: dict[str, list[str]] = field(default_factory=dict)

    @property
    def origin(self) -> str:
        return self.base_url.rstrip("/")

    def url(self, path: str) -> str:
        return _url(self.base_url, path)

    async def new_context(self, **options: Any) -> Any:
        return await self.browser.new_context(**options)

    async def close_context(self, context: Any) -> None:
        for page in context.pages:
            with contextlib.suppress(Exception):
                await page.wait_for_function(
                    """() => {
                      const api = window.ArgusTaskLive;
                      if (!api || !api.controller) return true;
                      const state = api.controller.inspect();
                      return state.stopped || (
                        !state.awaiting_snapshot && !state.fallback &&
                        !state.recovering_charts && !state.timers.reconcile &&
                        !state.timers.recovery && !state.timers.poll &&
                        !state.timers.reconnect && !state.timers.watchdog
                      );
                    }""",
                    timeout=1000,
                )
        self.diagnostics.suspended = True
        try:
            await context.close()
            # Let any teardown-cancelled in-flight requests report while still suspended.
            await asyncio.sleep(0.3)
        finally:
            self.diagnostics.suspended = False

    def attach(self, page: Any, case: str) -> Any:
        self.diagnostics.attach(page, case)
        return page


class WarmRaceState:
    """Per-direction controlled transport state for warm theme races."""

    def __init__(
        self,
        initial: str,
        current: str,
        partial_bodies: dict[str, str],
        clean_url: Any,
    ) -> None:
        self.initial = initial
        self.current = current
        self.partial_bodies = partial_bodies
        self.clean_url = clean_url
        self.stale_partials = {"enabled": True}
        self.held: dict[str, Any] = {"old": None, "new": None}
        self.old_arrived = asyncio.Event()
        self.new_arrived = asyncio.Event()
        self.aborted = asyncio.Event()
        self.release_old = asyncio.Event()
        self.old_closed = asyncio.Event()
        self.warm_requests: list[str] = []

    async def serve_stale(self, route: Any) -> None:
        if not self.stale_partials["enabled"]:
            await route.continue_()
            return
        theme = _parse_query(route.request.url).get("theme", "dark")
        await route.fulfill(
            status=200,
            content_type="text/html; charset=utf-8",
            body=self.partial_bodies[theme],
        )

    def mark_aborted(self, request: Any) -> None:
        old_route = self.held["old"]
        if old_route is not None and request.url == old_route.request.url:
            self.aborted.set()

    async def hold_charts(self, route: Any) -> None:
        request = route.request
        url = request.url
        if request.resource_type == "fetch" and "/charts/" in url:
            self.warm_requests.append(self.clean_url(url))
            if f"theme={self.initial}" in url and "v=" not in url and self.held["old"] is None:
                self.held["old"] = route
                self.old_arrived.set()
                await self.release_old.wait()
                with contextlib.suppress(Exception):
                    await route.abort()
                self.old_closed.set()
                return
            if f"theme={self.current}" in url and "v=" not in url and self.held["new"] is None:
                self.held["new"] = route
                self.new_arrived.set()
                return
        await route.continue_()


def _conflict_handler() -> tuple[dict[str, int], Any]:
    calls = {"count": 0}

    async def handle(route: Any) -> None:
        calls["count"] += 1
        if calls["count"] == 1:
            await route.fulfill(
                status=409,
                content_type="application/json",
                body='{"detail":"forced eligibility revalidation"}',
            )
        else:
            await route.continue_()

    return calls, handle


def _response_recorder(
    clean_url: Any, scope: str, scope_id: str, observed: list[dict[str, Any]]
) -> Any:
    def record(response: Any) -> None:
        if scope == "task":
            match = f"/partials/tasks/{scope_id}/status" in response.url
        else:
            match = response.url.rstrip("/").endswith(f"/projects/{scope_id}")
        if match:
            observed.append({"url": clean_url(response.url), "status": response.status})

    return record


def _prepare_evidence_layout(evidence: Path) -> None:
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "cases").mkdir(parents=True, exist_ok=True)


def _observability_screenshot_names(evidence: Path) -> list[str]:
    return sorted(
        path.name
        for pattern in ("observability-*.png", "project-record-*.png")
        for path in evidence.glob(pattern)
    )


def _contract_observations(evidence: Path) -> dict[str, Any]:
    observations: dict[str, Any] = {}
    clamp_file = evidence / "live-snapshot-clamp.json"
    if clamp_file.is_file():
        observations["clamp_after_shrink"] = json.loads(clamp_file.read_text())
    return observations


def _pw() -> Any:
    return importlib.import_module("playwright.async_api")


async def _wait_js(page: Any, expression: str, arg: Any = None, seconds: float = 20) -> None:
    await page.wait_for_function(expression, arg=arg, timeout=seconds * 1000)


async def _text(page: Any, selector: str) -> str:
    return str(await page.locator(selector).inner_text()).strip()


async def _finding_ids(page: Any, container: str = "#findings") -> list[str]:
    values = await page.locator(f"{container} [data-finding-id]").evaluate_all(
        "els => els.map(el => el.dataset.findingId)"
    )
    return cast(list[str], values)


async def _wait_findings_settled(
    page: Any,
    container: str = "#findings",
    page_number: int | None = None,
    seconds: float = 20,
) -> None:
    await page.wait_for_function(
        """([selector, expected]) => {
          const node = document.querySelector(selector);
          if (!node) return false;
          if (node.hasAttribute('aria-busy')) return false;
          const message = document.querySelector('[data-findings-message]');
          if (message && !message.hidden) return false;
          if (expected !== null && Number(node.dataset.page) !== expected) return false;
          return true;
        }""",
        arg=[f"{container} [data-findings-projection]", page_number],
        timeout=seconds * 1000,
    )


async def _submit_query(page: Any, query: str | None = None, **fields: str) -> None:
    await page.locator(".findings-filters").evaluate(
        """(form, [queryText, fields]) => {
          if (queryText !== null) form.elements.q.value = queryText;
          for (const [name, value] of Object.entries(fields)) {
            form.elements.namedItem(name).value = value;
          }
          form.requestSubmit();
        }""",
        [query, fields],
    )


async def _wait_live(page: Any, cursor: int | None = None, seconds: float = 20) -> None:
    await page.wait_for_function(
        """(expected) => {
          const api = window.ArgusTaskLive;
          if (!api || !api.controller) return false;
          const state = api.controller.inspect();
          if (state.awaiting_snapshot) return false;
          if (expected !== null && state.cursor !== expected) return false;
          return state.cursor !== null;
        }""",
        arg=cursor,
        timeout=seconds * 1000,
    )


async def _wait_reconcile_idle(page: Any, seconds: float = 20) -> None:
    await page.wait_for_function(
        """() => {
          const api = window.ArgusTaskLive;
          if (!api || !api.controller) return false;
          const state = api.controller.inspect();
          return !state.awaiting_snapshot && !state.timers.reconcile && !state.fallback;
        }""",
        timeout=seconds * 1000,
    )


async def _source_count(page: Any, count: int, seconds: float = 10) -> None:
    await _wait_js(page, "count => window.__matrixSources.length >= count", count, seconds=seconds)


async def _emit(page: Any, event: str, payload: dict[str, Any], index: int = -1) -> None:
    await page.evaluate(
        """([name, data, index]) => {
          const sources = window.__matrixSources;
          const source = index < 0 ? sources.at(index) : sources[index];
          source.emit(name, data);
        }""",
        [event, json.dumps(payload), index],
    )


async def _emit_raw(page: Any, event: str, payload_json: str) -> None:
    await page.evaluate(
        """([name, data]) => {
          const sources = window.__matrixSources;
          sources[sources.length - 1].emit(name, data);
        }""",
        [event, payload_json],
    )


async def _fake_context(matrix: Matrix, case: str, **options: Any) -> tuple[Any, Any]:
    context = await matrix.new_context(**options)
    await context.add_init_script(FAKE_SOURCE)
    page = await context.new_page()
    matrix.attach(page, case)
    return context, page


async def _chart_info(page: Any) -> dict[str, Any]:
    values = await page.locator(".chart-section").evaluate(
        """section => ({
          scope: section.dataset.chartScope,
          theme: section.dataset.chartTheme,
          current: section.dataset.currentDataRevision,
          artifact: section.dataset.artifactInputRevision,
          pending: section.dataset.chartsPending,
          busy: section.getAttribute('aria-busy'),
          message: document.querySelector('[data-chart-message]')?.textContent || '',
          messageHidden: document.querySelector('[data-chart-message]')?.hidden ?? true,
          images: [...section.querySelectorAll('.chart-card img')].map(image => ({
            src: image.getAttribute('src'),
            state: image.closest('figure')?.dataset.imageState || '',
            ok: image.complete && image.naturalWidth > 0
          }))
        })"""
    )
    return cast(dict[str, Any], values)


async def _scroll_charts(page: Any) -> None:
    with contextlib.suppress(Exception):
        await page.evaluate(
            """() => {
              for (const card of document.querySelectorAll('.chart-section .chart-card')) {
                card.scrollIntoView({block: 'center'});
              }
            }"""
        )


async def _wait_charts_ready(
    page: Any,
    theme: str,
    seconds: float = 25,
    expected_scope: str | None = None,
) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    last_error: Exception | None = None
    while loop.time() < deadline:
        await _scroll_charts(page)
        try:
            await page.wait_for_function(
                """([theme, scope]) => {
                  const section = document.querySelector('.chart-section');
                  if (!section) return false;
                  if (section.dataset.chartTheme !== theme) return false;
                  if (section.dataset.chartsPending === 'true') return false;
                  if (section.getAttribute('aria-busy') === 'true') return false;
                  if (scope && section.dataset.chartScope !== scope) return false;
                  const images = [...section.querySelectorAll('.chart-card img')];
                  if (images.length !== 4) return false;
                  return images.every(image => {
                    const figure = image.closest('figure');
                    return image.complete && image.naturalWidth > 0 && figure &&
                      figure.dataset.imageState === 'ready';
                  });
                }""",
                arg=[theme, expected_scope],
                timeout=min(1500, max(100, int((deadline - loop.time()) * 1000))),
            )
            return await _chart_info(page)
        except Exception as error:
            last_error = error
            await asyncio.sleep(0.1)
    if last_error is not None:
        raise last_error
    raise TimeoutError("Charts did not become ready")


async def _verify_chart_assets(
    context: Any,
    base: str,
    chart_dir: Path,
    scope_theme_dir: Path,
    expected_theme: str,
    expected_scope: str,
) -> dict[str, Any]:
    page = context.pages[0] if context.pages else None
    if page is None:
        raise AssertionError("No page for chart verification")
    info = await _chart_info(page)
    assert info["scope"] == expected_scope, info
    assert info["theme"] == expected_theme, info
    assert info["pending"] == "false", info
    assert info["artifact"] == info["current"], info
    images = info["images"]
    assert len(images) == 4, images
    seen: set[str] = set()
    versions: list[str] = []
    for image in images:
        src = image["src"]
        assert isinstance(src, str), images
        parts = urllib.parse.urlsplit(src)
        filename = parts.path.rsplit("/", 1)[-1]
        assert filename.endswith(".png"), src
        chart_name = filename[:-4]
        assert chart_name in CHART_NAMES, src
        seen.add(chart_name)
        query = urllib.parse.parse_qs(parts.query)
        assert query.get("theme") == [expected_theme], src
        version = (query.get("v") or [""])[0]
        assert version.isdigit(), src
        disk_path = scope_theme_dir / filename
        assert disk_path.is_file(), disk_path
        assert str(disk_path.stat().st_mtime_ns) == version, (disk_path, version)
        content = disk_path.read_bytes()
        assert content.startswith(b"\x89PNG\r\n\x1a\n"), disk_path
        manifest_scope = expected_scope.split(":", 1)[0]
        if manifest_scope == "global":
            prefix = "/api/dashboard/charts/"
        else:
            scope_id = expected_scope.split(":", 1)[1]
            prefix = f"/api/{manifest_scope}s/{scope_id}/charts/"
        assert parts.path.startswith(prefix), src
        response = await context.request.get(_url(base, src))
        assert response.status == 200, src
        assert response.headers.get("content-type", "").startswith("image/png"), src
        assert response.headers.get("cache-control") == "no-store", src
        body = await response.body()
        assert body.startswith(b"\x89PNG\r\n\x1a\n"), src
        assert str(content) == str(body)
        versions.append(version)
    assert seen == set(CHART_NAMES), seen
    return {"info": info, "versions": versions, "scope_dir": str(scope_theme_dir)}


async def _capture_snapshot(base_url: str, task_id: str, seconds: float = 30) -> dict[str, Any]:
    """Connect raw HTTP to the real SSE route and read its complete first frame."""
    parsed = urllib.parse.urlsplit(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = f"/partials/tasks/{task_id}/stream"
    reader, writer = await asyncio.open_connection(host, port)
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        "Accept: text/event-stream\r\nConnection: close\r\n\r\n"
    )
    writer.write(request.encode())
    await writer.drain()
    buffer = b""
    deadline = time.monotonic() + seconds

    def decode_chunked(raw: bytes) -> bytes:
        decoded = b""
        position = 0
        while True:
            line_end = raw.find(b"\r\n", position)
            if line_end < 0:
                return decoded
            size_text = raw[position:line_end].split(b";", 1)[0]
            try:
                size = int(size_text, 16)
            except ValueError:
                return decoded
            start = line_end + 2
            if len(raw) < start + size + 2:
                return decoded
            decoded += raw[start : start + size]
            position = start + size + 2
            if b"\n\n" in decoded:
                return decoded

    try:
        header_end = -1
        while header_end < 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Real SSE snapshot timed out before headers")
            chunk = await asyncio.wait_for(reader.read(65536), remaining)
            if not chunk:
                raise RuntimeError("Real SSE stream closed before headers")
            buffer += chunk
            header_end = buffer.find(b"\r\n\r\n")
        head = buffer[:header_end].decode("latin1")
        body = buffer[header_end + 4 :]
        lines = head.split("\r\n")
        status = int(lines[0].split()[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        if status != 200:
            raise RuntimeError(f"Real SSE route returned HTTP {status}")
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        decoded = decode_chunked(body) if chunked else body
        while b"\n\n" not in decoded:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Real SSE snapshot timed out before first frame")
            chunk = await asyncio.wait_for(reader.read(65536), remaining)
            if not chunk:
                raise RuntimeError("Real SSE stream closed before first frame")
            body += chunk
            decoded = decode_chunked(body) if chunked else body
        frame = decoded.split(b"\n\n", 1)[0].decode("utf-8")
        event_name = ""
        data_lines: list[str] = []
        for line in frame.splitlines():
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].lstrip())
        payload = json.loads("\n".join(data_lines))
        return {"status": status, "headers": headers, "event": event_name, "payload": payload}
    finally:
        writer.close()
        with contextlib.suppress(TimeoutError, ConnectionError, OSError):
            await asyncio.wait_for(writer.wait_closed(), 2)


async def _page_errors_clean(diagnostics: Diagnostics, case: str) -> None:
    classification = diagnostics.classify()
    assert classification["pageerrors"] == [], classification["pageerrors"]
    assert classification["unexpected_console"] == [], classification["unexpected_console"]


def _base_ids(fixtures: dict[str, Any]) -> list[str]:
    return list(fixtures["base_finding_ids"])


def _expected_ids(url: str, fixtures: dict[str, Any]) -> list[str]:
    query = _parse_query(url)
    page = int(query.get("page", "1"))
    page_size = int(query.get("page_size", "50"))
    task_id = urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1]
    if task_id in fixtures["finding_order_by_task"]:
        order = fixtures["finding_order_by_task"][task_id]
    else:
        order = fixtures["finding_order_global"]
    start = (page - 1) * page_size
    return list(order[start : start + page_size])


async def _case_page_scopes(m: Matrix) -> list[str]:
    checks: list[str] = []
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        page = await context.new_page()
        m.attach(page, "page-scopes")
        base = m.origin
        project_counts = m.fixtures["project_finding_counts"]
        task_counts = m.fixtures["task_finding_counts"]
        total = int(m.fixtures["findings"])
        assert total == sum(project_counts.values()), (total, project_counts)

        await page.goto(base + "/")
        await page.wait_for_load_state("load")
        assert await _text(page, '[data-metric="projects"]') == "3"
        assert await _text(page, '[data-metric="active-tasks"]') == "1"
        assert await _text(page, '[data-metric="total-findings"]') == str(total)
        assert await _text(page, '[data-metric="unique-findings"]') == str(total)
        severity_total = await page.locator(".severity-summary .card-heading > span").inner_text()
        assert severity_total.strip() == f"{total} findings", severity_total
        assert (
            await page.locator(".primary-nav [aria-current='page']").inner_text()
        ).strip() == "Overview"
        assert await page.get_by_role("link", name="Sibling A", exact=True).count() == 1
        assert (
            await page.get_by_role("link", name="Sibling A", exact=True).get_attribute("href")
            == f"/tasks/{TASK_SIBLING}"
        )
        global_first_page = _expected_ids(base + "/", m.fixtures)[:50]
        assert await _finding_ids(page, "#findings") == global_first_page
        assert len(global_first_page) == 50
        first_id = _canonical(401)
        row = page.locator(f'#findings [data-finding-id="{first_id}"]')
        assert await row.locator(f'a[href="/tasks/{TASK_A}"]').count() == 1
        assert await row.locator(f'a[href="/projects/{PROJECT_A}"]').count() == 1
        next_href = await page.locator("#findings .pagination a[rel='next']").get_attribute("href")
        assert next_href is not None and _relative_url(next_href, base) == "/?page=2"
        checks.append(
            "global dashboard shows scoped totals/active task and real paged finding scope links"
        )

        await page.goto(base + "/projects")
        await page.wait_for_load_state("load")
        cards = await page.locator(".project-card").evaluate_all(
            """els => els.map(el => ({
              id: el.dataset.projectId,
              name: el.querySelector('h2')?.innerText.trim(),
              tasks: el.querySelector('[data-project-tasks]')?.textContent,
              findings: el.querySelector('[data-project-findings]')?.textContent,
              href: el.querySelector('h2 a')?.getAttribute('href')
            }))"""
        )
        expected_cards = [
            {
                "id": PROJECT_EMPTY,
                "name": "Empty project",
                "tasks": "0",
                "findings": "0",
                "href": f"/projects/{PROJECT_EMPTY}",
            },
            {
                "id": PROJECT_A,
                "name": "Project Alpha",
                "tasks": "2",
                "findings": str(project_counts[PROJECT_A]),
                "href": f"/projects/{PROJECT_A}",
            },
            {
                "id": PROJECT_B,
                "name": "Project Beta",
                "tasks": "1",
                "findings": str(project_counts[PROJECT_B]),
                "href": f"/projects/{PROJECT_B}",
            },
        ]
        assert cards == expected_cards, cards
        assert (
            await page.locator(".primary-nav [aria-current='page']").inner_text()
        ).strip() == "Projects"
        await page.get_by_role("link", name="Project Alpha", exact=True).click()
        await page.wait_for_load_state("load")
        assert page.url == base + f"/projects/{PROJECT_A}"
        assert (await page.locator("h1").inner_text()).strip() == "Project Alpha"
        assert await _text(page, '[data-metric="total-findings"]') == str(project_counts[PROJECT_A])
        assert await _text(page, '[data-metric="project-tasks"]') == "2"
        task_links = await page.locator(
            "section[aria-labelledby='tasks-heading'] a[href^='/tasks/']"
        ).evaluate_all("els => els.map(el => el.getAttribute('href'))")
        assert set(task_links) == {f"/tasks/{TASK_A}", f"/tasks/{TASK_SIBLING}"}, task_links
        assert await page.locator(f'a[href="/tasks/{TASK_B}"]').count() == 0
        assert await page.locator(".breadcrumbs a").first.get_attribute("href") == "/projects"
        assert await page.locator(".report-downloads").get_attribute("data-can-export") == "false"
        assert await page.locator(".report-downloads a[href]").count() == 0
        assert await page.locator('.report-downloads [aria-disabled="true"]').count() == 2
        assert (
            await page.locator(".chart-section").get_attribute("data-chart-scope")
            == f"project:{PROJECT_A}"
        )
        checks.append(
            "project catalog order/counts and Project Alpha isolated sibling tasks/"
            "ineligible exports"
        )

        await page.goto(base + f"/projects/{PROJECT_B}")
        await page.wait_for_load_state("load")
        assert (await page.locator("h1").inner_text()).strip() == "Project Beta"
        assert await _text(page, '[data-metric="total-findings"]') == str(project_counts[PROJECT_B])
        assert await page.locator(f'a[href="/tasks/{TASK_B}"]').count() == 1
        assert await page.locator(f'a[href="/tasks/{TASK_A}"]').count() == 0
        assert await page.locator(".report-downloads").get_attribute("data-can-export") == "true"
        export_links = await page.locator(".report-downloads a").evaluate_all(
            "els => els.map(el => el.getAttribute('href'))"
        )
        assert export_links == [
            f"/api/projects/{PROJECT_B}/export?format=json",
            f"/api/projects/{PROJECT_B}/export?format=csv",
        ], export_links
        checks.append("Project Beta remains isolated and exposes its own eligible exports")

        await page.goto(base + f"/projects/{PROJECT_EMPTY}")
        await page.wait_for_load_state("load")
        assert (await page.locator("h1").inner_text()).strip() == "Empty project"
        assert await _text(page, '[data-metric="total-findings"]') == "0"
        assert await page.get_by_role("heading", name="No saved tasks", exact=True).is_visible()
        assert await page.locator("section[aria-labelledby='tasks-heading'] tbody tr").count() == 0
        assert await page.locator(".report-downloads").get_attribute("data-can-export") == "true"
        assert await page.locator(".report-downloads a[href]").count() == 2
        checks.append("empty project renders useful empty state and eligible empty export links")

        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert (await page.locator("h1").inner_text()).strip() == "Task A"
        assert await _text(page, '[data-metric="total-findings"]') == str(task_counts[TASK_A])
        assert await _text(page, '[data-metric="tool-steps"]') == "4"
        assert await page.locator("#task-report").get_attribute("data-task-id") == TASK_A
        assert await page.locator("#task-report").get_attribute("data-project-id") == PROJECT_A
        assert await page.locator(f'.breadcrumbs a[href="/projects/{PROJECT_A}"]').count() == 1
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        task_export = await page.locator(".report-downloads a").evaluate_all(
            "els => els.map(el => el.getAttribute('href'))"
        )
        assert task_export == [
            f"/api/tasks/{TASK_A}/export?format=json",
            f"/api/tasks/{TASK_A}/export?format=csv",
        ], task_export
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(403)}"]').count() == 0
        )
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(404)}"]').count() == 0
        )
        assert await page.locator("#task-findings [data-finding-id]").count() == 50
        assert await page.locator("#task-status .step-list li").count() == 4
        checks.append(
            "Task A page isolates its 4 stored steps and 52 findings from sibling/project rows"
        )

        await page.goto(base + f"/tasks/{TASK_SIBLING}")
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert (await page.locator("h1").inner_text()).strip() == "Sibling A"
        assert await _text(page, '[data-metric="total-findings"]') == str(task_counts[TASK_SIBLING])
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(403)}"]').count() == 1
        )
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(401)}"]').count() == 0
        )
        assert await page.locator("#task-status").get_attribute("data-status") == "Running"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "false"
        assert await page.locator(".report-downloads a[href]").count() == 0
        assert await page.locator('.report-downloads [aria-disabled="true"]').count() == 2
        assert (
            await page.locator("#task-status .step-list .badge").all_inner_texts()
            == ["Running"] * 4
        )
        checks.append("Sibling A stays Running with its single finding and disabled exports")

        await page.goto(base + f"/tasks/{TASK_B}")
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert (await page.locator("h1").inner_text()).strip() == "Task B"
        assert await _text(page, '[data-metric="total-findings"]') == str(task_counts[TASK_B])
        assert await page.locator(f'.breadcrumbs a[href="/projects/{PROJECT_B}"]').count() == 1
        task_b_ids = await _finding_ids(page, "#task-findings")
        assert task_b_ids == [_canonical(404), _canonical(405)], task_b_ids
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        checks.append("Task B stays scoped to Project Beta with eligible exports")

        await page.goto(base + "/templates")
        await page.wait_for_load_state("load")
        assert (await page.locator("h1").inner_text()).strip() == "Template inventory"
        assert (
            await page.locator(".primary-nav [aria-current='page']").inner_text()
        ).strip() == "Templates"
        assert await page.locator("a[href='/projects']").count() >= 1
        checks.append("all five routes render real templates with correct active navigation")
        await _page_errors_clean(m.diagnostics, "page-scopes")
    finally:
        await m.close_context(context)
    return checks


async def _case_template_inventory(m: Matrix) -> list[str]:
    checks: list[str] = []
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        page = await context.new_page()
        m.attach(page, "template-inventory")
        base = m.origin
        await page.goto(base + "/templates")
        await page.wait_for_load_state("load")
        presets = await page.locator(
            "section[aria-labelledby='presets-heading'] .template-card h3"
        ).all_inner_texts()
        assert presets == ["Deep", "Quick", "Standard"], presets
        custom = await page.locator(
            "section[aria-labelledby='custom-heading'] .template-card h3"
        ).all_inner_texts()
        assert custom == ["Custom perimeter"], custom
        assert (
            await page.locator("section[aria-labelledby='custom-heading']")
            .get_by_text("Custom", exact=True)
            .count()
            >= 1
        )
        assert await page.locator(".available-tool-list li").all_inner_texts() == [
            "subfinder",
            "nmap",
            "dirsearch",
            "nuclei",
        ]
        quick_tools = page.get_by_label("Tools in Quick")
        assert "T3 · Top 1000 ports" in (await quick_tools.inner_text())
        assert "Enabled" in (await quick_tools.inner_text())
        standard_tools = page.get_by_label("Tools in Standard")
        assert "T3 · Ports 1-65535" in (await standard_tools.inner_text())
        deep_tools = page.get_by_label("Tools in Deep")
        assert "T4 · Ports 1-65535" in (await deep_tools.inner_text())
        custom_tools = page.get_by_label("Tools in Custom perimeter")
        custom_text = await custom_tools.inner_text()
        assert "17 threads · 50 requests/s" in custom_text, custom_text
        dirsearch_li = custom_tools.locator("li", has_text="dirsearch")
        assert "Disabled" in (await dirsearch_li.inner_text())
        assert await dirsearch_li.locator(".help-text").count() == 0
        assert "Enabled" in (await custom_tools.locator("li", has_text="nmap").inner_text())
        checks.append(
            "stored presets/custom inventory shows tools, enabled settings and disabled flags"
        )

        await page.goto(base + "/templates")
        await page.wait_for_load_state("load")
        await page.keyboard.press("Tab")
        assert await page.locator(".skip-link").evaluate("el => el === document.activeElement")
        await page.keyboard.press("Enter")
        assert await page.locator("main").evaluate("el => el === document.activeElement")
        await page.goto(base + "/templates")
        await page.wait_for_load_state("load")
        target = page.get_by_role("link", name="Browse project reports", exact=False)
        for _ in range(10):
            await page.keyboard.press("Tab")
            if await target.evaluate("el => el === document.activeElement"):
                break
        assert await target.evaluate("el => el === document.activeElement")
        await page.keyboard.press("Enter")
        await page.wait_for_url(base + "/projects")
        assert page.url == base + "/projects"
        checks.append("skip link and keyboard navigation reach template links and Enter navigates")

        for theme in ("dark", "light"):
            await page.evaluate("theme => localStorage.setItem('argus-theme', theme)", theme)
            await page.set_viewport_size({"width": 390, "height": 844})
            await page.goto(base + "/templates")
            await page.wait_for_load_state("load")
            assert await page.locator("html").get_attribute("data-theme") == theme
            assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth"), theme
            assert (await page.locator("main").bounding_box())["width"] <= 390
            for link in await page.locator(".primary-nav a").all():
                assert await link.is_visible()
                box = await link.bounding_box()
                assert box is not None and box["height"] >= 44, box
            cards = await page.locator(".template-card").evaluate_all(
                "els => els.map(el => el.getBoundingClientRect().right <= innerWidth)"
            )
            assert cards and all(cards), cards
            assert await page.get_by_label("Tools in Custom perimeter").is_visible()
        checks.append("390px layout fits both themes with reachable touch navigation and cards")
        await _page_errors_clean(m.diagnostics, "template-inventory")
    finally:
        await m.close_context(context)
    return checks


async def _case_filters_pagination(m: Matrix) -> list[str]:
    checks: list[str] = []
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        page = await context.new_page()
        m.attach(page, "filters-pagination")
        base = m.origin
        filters = m.fixtures["filters"]
        combo = filters["combo"]
        combo_ids = list(combo["ids"])
        assert combo["total"] == len(combo_ids) == 3, combo
        combo_path = _query(
            f"/tasks/{TASK_A}",
            {
                **combo["query"],
                "page": 2,
                "page_size": 1,
            },
        )
        await page.goto(base + combo_path)
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=2)
        assert (
            await page.locator("#task-findings [data-findings-projection]").get_attribute(
                "data-page"
            )
            == "2"
        )
        assert await _finding_ids(page, "#task-findings") == [combo_ids[1]]
        assert await page.get_by_label("Tool", exact=True).input_value() == "dirsearch"
        assert await page.get_by_label("Severity", exact=True).input_value() == "medium"
        assert await page.get_by_label("Search findings").input_value() == "Seed finding"
        assert await page.locator(".findings-filters input[name='page_size']").input_value() == "1"
        pagination_links = await page.locator("#task-findings .pagination a").evaluate_all(
            "els => els.map(el => el.getAttribute('href'))"
        )
        assert len(pagination_links) == 2, pagination_links
        previous_href, next_href = pagination_links
        for href in pagination_links:
            query = _parse_query(href)
            assert query.get("tool") == "dirsearch"
            assert query.get("severity") == "medium"
            assert query.get("q") == "Seed finding"
            assert query.get("page_size") == "1"
            assert urllib.parse.urlsplit(href).path == f"/tasks/{TASK_A}"
        assert _parse_query(previous_href)["page"] == "1"
        assert _parse_query(next_href)["page"] == "3"
        checks.append(
            "combined real task filters retain tool/severity/q/page_size and pagination links"
        )

        await page.get_by_label("Search findings").fill("Seed finding 1001")
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        single_ids = list(filters["single"]["ids"])
        assert single_ids == [_canonical(1001)], single_ids
        assert await _finding_ids(page, "#task-findings") == single_ids
        query = _parse_query(page.url)
        assert query["q"] == "Seed finding 1001"
        assert query["tool"] == "dirsearch" and query["severity"] == "medium"
        assert query["page"] == "1" and query["page_size"] == "1"
        assert await page.locator("#task-findings .pagination a[rel='next']").count() == 0
        checks.append("search submit resets page to 1 while retaining other filters and page size")

        await page.get_by_label("Severity", exact=True).select_option("low")
        await page.wait_for_function(
            """() => {
              const node = document.querySelector('#task-findings [data-findings-projection]');
              const heading = [...document.querySelectorAll('#task-findings h3')]
                .some(h => h.textContent.trim() === 'No findings to display');
              return node && !node.hasAttribute('aria-busy') && heading;
            }"""
        )
        assert await _finding_ids(page, "#task-findings") == []
        query = _parse_query(page.url)
        assert query["severity"] == "low" and query["tool"] == "dirsearch"
        assert query["q"] == "Seed finding 1001" and query["page"] == "1"
        assert query["page_size"] == "1"
        assert (
            await page.locator("#task-findings [data-findings-projection]").get_attribute(
                "data-page"
            )
            == "1"
        )
        checks.append("changing one filter resets page and produces the real empty filtered state")

        await page.go_back()
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert await _finding_ids(page, "#task-findings") == single_ids
        assert await page.get_by_label("Severity", exact=True).input_value() == "medium"
        assert await page.get_by_label("Search findings").input_value() == "Seed finding 1001"
        await page.go_back()
        await _wait_findings_settled(page, "#task-findings", page_number=2)
        assert await _finding_ids(page, "#task-findings") == [combo_ids[1]]
        assert await page.get_by_label("Severity", exact=True).input_value() == "medium"
        assert await page.get_by_label("Search findings").input_value() == "Seed finding"
        checks.append("browser Back restores prior filters, pages and real partial contents")

        order = list(m.fixtures["finding_order_global"])
        await page.goto(base + "/?page=2")
        await page.wait_for_load_state("load")
        assert await _finding_ids(page, "#findings") == order[50:55]
        assert (
            await page.locator("#findings [data-findings-projection]").get_attribute("data-page")
            == "2"
        )
        assert await page.locator("#findings .pagination a[rel='next']").count() == 0
        previous_href = await page.locator("#findings .pagination a[rel='prev']").get_attribute(
            "href"
        )
        assert previous_href is not None and _relative_url(previous_href, base) == "/?page=1"
        await page.locator("h1").evaluate("el => el.dataset.matrixMarker = 'kept'")
        await page.locator("#findings .pagination a[rel='prev']").click()
        await _wait_findings_settled(page, "#findings", page_number=1)
        assert await _finding_ids(page, "#findings") == order[:50]
        assert await page.locator("h1").get_attribute("data-matrix-marker") == "kept"
        assert _parse_query(page.url).get("page") == "1"
        await page.locator("#findings .pagination a[rel='next']").click()
        await _wait_findings_settled(page, "#findings", page_number=2)
        assert await _finding_ids(page, "#findings") == order[50:55]
        assert await page.locator("h1").get_attribute("data-matrix-marker") == "kept"
        await page.go_back()
        await _wait_findings_settled(page, "#findings", page_number=1)
        assert await _finding_ids(page, "#findings") == order[:50]
        await page.goto(base + "/?page=9")
        await page.wait_for_load_state("load")
        await _wait_findings_settled(page, "#findings", page_number=2)
        assert await _finding_ids(page, "#findings") == order[50:55]
        assert _parse_query(page.url).get("page") == "2"
        assert (
            await page.locator("#findings [data-findings-projection]").get_attribute("data-pages")
            == "2"
        )
        checks.append(
            "global default-50 paging fetches real server pages, preserves page state and Back, "
            "and clamps an out-of-range page to the final server page"
        )
        await m.close_context(context)

        no_js_context = await m.new_context(java_script_enabled=False)
        try:
            no_js = await no_js_context.new_page()
            m.attach(no_js, "filters-pagination")
            start = _query(
                f"/tasks/{TASK_A}",
                {"tool": "dirsearch", "severity": "medium", "page": 2, "page_size": 1},
            )
            await no_js.goto(base + start)
            await no_js.wait_for_load_state("load")
            assert await _finding_ids(no_js, "#task-findings") == [combo_ids[1]]
            await no_js.get_by_label("Search findings").fill("Seed finding 1001")
            await no_js.get_by_role("button", name="Apply filters", exact=True).click()
            await no_js.wait_for_load_state("load")
            query = _parse_query(no_js.url)
            assert query == {
                "tool": "dirsearch",
                "severity": "medium",
                "q": "Seed finding 1001",
                "page": "1",
                "page_size": "1",
            }, query
            assert await _finding_ids(no_js, "#task-findings") == single_ids
            assert await no_js.get_by_label("Tool", exact=True).input_value() == "dirsearch"
            assert await no_js.get_by_label("Severity", exact=True).input_value() == "medium"
            await no_js.get_by_label("Tool", exact=True).select_option("")
            await no_js.get_by_label("Severity", exact=True).select_option("")
            await no_js.get_by_role("button", name="Apply filters", exact=True).click()
            await no_js.wait_for_load_state("load")
            query = _parse_query(no_js.url)
            assert query.get("tool") == "" and query.get("severity") == ""
            assert query.get("page") == "1"
            assert await _finding_ids(no_js, "#task-findings") == single_ids
            await no_js.goto(base + "/?page=2")
            await no_js.wait_for_load_state("load")
            assert await _finding_ids(no_js, "#findings") == order[50:55]
            await no_js.get_by_role("link", name="Previous", exact=True).click()
            await no_js.wait_for_load_state("load")
            assert await _finding_ids(no_js, "#findings") == order[:50]
            checks.append(
                "no-JS GET fallback keeps hidden page_size/reset page and serves real paged views"
            )
        finally:
            await m.close_context(no_js_context)
        await _page_errors_clean(m.diagnostics, "filters-pagination")
    finally:
        if not context.is_closed():
            await m.close_context(context)
    return checks


async def _case_projection_races(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        page = await context.new_page()
        m.attach(page, "projection-races")
        combo = m.fixtures["filters"]["combo"]
        combo_path = _query(
            f"/tasks/{TASK_A}",
            {**combo["query"], "page": 2, "page_size": 1},
        )
        await page.goto(base + combo_path)
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=2)
        pattern = f"**/partials/tasks/{TASK_A}/findings?**"
        held = HeldRequests()
        await page.route(pattern, held.hold)
        await _submit_query(page, "Seed finding 1001")
        await held.wait(1)
        await _submit_query(page, "Seed finding 1021")
        await held.wait(2)
        await held.release(0)
        await page.wait_for_timeout(200)
        assert (
            await page.locator("#task-findings [data-findings-projection]").get_attribute(
                "aria-busy"
            )
            == "true"
        )
        assert (
            await page.locator("[data-findings-message]").inner_text()
        ).strip() == "Loading findings…"
        assert _parse_query(page.url).get("q") == "Seed finding 1021"
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(1001)}"]').count()
            == 0
        )
        await held.release(1)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert await _finding_ids(page, "#task-findings") == [_canonical(1021)]
        checks.append(
            "late obsolete findings success cannot clear newer loading, intent or selected rows"
        )

        await page.unroute(pattern, held.hold)
        held_error = HeldRequests()
        await page.route(pattern, held_error.hold)
        await _submit_query(page, "Seed finding 1001")
        await held_error.wait(1)
        await _submit_query(page, "Seed finding 1021")
        await held_error.wait(2)
        await held_error.release(
            1, '<section id="task-findings">Incomplete fixture response</section>'
        )
        await page.wait_for_function(
            """() => {
              const message = document.querySelector('[data-findings-message]');
              return message && message.textContent.trim() === 'Incomplete reporting response';
            }"""
        )
        await held_error.release(0)
        await page.wait_for_timeout(200)
        assert (
            await page.locator("[data-findings-message]").inner_text()
        ).strip() == "Incomplete reporting response"
        assert _parse_query(page.url).get("q") == "Seed finding 1021"
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(1001)}"]').count()
            == 0
        )
        await page.unroute(pattern, held_error.hold)
        await _submit_query(page, "Seed finding 1021")
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert await page.locator("[data-findings-message]").is_hidden()
        assert await _finding_ids(page, "#task-findings") == [_canonical(1021)]
        checks.append(
            "late old success cannot clear a newer incomplete-response error; "
            "current refresh recovers"
        )

        held_debounce = HeldRequests()
        await page.route(pattern, held_debounce.hold)
        await _submit_query(page, "Seed finding 1001")
        await held_debounce.wait(1)
        invalidated = await page.locator(".findings-filters").evaluate(
            """form => {
              const old = ArgusReports.coordinator.active.get('findings');
              form.elements.q.value = 'Seed finding 1021';
              form.elements.q.dispatchEvent(new Event('input', {bubbles: true}));
              return !ArgusReports.coordinator.current(old);
            }"""
        )
        assert invalidated is True
        await held_debounce.wait(2)
        await held_debounce.release(1)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        await held_debounce.release(0)
        await page.wait_for_timeout(150)
        assert await _finding_ids(page, "#task-findings") == [_canonical(1021)]
        await page.unroute(pattern, held_debounce.hold)
        checks.append("typing immediately invalidates the previous findings generation")

        await page.goto(base + "/?page=2")
        await page.wait_for_load_state("load")
        await _wait_charts_ready(page, "dark", expected_scope="global")
        await page.evaluate(
            """() => {
              const original = window.fetch;
              window.fetch = async (url, options = {}) => {
                const response = await original(url, {...options, signal: undefined});
                await response.clone().arrayBuffer();
                return response;
              };
              document.querySelector('h1').dataset.matrixMarker = 'kept';
            }"""
        )
        theme_held = HeldRequests()

        async def hold_global_fetch(route: Any) -> None:
            if route.request.resource_type == "fetch":
                await theme_held.hold(route)
            else:
                await route.continue_()

        await page.route(base + "/?**", hold_global_fetch)
        await page.get_by_role("button", name="Use light theme").click()
        await theme_held.wait(1)
        await page.get_by_role("button", name="Use dark theme").click()
        await theme_held.wait(2)
        await theme_held.release(1)
        await page.wait_for_function(
            """() => {
              const section = document.querySelector('.chart-section');
              return section && section.dataset.chartTheme === 'dark' &&
                section.getAttribute('aria-busy') !== 'true';
            }"""
        )
        await theme_held.release(0)
        await page.wait_for_timeout(200)
        assert await page.locator("html").get_attribute("data-theme") == "dark"
        assert await page.locator(".chart-section").get_attribute("data-chart-theme") == "dark"
        assert await page.locator("h1").get_attribute("data-matrix-marker") == "kept"
        image_sources = await page.locator(".chart-section .chart-card img").evaluate_all(
            "els => els.map(el => el.getAttribute('src'))"
        )
        assert len(image_sources) == 4
        assert all("theme=dark" in src for src in image_sources), image_sources
        assert _parse_query(page.url).get("page") == "2"
        await page.unroute(base + "/?**", hold_global_fetch)
        await m.close_context(context)
        checks.append(
            "late obsolete theme HTML cannot revert newer theme, chart URLs or surrounding intent"
        )

        context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
        await context.add_init_script(FAKE_SOURCE)
        page = await context.new_page()
        m.attach(page, "projection-races")
        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _source_count(page, 1)
        await _emit(page, "open", {})
        await _emit(page, "snapshot", m.snapshot)
        await _wait_live(page, cursor=m.snapshot["snapshot_cursor"])
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")

        status_pattern = f"**/partials/tasks/{TASK_A}/status"
        status_held = HeldRequests()
        await page.route(status_pattern, status_held.hold)
        await page.evaluate("() => { void ArgusReports.refreshStatus(); }")
        await status_held.wait(1)
        await page.evaluate("() => { void ArgusReports.refreshStatus(); }")
        await status_held.wait(2)
        await status_held.release(1)
        await page.wait_for_timeout(150)
        stale_status = (
            status_held.items[0][2]
            .decode("utf-8")
            .replace('data-status="Completed"', 'data-status="Failed"')
            .replace('data-can-export="true"', 'data-can-export="false"')
        )
        await status_held.release(0, stale_status)
        await page.wait_for_timeout(150)
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        assert await page.locator("#task-status .status-summary .badge").inner_text() == "Completed"
        await page.unroute(status_pattern, status_held.hold)
        checks.append("late obsolete status HTML cannot overwrite newer accepted status")

        m.diagnostics.expect_requestfailed(
            "projection-races",
            f"/api/tasks/{TASK_A}/charts/",
            "newer accepted SSE invalidation aborts in-flight chart recovery request",
        )
        status_sse_held = HeldRequests()
        await page.route(status_pattern, status_sse_held.hold)
        await page.evaluate("() => { void ArgusReports.refreshStatus(); }")
        await status_sse_held.wait(1)
        cursor = int(m.snapshot["snapshot_cursor"]) + 1
        revision = int(m.snapshot["current_data_revision"]) + 1
        status_delta = {
            "event": "task-status",
            "task_id": TASK_A,
            "cursor": cursor,
            "timestamp": m.snapshot["timestamp"],
            "current_data_revision": revision,
            "status": "Failed",
            "allowed_actions": [],
            "can_export": False,
        }
        await _emit(page, "task-status", status_delta)
        await page.wait_for_function(
            """() => {
              const status = document.querySelector('#task-status');
              return status && status.dataset.status === 'Failed' &&
                status.dataset.canExport === 'false';
            }"""
        )
        await status_sse_held.release(0)
        await page.wait_for_timeout(150)
        assert await page.locator("#task-status").get_attribute("data-status") == "Failed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "false"
        assert await page.locator("#task-status .status-summary .badge").inner_text() == "Failed"
        assert await page.locator(".report-downloads").get_attribute("data-can-export") == "false"
        assert await page.locator(".report-downloads a[href]").count() == 0
        assert await page.locator('.report-downloads [aria-disabled="true"]').count() == 2
        await status_sse_held.release_pending()
        await page.unroute(status_pattern, status_sse_held.hold)
        checks.append("late status HTML cannot overwrite accepted authoritative SSE state")
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)

        findings_pattern = f"**/partials/tasks/{TASK_A}/findings?**"
        findings_held = HeldRequests()
        await page.route(findings_pattern, findings_held.hold)
        await page.evaluate(
            """() => {
              const node = document.querySelector('#task-findings [data-findings-projection]');
              node.dataset.matrixMarker = 'kept';
            }"""
        )
        await page.evaluate("() => { void ArgusReports.refreshFindings(); }")
        await findings_held.wait(1)
        finding = copy.deepcopy(
            next(item for item in m.snapshot["findings"] if item["id"] == _canonical(401))
        )
        finding["title"] = "Authoritative SSE title"
        finding_delta = {
            "event": "new-finding",
            "task_id": TASK_A,
            "cursor": cursor + 1,
            "timestamp": m.snapshot["timestamp"],
            "current_data_revision": revision + 1,
            "finding": finding,
        }
        await _emit(page, "new-finding", finding_delta)
        await findings_held.wait(2)
        await findings_held.release(0)
        await page.wait_for_timeout(200)
        marker = await page.evaluate(
            """() => document.querySelector('#task-findings [data-findings-projection]')
              ?.dataset.matrixMarker || null"""
        )
        assert marker == "kept", marker
        state_title = await page.evaluate(
            "id => ArgusTaskLive.controller.state.findings.get(id)?.title", _canonical(401)
        )
        assert state_title == "Authoritative SSE title", state_title
        await findings_held.release(1)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        marker_after = await page.evaluate(
            """() => document.querySelector('#task-findings [data-findings-projection]')
              ?.dataset.matrixMarker || null"""
        )
        assert marker_after is None, marker_after
        assert (
            await page.locator(f'#task-findings [data-finding-id="{_canonical(401)}"]').count() == 1
        )
        await page.unroute(findings_pattern, findings_held.hold)
        checks.append(
            "accepted SSE update rejects superseded findings partial; current refresh resolves page"
        )
        await _page_errors_clean(m.diagnostics, "projection-races")
    finally:
        if not context.is_closed():
            await m.close_context(context)
    return checks


async def _verify_theme_scope(
    m: Matrix,
    path: str,
    expected_scope: str,
    scope_theme_dirs: dict[str, Path],
    is_task: bool,
) -> list[str]:
    checks: list[str] = []
    base = m.origin
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        await context.add_init_script(
            "try { localStorage.setItem('argus-theme', 'dark'); } catch (_) {}"
        )
        page = await context.new_page()
        m.attach(page, "theme-charts")
        await page.goto(base + path)
        await page.wait_for_load_state("load")
        if is_task:
            await _wait_live(page)
            await _wait_reconcile_idle(page)
            await _wait_findings_settled(page, "#task-findings", page_number=1)
        dark_info = await _wait_charts_ready(page, "dark", expected_scope=expected_scope)
        await _verify_chart_assets(
            context,
            base,
            m.chart_dir,
            scope_theme_dirs["dark"],
            "dark",
            expected_scope,
        )
        if is_task:
            dom_urls = {image["src"] for image in dark_info["images"]}
            assert dom_urls == set(m.snapshot["chart_urls"].values()), (
                dom_urls,
                m.snapshot["chart_urls"],
            )
        await page.get_by_role("button", name="Use light theme").click()
        await _wait_js(page, "() => document.documentElement.dataset.theme === 'light'")
        if is_task:
            await _wait_reconcile_idle(page)
        await _wait_charts_ready(page, "light", expected_scope=expected_scope)
        await _verify_chart_assets(
            context,
            base,
            m.chart_dir,
            scope_theme_dirs["light"],
            "light",
            expected_scope,
        )
        checks.append(
            f"{expected_scope} renders real dark/light chart URLs, file versions and PNG bytes"
        )
        return checks
    finally:
        await m.close_context(context)


async def _case_theme_charts(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    chart_dir = m.chart_dir
    task_dirs = {
        "dark": chart_dir / "task" / TASK_A / "dark",
        "light": chart_dir / "task" / TASK_A / "light",
    }
    checks.extend(
        await _verify_theme_scope(m, f"/tasks/{TASK_A}", f"task:{TASK_A}", task_dirs, True)
    )
    project_dirs = {
        "dark": chart_dir / "project" / PROJECT_B / "dark",
        "light": chart_dir / "project" / PROJECT_B / "light",
    }
    checks.extend(
        await _verify_theme_scope(
            m, f"/projects/{PROJECT_B}", f"project:{PROJECT_B}", project_dirs, False
        )
    )
    global_dirs = {
        "dark": chart_dir / "dashboard" / "dark",
        "light": chart_dir / "dashboard" / "light",
    }
    checks.extend(await _verify_theme_scope(m, "/", "global", global_dirs, False))

    image_context = await m.new_context(
        color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await image_context.add_init_script(FAKE_SOURCE)
        image_page = await image_context.new_page()
        m.attach(image_page, "theme-charts")
        held_images = HeldRequests()
        image_pattern = f"**/api/tasks/{TASK_A}/charts/*.png?**"

        async def hold_image(route: Any) -> None:
            if route.request.resource_type == "image":
                await held_images.hold(route)
            else:
                await route.continue_()

        await image_page.route(image_pattern, hold_image)
        await image_page.goto(base + f"/tasks/{TASK_A}", wait_until="domcontentloaded")
        await held_images.wait(4)
        await _wait_js(
            image_page,
            "() => document.querySelectorAll('[data-image-state=\"loading\"]').length === 4",
        )
        assert (
            await image_page.locator("[data-image-message]").first.inner_text()
        ).strip() == "Loading chart…"
        for index in range(3):
            await held_images.release(index)
        await held_images.release(3, b"intentional invalid PNG body")
        await _wait_js(
            image_page,
            "() => document.querySelectorAll('[data-image-state=\"error\"]').length === 1",
        )
        assert await image_page.get_by_text(
            "Chart unavailable. Retry charts to recover.", exact=True
        ).is_visible()
        assert await image_page.get_by_role("button", name="Retry charts", exact=True).is_visible()
        await image_page.screenshot(
            path=str(m.evidence / "theme-charts-image-error.png"), full_page=True
        )
        await image_page.unroute(image_pattern, hold_image)
        await image_page.get_by_role("button", name="Retry charts", exact=True).click()
        await _wait_charts_ready(image_page, "dark", expected_scope=f"task:{TASK_A}")
        assert await image_page.locator('[data-image-state="error"]').count() == 0
        assert await image_page.locator('[data-image-state="ready"]').count() == 4
        await m.close_context(image_context)
    finally:
        if not image_context.is_closed():
            await m.close_context(image_context)
    checks.append("real chart image loading state, controlled invalid-PNG error and Retry recovery")

    global_context = await m.new_context(
        color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await global_context.add_init_script(
            "try { localStorage.setItem('argus-theme', 'dark'); } catch (_) {}"
        )
        global_page = await global_context.new_page()
        m.attach(global_page, "theme-charts")
        await global_page.goto(base + "/")
        await global_page.wait_for_load_state("load")
        await _wait_charts_ready(global_page, "dark", expected_scope="global")
        error_route: dict[str, Any] = {"route": None}
        error_arrived = asyncio.Event()
        error_pattern = base + "/?**"
        m.diagnostics.expect_http(
            "theme-charts",
            "/?theme=light",
            500,
            "controlled chart metadata refresh failure",
        )
        m.diagnostics.expect_requestfailed(
            "theme-charts",
            "/?theme=light",
            "previous chart refresh generation cancelled by Retry during controlled error",
        )

        async def hold_global_error(route: Any) -> None:
            if route.request.resource_type == "fetch":
                error_route["route"] = route
                error_arrived.set()
                return
            await route.continue_()

        await global_page.route(error_pattern, hold_global_error)
        await global_page.get_by_role("button", name="Use light theme").click()
        await asyncio.wait_for(error_arrived.wait(), 10)
        await global_page.wait_for_function(
            """() => {
              const section = document.querySelector('.chart-section');
              const message = document.querySelector('[data-chart-message]');
              return section && section.getAttribute('aria-busy') === 'true' &&
                message && !message.hidden && message.textContent.trim() === 'Loading charts…';
            }"""
        )
        route = error_route["route"]
        assert route is not None
        await route.fulfill(
            status=500,
            content_type="text/plain",
            body="controlled chart metadata refresh failure",
        )
        await global_page.wait_for_function(
            """() => {
              const message = document.querySelector('[data-chart-message]');
              return message && !message.hidden &&
                message.textContent.includes('Charts could not be refreshed');
            }"""
        )
        assert await global_page.locator(".chart-section").get_attribute("aria-busy") is None
        assert await global_page.locator("html").get_attribute("data-theme") == "light"
        await global_page.unroute(error_pattern, hold_global_error)
        await global_page.get_by_role("button", name="Retry charts", exact=True).click()
        await _wait_charts_ready(global_page, "light", expected_scope="global")
        await _verify_chart_assets(
            global_context, base, m.chart_dir, global_dirs["light"], "light", "global"
        )
        assert await global_page.locator("[data-chart-message]").is_hidden()
        await m.close_context(global_context)
    finally:
        if not global_context.is_closed():
            await m.close_context(global_context)
    checks.append("chart metadata loading, controlled 500 error and Retry recovery")

    revision = int(m.snapshot["current_data_revision"])
    assert revision >= 1, revision
    fresh_partials: dict[str, str] = {}
    fresh_context = await m.new_context(color_scheme="dark")
    try:
        for theme in ("dark", "light"):
            fresh_context_response = await fresh_context.request.get(
                base + f"/partials/tasks/{TASK_A}/charts?theme={theme}"
            )
            assert fresh_context_response.status == 200
            body = await fresh_context_response.text()
            assert 'data-chart-scope="task:' + TASK_A + '"' in body
            assert 'class="chart-grid"' in body
            assert f'data-chart-theme="{theme}"' in body
            fresh_partials[theme] = body
        await m.close_context(fresh_context)
    finally:
        if not fresh_context.is_closed():
            await m.close_context(fresh_context)
    assert set(fresh_partials) == {"dark", "light"}

    stale_context = await m.new_context(
        color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await stale_context.add_init_script(FAKE_SOURCE)
        stale_page = await stale_context.new_page()
        m.attach(stale_page, "theme-charts")
        partial_pattern = f"**/partials/tasks/{TASK_A}/charts?**"
        active_body: dict[str, str] = {
            "dark": re.sub(
                r'data-artifact-input-revision="[^"]*"',
                'data-artifact-input-revision="' + str(revision - 1) + '"',
                fresh_partials["dark"],
            ),
            "light": re.sub(
                r'data-artifact-input-revision="[^"]*"',
                'data-artifact-input-revision=""',
                fresh_partials["light"],
            ),
        }
        assert 'data-artifact-input-revision="' + str(revision - 1) + '"' in active_body["dark"]

        served: dict[str, int] = {"count": 0}

        async def serve_stale_partial(route: Any) -> None:
            theme = _parse_query(route.request.url).get("theme", "dark")
            await route.fulfill(
                status=200,
                content_type="text/html; charset=utf-8",
                body=active_body[theme],
            )
            served["count"] += 1

        await stale_page.goto(base + f"/tasks/{TASK_A}")
        await stale_page.wait_for_load_state("load")
        await _source_count(stale_page, 1)
        await stale_page.route(partial_pattern, serve_stale_partial)
        await _emit(stale_page, "open", {})
        await _emit(stale_page, "snapshot", m.snapshot)
        await stale_page.wait_for_function(
            """(revision) => {
              const section = document.querySelector('.chart-section');
              return section && section.dataset.chartsPending === 'true' &&
                section.dataset.artifactInputRevision === String(revision - 1) &&
                section.querySelectorAll('.chart-card img').length === 0;
            }""",
            arg=revision,
        )
        assert served["count"] >= 1, served
        older_info = await _chart_info(stale_page)
        assert older_info["pending"] == "true" and older_info["images"] == [], older_info
        assert older_info["artifact"] == str(revision - 1), older_info
        await stale_page.unroute(partial_pattern, serve_stale_partial)
        await stale_page.get_by_role("button", name="Retry charts", exact=True).click()
        await _wait_charts_ready(stale_page, "dark", expected_scope=f"task:{TASK_A}")
        checks.append("older artifact revision keeps charts pending until real refresh recovers")

        served["count"] = 0
        await stale_page.route(partial_pattern, serve_stale_partial)
        await stale_page.get_by_role("button", name="Use light theme").click()
        await _wait_js(stale_page, "() => document.documentElement.dataset.theme === 'light'")
        await stale_page.wait_for_function(
            """() => {
              const section = document.querySelector('.chart-section');
              const message = document.querySelector('[data-chart-message]');
              return section && section.dataset.chartTheme === 'light' &&
                section.dataset.chartsPending === 'true' &&
                section.dataset.artifactInputRevision === '' &&
                message && message.hidden === true &&
                section.querySelectorAll('.chart-card img').length === 0;
            }"""
        )
        assert served["count"] >= 1, served
        unknown_info = await _chart_info(stale_page)
        assert unknown_info["pending"] == "true" and unknown_info["images"] == [], unknown_info
        assert unknown_info["artifact"] == "", unknown_info
        await stale_page.unroute(partial_pattern, serve_stale_partial)
        await stale_page.get_by_role("button", name="Retry charts", exact=True).click()
        await _wait_charts_ready(stale_page, "light", expected_scope=f"task:{TASK_A}")
        checks.append("unknown artifact revision stays pending and Retry restores fresh charts")
        await m.close_context(stale_context)
    finally:
        if not stale_context.is_closed():
            await m.close_context(stale_context)

    late_context = await m.new_context(
        color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await late_context.add_init_script(FAKE_SOURCE)
        late_page = await late_context.new_page()
        m.attach(late_page, "theme-charts")
        await late_page.goto(base + f"/tasks/{TASK_A}")
        await late_page.wait_for_load_state("load")
        await _source_count(late_page, 1)
        await _emit(late_page, "open", {})
        await _emit(late_page, "snapshot", m.snapshot)
        await _wait_live(late_page, cursor=m.snapshot["snapshot_cursor"])
        await _wait_reconcile_idle(late_page)
        await _wait_findings_settled(late_page, "#task-findings", page_number=1)
        await _wait_charts_ready(late_page, "dark", expected_scope=f"task:{TASK_A}")
        partial_held = HeldRequests()
        pattern = f"**/partials/tasks/{TASK_A}/charts?**"
        await late_page.route(pattern, partial_held.hold)
        await late_page.evaluate("() => { void ArgusReports.refreshCharts(); }")
        await partial_held.wait(1)
        charts_delta = {
            "event": "charts-updated",
            "task_id": TASK_A,
            "cursor": int(m.snapshot["snapshot_cursor"]) + 1,
            "timestamp": m.snapshot["timestamp"],
            "current_data_revision": revision + 1,
            "scope_type": "task",
            "scope_id": TASK_A,
            "chart_urls": m.snapshot["chart_urls"],
            "cache_version": m.snapshot["cache_version"],
            "artifact_input_revision": revision,
            "chart_artifacts": m.snapshot["chart_artifacts"],
        }
        await _emit(late_page, "charts-updated", charts_delta)
        await partial_held.wait(2, seconds=10)
        await partial_held.release(0)
        await late_page.wait_for_timeout(150)
        pending_state = await _chart_info(late_page)
        assert pending_state["pending"] == "true" and pending_state["images"] == [], pending_state
        await partial_held.release(1)
        await late_page.wait_for_function(
            """() => {
              const message = document.querySelector('[data-chart-message]');
              return message && !message.hidden &&
                message.textContent.includes('Waiting for current chart data');
            }""",
            timeout=10000,
        )
        final_state = await _chart_info(late_page)
        assert final_state["pending"] == "true", final_state
        assert final_state["images"] == [], final_state
        assert final_state["current"] == str(revision + 1), final_state
        assert final_state["artifact"] == str(revision), final_state
        await late_page.unroute(pattern, partial_held.hold)
        await partial_held.release_pending()
        await m.close_context(late_context)
        checks.append(
            "older artifact on later event stays pending; late stale partial cannot restore charts"
        )
    finally:
        if not late_context.is_closed():
            await m.close_context(late_context)
    await _page_errors_clean(m.diagnostics, "theme-charts")
    return checks


async def _case_exports(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    evidence = m.evidence
    context = await m.new_context(
        color_scheme="dark",
        viewport={"width": 1440, "height": 1000},
        accept_downloads=True,
    )
    try:
        page = await context.new_page()
        m.attach(page, "exports")
        task_order = list(m.fixtures["finding_order_by_task"][TASK_A])
        project_order = list(m.fixtures["finding_order_by_task"][TASK_B])
        csv_columns = [
            "id",
            "task_id",
            "project_id",
            "step_id",
            "tool_name",
            "finding_type",
            "target",
            "title",
            "severity",
            "port",
            "protocol",
            "url",
            "status_code",
            "details",
            "raw_line",
            "dedup_key",
            "discovered_at",
        ]

        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        for export_format in ("json", "csv"):
            async with page.expect_download() as download_info:
                await page.get_by_role("link", name=export_format.upper(), exact=True).click()
            download = await download_info.value
            assert download.suggested_filename.endswith("." + export_format)
            target = evidence / f"export-task.{export_format}"
            await download.save_as(target)
            if export_format == "json":
                payload = json.loads(target.read_text())
                assert payload["scope_type"] == "task"
                assert payload["scope_id"] == TASK_A
                assert [item["id"] for item in payload["findings"]] == task_order
                assert all(
                    item["task_id"] == TASK_A and item["project_id"] == PROJECT_A
                    for item in payload["findings"]
                )
            else:
                with target.open(newline="") as source:
                    reader = csv.DictReader(source)
                    assert reader.fieldnames == csv_columns
                    rows = list(reader)
                assert [row["id"] for row in rows] == task_order
                assert all(
                    row["task_id"] == TASK_A and row["project_id"] == PROJECT_A for row in rows
                )
        checks.append("task TASK_A downloads real JSON and CSV with full scoped content")

        for export_format, content_type in (
            ("json", "application/json; charset=utf-8"),
            ("csv", "text/csv; charset=utf-8"),
        ):
            response = await context.request.get(
                base + f"/api/tasks/{TASK_A}/export?format={export_format}"
            )
            assert response.status == 200
            assert response.headers.get("content-type", "").startswith(content_type)
            assert (
                response.headers.get("content-disposition", "")
                == f'attachment; filename="task-{TASK_A}.{export_format}"'
            )

        await page.goto(base + f"/projects/{PROJECT_B}")
        await page.wait_for_load_state("load")
        for export_format in ("json", "csv"):
            async with page.expect_download() as download_info:
                await page.get_by_role("link", name=export_format.upper(), exact=True).click()
            download = await download_info.value
            assert download.suggested_filename.endswith("." + export_format)
            target = evidence / f"export-project.{export_format}"
            await download.save_as(target)
            if export_format == "json":
                payload = json.loads(target.read_text())
                assert payload["scope_type"] == "project"
                assert payload["scope_id"] == PROJECT_B
                assert [item["id"] for item in payload["findings"]] == project_order
                assert all(
                    item["project_id"] == PROJECT_B and item["task_id"] == TASK_B
                    for item in payload["findings"]
                )
            else:
                with target.open(newline="") as source:
                    reader = csv.DictReader(source)
                    assert reader.fieldnames == csv_columns
                    rows = list(reader)
                assert [row["id"] for row in rows] == project_order
                assert all(
                    row["project_id"] == PROJECT_B and row["task_id"] == TASK_B for row in rows
                )
        checks.append("project PROJECT_B downloads real JSON and CSV with its own rows")

        for export_format, content_type in (
            ("json", "application/json; charset=utf-8"),
            ("csv", "text/csv; charset=utf-8"),
        ):
            response = await context.request.get(
                base + f"/api/projects/{PROJECT_B}/export?format={export_format}"
            )
            assert response.status == 200
            assert response.headers.get("content-type", "").startswith(content_type)
            assert (
                response.headers.get("content-disposition", "")
                == f'attachment; filename="project-{PROJECT_B}.{export_format}"'
            )

        await page.goto(base + f"/projects/{PROJECT_EMPTY}")
        await page.wait_for_load_state("load")
        for export_format in ("json", "csv"):
            async with page.expect_download() as download_info:
                await page.get_by_role("link", name=export_format.upper(), exact=True).click()
            download = await download_info.value
            target = evidence / f"export-empty-project.{export_format}"
            await download.save_as(target)
            if export_format == "json":
                payload = json.loads(target.read_text())
                assert payload == {
                    "scope_type": "project",
                    "scope_id": PROJECT_EMPTY,
                    "findings": [],
                }
            else:
                with target.open(newline="") as source:
                    reader = csv.DictReader(source)
                    assert reader.fieldnames == csv_columns
                    assert list(reader) == []
        checks.append("eligible empty project downloads empty JSON and header-only CSV")

        for path, scope, scope_id in (
            (f"/projects/{PROJECT_A}", "projects", PROJECT_A),
            (f"/tasks/{TASK_SIBLING}", "tasks", TASK_SIBLING),
        ):
            await page.goto(base + path)
            await page.wait_for_load_state("load")
            if scope == "tasks":
                await _wait_live(page)
                await _wait_reconcile_idle(page)
            assert (
                await page.locator(".report-downloads").get_attribute("data-can-export") == "false"
            )
            assert await page.locator(".report-downloads a[href]").count() == 0
            assert await page.locator('.report-downloads [aria-disabled="true"]').count() == 2
            response = await context.request.get(
                base + f"/api/{scope}/{scope_id}/export?format=json"
            )
            assert response.status == 409, response.status
            detail = await response.json()
            assert "detail" in detail, detail
        checks.append("project with active child and running task disable exports and return 409")

        for scope, path, scope_id, export_path in (
            ("task", f"/tasks/{TASK_A}", TASK_A, f"/api/tasks/{TASK_A}/export"),
            (
                "project",
                f"/projects/{PROJECT_B}",
                PROJECT_B,
                f"/api/projects/{PROJECT_B}/export",
            ),
        ):
            await page.goto(base + path)
            await page.wait_for_load_state("load")
            if scope == "task":
                await _wait_live(page)
                await _wait_reconcile_idle(page)
            await page.locator("h1").evaluate("el => el.dataset.matrixMarker = 'kept'")
            calls, force_conflict = _conflict_handler()
            export_pattern = f"**{export_path}?**"
            m.diagnostics.expect_http(
                "exports",
                f"{export_path}?format=json",
                409,
                "deliberate 409 export eligibility revalidation",
            )
            observed: list[dict[str, Any]] = []
            page.on(
                "response",
                _response_recorder(m.diagnostics.clean_url, scope, scope_id, observed),
            )
            await page.route(export_pattern, force_conflict)
            await page.get_by_role("link", name="JSON", exact=True).click()
            await page.wait_for_function(
                """() => {
                  const feedback = document.querySelector('#report-feedback');
                  return feedback && !feedback.hidden &&
                    feedback.textContent.includes('availability refreshed');
                }"""
            )
            assert calls["count"] == 1, calls
            assert observed and all(item["status"] == 200 for item in observed), observed
            assert (
                await page.locator(".report-downloads").get_attribute("data-can-export") == "true"
            )
            anchors = await page.locator(".report-downloads a").evaluate_all(
                "els => els.map(el => el.getAttribute('href'))"
            )
            assert anchors == [
                f"{export_path}?format=json",
                f"{export_path}?format=csv",
            ], anchors
            assert await page.locator("h1").get_attribute("data-matrix-marker") == "kept"
            async with page.expect_download() as restored_download:
                await page.get_by_role("link", name="JSON", exact=True).click()
            download = await restored_download.value
            assert download.suggested_filename.endswith(".json")
            await page.unroute(export_pattern, force_conflict)
            checks.append(
                f"{scope} 409 blocks stale links, refreshes authoritative real route "
                "and restores links"
            )
        await _page_errors_clean(m.diagnostics, "exports")
    finally:
        await m.close_context(context)
    return checks


async def _case_live_snapshot(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    m.diagnostics.expect_requestfailed(
        "live-snapshot",
        f"/api/tasks/{TASK_A}/charts/",
        "controlled disconnect/reconnect invalidates in-flight task chart recovery",
    )
    snapshot = m.snapshot
    assert snapshot["event"] == "snapshot"
    assert snapshot["task_id"] == TASK_A
    assert snapshot["task"]["id"] == TASK_A
    assert snapshot["task"]["status"] == "Completed"
    assert snapshot["allowed_actions"] == ["restart"]
    assert snapshot["can_export"] is True
    step_ids = {step["id"] for step in snapshot["steps"]}
    assert len(snapshot["steps"]) == 4 and len(step_ids) == 4
    finding_ids = {item["id"] for item in snapshot["findings"]}
    task_order = list(m.fixtures["finding_order_by_task"][TASK_A])
    assert len(snapshot["findings"]) == len(task_order)
    assert finding_ids == set(task_order)
    assert snapshot["analytics"]["total_findings"] == len(task_order)
    assert set(snapshot["chart_urls"]) == set(CHART_NAMES)
    assert snapshot["artifact_input_revision"] == snapshot["current_data_revision"]
    assert len(snapshot["chart_artifacts"]) == 8
    dark_versions: list[int] = []
    for artifact in snapshot["chart_artifacts"]:
        theme = artifact["theme"]
        disk_path = m.chart_dir / "task" / TASK_A / theme / f"{artifact['chart']}.png"
        assert disk_path.is_file(), disk_path
        assert artifact["url"].split("v=")[-1] == str(artifact["file_version"])
        assert str(disk_path.stat().st_mtime_ns) == str(artifact["file_version"])
        if theme == "dark":
            dark_versions.append(int(artifact["file_version"]))
    assert snapshot["cache_version"] == max(dark_versions)
    checks.append(
        "real stream first frame carries complete 4-step/52-finding snapshot, "
        "analytics and chart metadata"
    )

    combo = m.fixtures["filters"]["combo"]
    combo_ids = list(combo["ids"])
    filtered_path = _query(
        f"/tasks/{TASK_A}",
        {**combo["query"], "page": 2, "page_size": 1},
    )
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        page = await context.new_page()
        m.attach(page, "live-snapshot")
        responses: list[dict[str, Any]] = []
        traffic: list[dict[str, Any]] = []

        def track_request(request: Any) -> None:
            traffic.append(
                {
                    "url": m.diagnostics.clean_url(request.url),
                    "type": request.resource_type,
                }
            )

        def track_response(response: Any) -> None:
            responses.append(
                {
                    "url": m.diagnostics.clean_url(response.url),
                    "status": response.status,
                    "type": response.request.resource_type,
                }
            )

        page.on("request", track_request)
        page.on("response", track_response)
        await page.goto(base + filtered_path)
        await page.wait_for_load_state("load")
        await _wait_live(page, cursor=snapshot["snapshot_cursor"])
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=2)
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["awaiting_snapshot"] is False and state["stopped"] is False
        assert state["fallback"] is False and state["cursor"] == snapshot["snapshot_cursor"]
        assert set(state["finding_ids"]) == finding_ids
        assert await page.locator("[data-live-status]").get_attribute("data-live-state") == "live"
        assert (await page.locator("[data-live-status]").inner_text()).strip() == (
            "Live reporting connected"
        )
        assert await page.locator("#task-report").get_attribute("data-live-cursor") == str(
            snapshot["snapshot_cursor"]
        )
        assert (
            await page.locator("#task-findings [data-findings-projection]").get_attribute(
                "data-page"
            )
            == "2"
        )
        assert await _finding_ids(page, "#task-findings") == [combo_ids[1]]
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        assert (
            await page.locator("#task-status .step-list .badge").all_inner_texts()
            == ["Completed"] * 4
        )
        assert await _text(page, '[data-metric="total-findings"]') == str(len(task_order))
        assert await page.get_by_label("Tool", exact=True).input_value() == "dirsearch"
        assert await page.get_by_label("Severity", exact=True).input_value() == "medium"
        assert await page.get_by_label("Search findings").input_value() == "Seed finding"
        url_query = _parse_query(page.url)
        assert url_query["page"] == "2" and url_query["page_size"] == "1"
        assert url_query["tool"] == "dirsearch" and url_query["severity"] == "medium"
        assert url_query["q"] == "Seed finding"
        stream_responses = [
            item for item in responses if item["url"].endswith(f"/partials/tasks/{TASK_A}/stream")
        ]
        assert any(item["status"] == 200 for item in stream_responses), responses
        partial_responses = [
            item
            for item in responses
            if f"/partials/tasks/{TASK_A}/findings" in item["url"] and item["status"] == 200
        ]
        assert partial_responses, responses
        partial_query = _parse_query(partial_responses[-1]["url"])
        assert partial_query.get("tool") == "dirsearch"
        assert partial_query.get("severity") == "medium"
        assert partial_query.get("q") == "Seed finding"
        assert partial_query.get("page") == "2"
        assert partial_query.get("page_size") == "1"
        assert any(
            item["url"] == f"/partials/tasks/{TASK_A}/status" and item["status"] == 200
            for item in responses
        ), responses
        assert any(
            f"/partials/tasks/{TASK_A}/charts" in item["url"] and item["status"] == 200
            for item in responses
        ), responses
        assert any(
            item["url"] == f"/partials/tasks/{TASK_A}/stream" and item["type"] == "eventsource"
            for item in traffic
        ), traffic
        await m.close_context(context)
        (m.evidence / "live-snapshot-requests.json").write_text(
            json.dumps({"traffic": traffic, "responses": responses}, indent=2) + "\n"
        )
        checks.append(
            "native browser EventSource installs real snapshot and preserves "
            "filtered non-first page"
        )
    finally:
        if not context.is_closed():
            await m.close_context(context)

    fake_context, page = await _fake_context(
        m, "live-snapshot", color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await page.goto(base + filtered_path)
        await page.wait_for_load_state("load")
        await _source_count(page, 1)
        high = copy.deepcopy(snapshot)
        high["snapshot_cursor"] = 50
        await _emit(page, "open", {})
        await _emit(page, "snapshot", high)
        await _wait_live(page, cursor=50)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=2)
        assert await _finding_ids(page, "#task-findings") == [combo_ids[1]]
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        status_change = {
            "event": "task-status",
            "task_id": TASK_A,
            "cursor": 51,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": int(snapshot["current_data_revision"]),
            "status": "Failed",
            "allowed_actions": [],
            "can_export": False,
        }
        await _emit(page, "task-status", status_change)
        await page.wait_for_function(
            "() => document.querySelector('#task-status')?.dataset.status === 'Failed'"
        )
        await _emit(page, "error", {})
        await page.wait_for_function("() => ArgusTaskLive.controller.inspect().fallback === true")
        await page.wait_for_function(
            "() => window.__matrixSources[0] && window.__matrixSources[0].closed === true"
        )
        await _source_count(page, 2, seconds=8)
        await _emit(page, "open", {})
        lower = copy.deepcopy(snapshot)
        lower["snapshot_cursor"] = 3
        await _emit(page, "snapshot", lower)
        await _wait_live(page, cursor=3)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=2)
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["cursor"] == 3 and state["fallback"] is False
        assert state["timers"]["poll"] is False
        assert set(state["finding_ids"]) == finding_ids
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        assert await _finding_ids(page, "#task-findings") == [combo_ids[1]]
        preserved_projection = page.locator("#task-findings [data-findings-projection]")
        preserved_page = await preserved_projection.get_attribute("data-page")
        preserved_pages = await preserved_projection.get_attribute("data-pages")
        assert preserved_page == "2"
        assert preserved_pages == str(int(m.fixtures["filters"]["combo"]["total"]))
        checks.append(
            "controlled reconnect with lower cursor resets state and preserves filtered page 2"
        )

        single = m.fixtures["filters"]["single"]
        assert single["total"] == 1
        out_of_range_path = _query(
            f"/partials/tasks/{TASK_A}/findings",
            {**single["query"], "page": 2, "page_size": 1},
        )
        out_of_range = await fake_context.request.get(base + out_of_range_path)
        assert out_of_range.status == 200
        out_of_range_html = await out_of_range.text()
        page_match = re.search(r'data-page="(\d+)"', out_of_range_html)
        pages_match = re.search(r'data-pages="(\d+)"', out_of_range_html)
        observed_page = page_match.group(1) if page_match else "missing"
        observed_pages = pages_match.group(1) if pages_match else "missing"
        assert observed_page == "2" and observed_pages == "1", (observed_page, observed_pages)
        assert f'data-finding-id="{single["ids"][0]}"' not in out_of_range_html
        clamped_path = _query(
            f"/partials/tasks/{TASK_A}/findings",
            {**single["query"], "page": 1, "page_size": 1},
        )
        clamped_response = await fake_context.request.get(base + clamped_path)
        assert clamped_response.status == 200
        clamped_html = await clamped_response.text()
        assert 'data-page="1" data-pages="1"' in clamped_html
        assert f'data-finding-id="{single["ids"][0]}"' in clamped_html

        clamp_page = await fake_context.new_page()
        m.attach(clamp_page, "live-snapshot")
        clamp_url = _query(
            f"/tasks/{TASK_A}",
            {**single["query"], "page": 2, "page_size": 1},
        )
        clamp_requests: list[str] = []
        clamp_responses: list[dict[str, Any]] = []
        clamp_out_of_range_responses: list[Any] = []

        def track_clamp_request(request: Any) -> None:
            if f"/partials/tasks/{TASK_A}/findings" in request.url:
                clamp_requests.append(m.diagnostics.clean_url(request.url))

        def track_clamp_response(response: Any) -> None:
            if f"/partials/tasks/{TASK_A}/findings" not in response.url:
                return
            url = m.diagnostics.clean_url(response.url)
            clamp_responses.append({"url": url, "status": response.status})
            if _parse_query(url).get("page") == "2":
                clamp_out_of_range_responses.append(response)

        clamp_page.on("request", track_clamp_request)
        clamp_page.on("response", track_clamp_response)
        await clamp_page.goto(base + clamp_url)
        await clamp_page.wait_for_load_state("load")
        await _source_count(clamp_page, 1)
        clamp_snapshot = copy.deepcopy(snapshot)
        clamp_snapshot["snapshot_cursor"] = 7
        await _emit(clamp_page, "open", {})
        await _emit(clamp_page, "snapshot", clamp_snapshot)
        await _wait_live(clamp_page, cursor=7)
        await _wait_reconcile_idle(clamp_page)
        await _wait_findings_settled(clamp_page, "#task-findings", page_number=1)
        clamped_ids = await _finding_ids(clamp_page, "#task-findings")
        assert clamped_ids == [single["ids"][0]]
        clamp_projection = clamp_page.locator("#task-findings [data-findings-projection]")
        clamped_projection_page = await clamp_projection.get_attribute("data-page")
        clamped_projection_pages = await clamp_projection.get_attribute("data-pages")
        assert clamped_projection_page == "1" and clamped_projection_pages == "1"
        clamped_query = _parse_query(clamp_page.url)
        assert clamped_query.get("page") == "1"
        assert clamped_query.get("page_size") == "1"
        assert clamped_query.get("tool") == single["query"]["tool"]
        assert clamped_query.get("severity") == single["query"]["severity"]
        assert clamped_query.get("q") == single["query"]["q"]
        assert (
            await clamp_page.get_by_label("Tool", exact=True).input_value()
            == single["query"]["tool"]
        )
        assert (
            await clamp_page.get_by_label("Severity", exact=True).input_value()
            == single["query"]["severity"]
        )
        assert (
            await clamp_page.get_by_label("Search findings").input_value() == single["query"]["q"]
        )
        await clamp_page.wait_for_timeout(250)
        assert await _finding_ids(clamp_page, "#task-findings") == [single["ids"][0]]
        assert _parse_query(clamp_page.url).get("page") == "1"
        assert clamp_requests, "real UI never requested the findings partial"
        assert all(
            _parse_query(url).get("page_size") == "1"
            and _parse_query(url).get("q") == single["query"]["q"]
            and _parse_query(url).get("tool") == single["query"]["tool"]
            and _parse_query(url).get("severity") == single["query"]["severity"]
            for url in clamp_requests
        ), clamp_requests
        assert any(_parse_query(url).get("page") == "2" for url in clamp_requests), clamp_requests
        assert any(_parse_query(url).get("page") == "1" for url in clamp_requests), clamp_requests
        assert clamp_responses and all(item["status"] == 200 for item in clamp_responses), (
            clamp_responses
        )
        assert clamp_out_of_range_responses, clamp_responses
        ui_out_of_range = []
        for response in clamp_out_of_range_responses:
            body = await response.text()
            ui_out_of_range.append(
                {
                    "url": m.diagnostics.clean_url(response.url),
                    "status": response.status,
                    "has_data_page_2": 'data-page="2"' in body,
                    "has_data_pages_1": 'data-pages="1"' in body,
                    "has_clamped_finding": (f'data-finding-id="{single["ids"][0]}"' in body),
                }
            )
        assert all(
            item["has_data_page_2"] and item["has_data_pages_1"] and not item["has_clamped_finding"]
            for item in ui_out_of_range
        ), ui_out_of_range
        (m.evidence / "live-snapshot-clamp.json").write_text(
            json.dumps(
                {
                    "single_filter_total": single["total"],
                    "observed_real_out_of_range_partial_page": observed_page,
                    "observed_real_out_of_range_partial_pages": observed_pages,
                    "real_backend_clamped": observed_page == "1",
                    "backend_preserves_requested_page": (
                        observed_page == "2" and observed_pages == "1"
                    ),
                    "out_of_range_partial_has_finding": (
                        f'data-finding-id="{single["ids"][0]}"' in out_of_range_html
                    ),
                    "reconnect_lower_cursor_preserved_page": preserved_page,
                    "reconnect_lower_cursor_preserved_pages": preserved_pages,
                    "real_ui_clamped_page": clamped_projection_page,
                    "real_ui_clamped_pages": clamped_projection_pages,
                    "real_ui_clamped_url_page": clamped_query.get("page"),
                    "real_ui_clamped_finding_ids": clamped_ids,
                    "real_ui_filters_retained": {
                        "tool": clamped_query.get("tool"),
                        "severity": clamped_query.get("severity"),
                        "q": clamped_query.get("q"),
                        "page_size": clamped_query.get("page_size"),
                    },
                    "real_ui_partial_requests": clamp_requests,
                    "real_ui_partial_responses": clamp_responses,
                    "real_ui_out_of_range_responses": ui_out_of_range,
                    "route_fulfilled_clamp_html": False,
                    "note": (
                        "Real backend preserves the requested out-of-range page in partial HTML "
                        "with data-pages=1; the real frontend clamps to page 1 using data-pages, "
                        "discards the out-of-range projection and reloads the real partial."
                    ),
                },
                indent=2,
            )
            + "\n"
        )
        await clamp_page.close()
        checks.append(
            "real backend preserves out-of-range page; real UI clamps filtered page to 1 "
            "via real partial requests, retains filters and updates URL"
        )
        await _page_errors_clean(m.diagnostics, "live-snapshot")
    finally:
        if not fake_context.is_closed():
            await m.close_context(fake_context)
    return checks


async def _case_live_deltas(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    snapshot = m.snapshot
    context, page = await _fake_context(
        m, "live-deltas", color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        markup_spec = m.fixtures["filters"]["markup"]
        markup_id = markup_spec["id"]
        markup_title = markup_spec["title"]
        markup_query = _query(
            f"/tasks/{TASK_A}",
            {**markup_spec["query"], "page": 1, "page_size": 50},
        )
        await page.goto(base + markup_query)
        await page.wait_for_load_state("load")
        await _source_count(page, 1)
        assert await page.evaluate("window.__matrixSources[0].url") == (
            f"/partials/tasks/{TASK_A}/stream"
        )
        await _emit(page, "open", {})
        await _emit(page, "snapshot", snapshot)
        await _wait_live(page, cursor=snapshot["snapshot_cursor"])
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        row = page.locator(f'#task-findings [data-finding-id="{markup_id}"]')
        assert await row.count() == 1
        assert (await row.locator(".finding-primary strong").inner_text()) == markup_title
        assert await row.locator("img").count() == 0
        assert await page.evaluate("window.liveAttack === undefined")
        checks.append("real findings partial renders stored markup finding as escaped text")

        original_finding = copy.deepcopy(
            next(item for item in snapshot["findings"] if item["id"] == markup_id)
        )
        assert original_finding["title"] == markup_title
        cursor = int(snapshot["snapshot_cursor"])
        revision = int(snapshot["current_data_revision"])
        replacement = copy.deepcopy(original_finding)
        replacement["title"] = "Live replacement title"
        m.diagnostics.expect_requestfailed(
            "live-deltas",
            f"/api/tasks/{TASK_A}/charts/",
            "accepted live update invalidates in-flight chart recovery request",
        )
        first_event = {
            "event": "new-finding",
            "task_id": TASK_A,
            "cursor": cursor + 1,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": revision + 1,
            "finding": replacement,
        }
        await _emit(page, "new-finding", first_event)
        await page.wait_for_function(
            "cursor => ArgusTaskLive.controller.inspect().cursor === cursor", arg=cursor + 1
        )
        state = await page.evaluate(
            """([id]) => ({
              count: ArgusTaskLive.controller.inspect().findings_count,
              ids: ArgusTaskLive.controller.inspect().finding_ids,
              title: ArgusTaskLive.controller.state.findings.get(id)?.title
            })""",
            [markup_id],
        )
        assert state["count"] == len(snapshot["findings"]), state
        assert state["ids"].count(markup_id) == 1, state
        assert state["title"] == "Live replacement title", state
        markup_event = {
            "event": "new-finding",
            "task_id": TASK_A,
            "cursor": cursor + 2,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": revision + 1,
            "finding": original_finding,
        }
        await _emit(page, "new-finding", markup_event)
        await page.wait_for_function(
            "cursor => ArgusTaskLive.controller.inspect().cursor === cursor", arg=cursor + 2
        )
        assert (
            await page.evaluate(
                "id => ArgusTaskLive.controller.state.findings.get(id)?.title", markup_id
            )
            == markup_title
        )
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        assert (await row.locator(".finding-primary strong").inner_text()) == markup_title
        assert await row.locator("img").count() == 0
        assert await page.evaluate("window.liveAttack === undefined")
        assert await page.locator(f"#task-findings [data-finding-id='{markup_id}']").count() == 1
        checks.append(
            "synthetic live finding frame replaces same real ID once and renders markup escaped"
        )

        duplicate = copy.deepcopy(markup_event)
        duplicate["finding"]["title"] = "Duplicate cursor ignored"
        await _emit(page, "new-finding", duplicate)
        stale_frame = copy.deepcopy(markup_event)
        stale_frame["cursor"] = cursor + 1
        stale_frame["finding"]["title"] = "Stale cursor ignored"
        await _emit(page, "new-finding", stale_frame)
        foreign = copy.deepcopy(markup_event)
        foreign["task_id"] = TASK_SIBLING
        foreign["cursor"] = cursor + 100
        foreign["finding"]["task_id"] = TASK_SIBLING
        foreign["finding"]["id"] = _canonical(403)
        await _emit(page, "new-finding", foreign)
        foreign_status = {
            "event": "task-status",
            "task_id": TASK_SIBLING,
            "cursor": cursor + 101,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": revision + 100,
            "status": "Failed",
            "allowed_actions": [],
            "can_export": False,
        }
        await _emit(page, "task-status", foreign_status)
        await page.wait_for_timeout(150)
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == cursor + 2
        assert (
            await page.evaluate(
                "id => ArgusTaskLive.controller.state.findings.get(id)?.title", markup_id
            )
            == markup_title
        )
        assert await page.evaluate("ArgusTaskLive.controller.inspect().findings_count") == len(
            snapshot["findings"]
        )
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        checks.append(
            "duplicate, out-of-order and foreign-task frames cannot advance cursor or mutate state"
        )

        disable_event = {
            "event": "task-status",
            "task_id": TASK_A,
            "cursor": cursor + 3,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": revision + 1,
            "status": "Failed",
            "allowed_actions": [],
            "can_export": False,
        }
        await _emit(page, "task-status", disable_event)
        await page.wait_for_function(
            """() => {
              const status = document.querySelector('#task-status');
              return status && status.dataset.status === 'Failed' &&
                status.dataset.canExport === 'false';
            }"""
        )
        assert await page.locator("#task-status .status-summary .badge").inner_text() == "Failed"
        assert await page.locator(".report-downloads").get_attribute("data-can-export") == "false"
        assert await page.locator(".report-downloads a[href]").count() == 0
        assert await page.locator('.report-downloads [aria-disabled="true"]').count() == 2
        assert await page.locator(".report-downloads .help-text").count() == 1
        enable_event = {
            "event": "task-status",
            "task_id": TASK_A,
            "cursor": cursor + 4,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": revision + 1,
            "status": "Completed",
            "allowed_actions": [],
            "can_export": True,
        }
        await _emit(page, "task-status", enable_event)
        await page.wait_for_function(
            """() => {
              const status = document.querySelector('#task-status');
              return status && status.dataset.status === 'Completed' &&
                status.dataset.canExport === 'true';
            }"""
        )
        anchors = await page.locator(".report-downloads a").evaluate_all(
            "els => els.map(el => el.getAttribute('href'))"
        )
        assert anchors == [
            f"/api/tasks/{TASK_A}/export?format=json",
            f"/api/tasks/{TASK_A}/export?format=csv",
        ], anchors
        assert await page.locator(".report-downloads .help-text").count() == 0
        older_status = copy.deepcopy(disable_event)
        older_status["cursor"] = cursor + 3
        await _emit(page, "task-status", older_status)
        await page.wait_for_timeout(150)
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == cursor + 4
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        checks.append(
            "authoritative can_export frames update links in order and ignore older frames"
        )
        await _page_errors_clean(m.diagnostics, "live-deltas")
    finally:
        await m.close_context(context)
    return checks


async def _case_live_fallback(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    snapshot = m.snapshot
    task_count = int(m.fixtures["task_finding_counts"][TASK_A])
    context, page = await _fake_context(
        m, "live-fallback", color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        requests: list[dict[str, Any]] = []
        page.on(
            "request",
            lambda request: requests.append(
                {
                    "url": m.diagnostics.clean_url(request.url),
                    "type": request.resource_type,
                }
            ),
        )
        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _source_count(page, 1)
        await _emit(page, "open", {})
        await _emit(page, "snapshot", snapshot)
        await _wait_live(page, cursor=snapshot["snapshot_cursor"])
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")

        holding = {"enabled": True}
        held_status = HeldRequests()
        held_findings = HeldRequests()
        held_charts = HeldRequests()
        held_analytics = HeldRequests()
        patterns = {
            "status": f"**/partials/tasks/{TASK_A}/status",
            "findings": f"**/partials/tasks/{TASK_A}/findings?**",
            "charts": f"**/partials/tasks/{TASK_A}/charts?**",
            "analytics": f"**/api/tasks/{TASK_A}/analytics",
        }
        holders = {
            "status": held_status,
            "findings": held_findings,
            "charts": held_charts,
            "analytics": held_analytics,
        }

        def route_handler(holder: HeldRequests) -> Any:
            async def handle(route: Any) -> None:
                if holding["enabled"]:
                    await holder.hold(route)
                else:
                    await route.continue_()

            return handle

        handlers = {name: route_handler(holder) for name, holder in holders.items()}
        for name, pattern in patterns.items():
            await page.route(pattern, handlers[name])
        await _emit(page, "error", {})
        await page.wait_for_function("() => ArgusTaskLive.controller.inspect().fallback === true")
        assert (
            await page.locator("[data-live-status]").get_attribute("data-live-state") == "fallback"
        )
        assert await page.evaluate("() => window.__matrixSources[0].closed === true")
        assert await page.evaluate(
            "() => ArgusTaskLive.controller.inspect().timers.reconnect === true"
        )
        for name in ("status", "findings", "charts", "analytics"):
            await holders[name].wait(1)
        fallback_requests = [item["url"] for item in requests]
        for fragment in (
            f"/partials/tasks/{TASK_A}/status",
            f"/partials/tasks/{TASK_A}/findings",
            f"/partials/tasks/{TASK_A}/charts",
            f"/api/tasks/{TASK_A}/analytics",
        ):
            assert any(fragment in url for url in fallback_requests), (fragment, requests)
        checks.append("disconnect triggers polling of real status/findings/charts/analytics routes")

        await _source_count(page, 2, seconds=8)
        await _emit(page, "open", {})
        assert await page.evaluate("ArgusTaskLive.controller.inspect().fallback") is True
        invalid = copy.deepcopy(snapshot)
        invalid.pop("can_export", None)
        await _emit(page, "snapshot", invalid)
        await _source_count(page, 3, seconds=10)
        assert await page.evaluate("ArgusTaskLive.controller.inspect().fallback") is True
        assert (
            await page.locator("[data-live-status]").get_attribute("data-live-state") == "fallback"
        )
        m.diagnostics.expect_requestfailed(
            "live-fallback",
            f"/api/tasks/{TASK_A}/analytics",
            "pre-snapshot analytics poll aborted by recovery snapshot invalidation",
        )
        await _emit(page, "open", {})
        holding["enabled"] = False
        lower = copy.deepcopy(snapshot)
        lower["snapshot_cursor"] = 2
        await _emit(page, "snapshot", lower)
        await _wait_live(page, cursor=2)
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["fallback"] is False and state["awaiting_snapshot"] is False
        assert state["timers"]["poll"] is False and state["timers"]["reconnect"] is False
        assert await page.locator("[data-live-status]").get_attribute("data-live-state") == "live"
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        checks.append("only a valid recovery snapshot stops fallback; invalid snapshot keeps it")

        await page.evaluate(
            """() => {
              const section = document.querySelector('.chart-section');
              section.dataset.matrixMarker = 'kept';
            }"""
        )
        baseline = len(requests)
        status_body = (
            held_status.items[0][2]
            .decode("utf-8")
            .replace('data-status="Completed"', 'data-status="Failed"')
            .replace('data-can-export="true"', 'data-can-export="false"')
        )
        await held_status.release(0, status_body)
        findings_body = (
            held_findings.items[0][2].decode("utf-8").replace("Finding 401", "STALE POLL ROW")
        )
        await held_findings.release(0, findings_body)
        analytics_payload = json.loads(held_analytics.items[0][2])
        analytics_payload["total_findings"] = 99999
        analytics_payload["unique_findings"] = 99999
        await held_analytics.release(0, json.dumps(analytics_payload))
        await held_charts.release(0)
        await page.wait_for_timeout(300)
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        assert await page.get_by_text("STALE POLL ROW", exact=False).count() == 0
        assert await page.locator(".chart-section").get_attribute("data-matrix-marker") == "kept"
        assert await _text(page, '[data-metric="total-findings"]') == str(task_count)
        assert (
            await page.locator("#task-findings [data-findings-projection]").get_attribute(
                "data-page"
            )
            == "1"
        )
        checks.append("late pre-snapshot status/findings/charts/analytics responses are discarded")

        await asyncio.sleep(2.4)
        after = [item["url"] for item in requests[baseline:]]
        poll_markers = (
            f"/partials/tasks/{TASK_A}/status",
            f"/partials/tasks/{TASK_A}/findings",
            f"/partials/tasks/{TASK_A}/charts",
            f"/api/tasks/{TASK_A}/analytics",
        )
        unexpected_polls = [url for url in after if any(marker in url for marker in poll_markers)]
        assert unexpected_polls == [], unexpected_polls
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["fallback"] is False and state["timers"]["poll"] is False
        checks.append("polling remains stopped after valid recovery snapshot")
        await _page_errors_clean(m.diagnostics, "live-fallback")
    finally:
        await m.close_context(context)
    return checks


def _corrupt_task_chart_files(chart_dir: Path) -> dict[str, Any]:
    summary: dict[str, Any] = {"deleted": [], "corrupted": []}
    for theme in ("dark", "light"):
        directory = chart_dir / "task" / TASK_A / theme
        for chart in CHART_NAMES:
            path = directory / f"{chart}.png"
            if theme == "dark":
                if path.exists():
                    path.unlink()
                    summary["deleted"].append(str(path.relative_to(chart_dir)))
            else:
                path.write_bytes(b"corrupt png cache")
                summary["corrupted"].append(str(path.relative_to(chart_dir)))
    return summary


async def _case_cache_recovery(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    chart_dir = m.chart_dir
    dark_dir = chart_dir / "task" / TASK_A / "dark"
    light_dir = chart_dir / "task" / TASK_A / "light"
    context = await m.new_context(color_scheme="dark", viewport={"width": 1440, "height": 1000})
    try:
        await context.add_init_script(
            "try { localStorage.setItem('argus-theme', 'dark'); } catch (_) {}"
        )
        page = await context.new_page()
        m.attach(page, "cache-recovery")
        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _wait_live(page)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        before_info = await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        before_verified = await _verify_chart_assets(
            context, base, chart_dir, dark_dir, "dark", f"task:{TASK_A}"
        )
        before_versions = [image["src"].split("v=")[-1] for image in before_info["images"]]
        assert before_versions == before_verified["versions"]
        corrupted = _corrupt_task_chart_files(chart_dir)
        assert len(corrupted["deleted"]) == 4 and len(corrupted["corrupted"]) == 4
        assert not any((dark_dir / f"{chart}.png").exists() for chart in CHART_NAMES)
        assert all(
            (light_dir / f"{chart}.png").read_bytes() == b"corrupt png cache"
            for chart in CHART_NAMES
        )
        png_responses: list[dict[str, Any]] = []

        def track_png(response: Any) -> None:
            if f"/api/tasks/{TASK_A}/charts/" in response.url and response.headers.get(
                "content-type", ""
            ).startswith("image/png"):
                png_responses.append(
                    {"url": m.diagnostics.clean_url(response.url), "status": response.status}
                )

        page.on("response", track_png)
        cursor_before = await page.evaluate("ArgusTaskLive.controller.inspect().cursor")
        async with page.expect_response(
            lambda response: (
                f"/partials/tasks/{TASK_A}/charts" in response.url and response.status == 200
            )
        ):
            await page.get_by_role("button", name="Retry charts", exact=True).click()
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        after_verified = await _verify_chart_assets(
            context, base, chart_dir, dark_dir, "dark", f"task:{TASK_A}"
        )
        assert after_verified["versions"] != before_versions, (
            before_versions,
            after_verified["versions"],
        )
        assert all(
            (dark_dir / f"{chart}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
            for chart in CHART_NAMES
        )
        assert all(
            (light_dir / f"{chart}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
            for chart in CHART_NAMES
        )
        assert len(png_responses) >= 4, png_responses
        assert all(item["status"] == 200 for item in png_responses), png_responses
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == cursor_before
        (m.evidence / "cache-recovery.json").write_text(
            json.dumps(
                {
                    "corrupted": corrupted,
                    "before_versions": before_versions,
                    "after_versions": after_verified["versions"],
                    "png_responses": png_responses,
                    "sse_cursor_unchanged": cursor_before,
                },
                indent=2,
            )
            + "\n"
        )
        checks.append(
            "deleted/corrupted PNGs regenerate through real charts partial and "
            "real PNG GETs without events"
        )
        await m.close_context(context)
    finally:
        if not context.is_closed():
            await m.close_context(context)

    failure_context, page = await _fake_context(
        m, "cache-recovery", color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        _corrupt_task_chart_files(chart_dir)
        failures = {"partial": True, "warm": True}
        partial_pattern = f"**/partials/tasks/{TASK_A}/charts?**"
        warm_pattern = f"**/api/tasks/{TASK_A}/charts/*"
        m.diagnostics.expect_http(
            "cache-recovery",
            f"/partials/tasks/{TASK_A}/charts",
            500,
            "controlled chart partial failure keeps pending state honest",
        )
        m.diagnostics.expect_http(
            "cache-recovery",
            f"/api/tasks/{TASK_A}/charts/port_distribution?theme=dark",
            500,
            "controlled warm PNG failure keeps pending state honest",
        )

        async def fail_partial(route: Any) -> None:
            if failures["partial"]:
                await route.fulfill(
                    status=500,
                    content_type="text/plain",
                    body="controlled chart partial failure",
                )
            else:
                await route.continue_()

        async def fail_warm(route: Any) -> None:
            url = route.request.url
            if (
                route.request.resource_type == "fetch"
                and "/charts/" in url
                and "?" in url
                and "v=" not in url
                and failures["warm"]
            ):
                await route.fulfill(
                    status=500,
                    content_type="text/plain",
                    body="controlled chart warm failure",
                )
            else:
                await route.continue_()

        await page.route(partial_pattern, fail_partial)
        await page.route(warm_pattern, fail_warm)
        stale_snapshot = copy.deepcopy(m.snapshot)
        stale_snapshot["artifact_input_revision"] = None
        await _source_count(page, 1)
        await _emit(page, "open", {})
        await _emit(page, "snapshot", stale_snapshot)
        await page.wait_for_function(
            """() => {
              const section = document.querySelector('.chart-section');
              const message = document.querySelector('[data-chart-message]');
              return section && section.dataset.chartsPending === 'true' &&
                section.querySelectorAll('.chart-card img').length === 0 &&
                message && !message.hidden &&
                message.textContent.includes('Charts are not ready');
            }""",
            timeout=15000,
        )
        pending_info = await _chart_info(page)
        assert pending_info["pending"] == "true" and pending_info["images"] == [], pending_info
        assert pending_info["scope"] == f"task:{TASK_A}"
        assert pending_info["theme"] == "dark"
        assert await page.get_by_role("button", name="Retry charts", exact=True).is_visible()
        await page.screenshot(path=str(m.evidence / "cache-still-pending.png"), full_page=True)
        checks.append(
            "failed regeneration keeps charts honestly pending with Retry and no stale images"
        )
        failures["partial"] = False
        failures["warm"] = False
        await page.unroute(partial_pattern, fail_partial)
        await page.unroute(warm_pattern, fail_warm)
        await page.get_by_role("button", name="Retry charts", exact=True).click()
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        await _verify_chart_assets(
            failure_context, base, chart_dir, dark_dir, "dark", f"task:{TASK_A}"
        )
        assert await page.locator("[data-chart-message]").is_hidden()
        assert await page.locator('[data-image-state="ready"]').count() == 4
        assert all(
            (dark_dir / f"{chart}.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
            for chart in CHART_NAMES
        )
        checks.append("Retry charts recovers real PNG cache and restores four ready images")
        await _page_errors_clean(m.diagnostics, "cache-recovery")
    finally:
        await m.close_context(failure_context)
    return checks


FETCH_LATE_SCRIPT = """(() => {
  const original = window.fetch;
  window.__matrixOldStarted = false;
  window.__matrixObsoleteResolve = null;
  window.__matrixObsoleteSignal = null;
  window.__matrixObsoleteBody = false;
  window.fetch = (url, options = {}) => {
    const parsed = new URL(url, location.href);
    if (parsed.pathname.endsWith('/charts/port_distribution') &&
        parsed.searchParams.get('theme') === __INITIAL__ &&
        !parsed.searchParams.has('v') &&
        !window.__matrixOldStarted) {
      window.__matrixOldStarted = true;
      window.__matrixObsoleteSignal = options.signal;
      return original(url, options).catch(error => {
        if (error.name !== 'AbortError') throw error;
        return new Promise(resolve => {
          window.__matrixObsoleteResolve = () => {
            const response = new Response(new Uint8Array(), {status: 200});
            response.arrayBuffer = async () => {
              window.__matrixObsoleteBody = true;
              return new ArrayBuffer(0);
            };
            resolve(response);
          };
        });
      });
    }
    return original(url, options);
  };
})();"""


async def _case_warm_theme_races(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    observations: list[dict[str, Any]] = []
    for initial, current in (("dark", "light"), ("light", "dark")):
        context = await m.new_context(
            color_scheme=initial, viewport={"width": 1440, "height": 1000}
        )
        try:
            await context.add_init_script(FAKE_SOURCE)
            await context.add_init_script(
                "try { localStorage.setItem('argus-theme', "
                + json.dumps(initial)
                + "); } catch (_) {}"
            )
            await context.add_init_script(
                FETCH_LATE_SCRIPT.replace("__INITIAL__", json.dumps(initial))
            )
            page = await context.new_page()
            m.attach(page, "warm-theme-races")
            partial_bodies: dict[str, str] = {}
            for theme in ("dark", "light"):
                response = await context.request.get(
                    base + f"/partials/tasks/{TASK_A}/charts?theme={theme}"
                )
                assert response.status == 200
                html = await response.text()
                mutated = re.sub(
                    r'data-artifact-input-revision="[^"]*"',
                    'data-artifact-input-revision=""',
                    html,
                )
                assert mutated != html
                partial_bodies[theme] = mutated
            state = WarmRaceState(initial, current, partial_bodies, m.diagnostics.clean_url)
            await page.route(f"**/partials/tasks/{TASK_A}/charts?**", state.serve_stale)
            page.on("requestfailed", state.mark_aborted)
            m.diagnostics.expect_requestfailed(
                "warm-theme-races",
                f"/api/tasks/{TASK_A}/charts/port_distribution?theme={initial}",
                "obsolete theme warm fetch intentionally aborted on theme change",
            )
            await page.route(f"**/api/tasks/{TASK_A}/charts/*", state.hold_charts)
            await page.goto(base + f"/tasks/{TASK_A}?theme={initial}")
            await page.wait_for_load_state("load")
            await _source_count(page, 1)
            snapshot = copy.deepcopy(m.snapshot)
            snapshot["snapshot_cursor"] = 10
            snapshot["artifact_input_revision"] = None
            await _emit(page, "open", {})
            await _emit(page, "snapshot", snapshot)
            await _wait_live(page, cursor=10)
            await asyncio.wait_for(state.old_arrived.wait(), 15)
            assert not state.aborted.is_set()
            await page.wait_for_function(
                """([initial]) => {
                  const section = document.querySelector('.chart-section');
                  return section && section.dataset.chartTheme === initial &&
                    section.dataset.chartsPending === 'true' &&
                    section.querySelectorAll('.chart-card img').length === 0;
                }""",
                arg=[initial],
            )
            await page.get_by_role("button", name=f"Use {current} theme", exact=True).click()
            await asyncio.wait_for(state.aborted.wait(), 10)
            state.release_old.set()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(state.old_closed.wait(), 5)
            await asyncio.wait_for(state.new_arrived.wait(), 10)
            await page.wait_for_function(
                """([current]) => {
                  const section = document.querySelector('.chart-section');
                  return document.documentElement.dataset.theme === current &&
                    section && section.dataset.chartTheme === current &&
                    section.dataset.chartsPending === 'true' &&
                    section.querySelectorAll('.chart-card img').length === 0;
                }""",
                arg=[current],
            )
            await page.wait_for_function("""() => window.__matrixObsoleteResolve !== null""")
            assert await page.evaluate("window.__matrixObsoleteSignal.aborted === true")
            await page.evaluate("() => window.__matrixObsoleteResolve()")
            await page.wait_for_function("() => window.__matrixObsoleteBody === true")
            await page.wait_for_timeout(150)
            assert await page.locator("html").get_attribute("data-theme") == current
            assert await page.locator(".chart-section").get_attribute("data-chart-theme") == current
            assert (
                await page.locator(".chart-section").get_attribute("data-charts-pending") == "true"
            )
            state_mid = await page.evaluate("ArgusTaskLive.controller.inspect()")
            assert state_mid["recovering_charts"] is True, state_mid
            assert state_mid["timers"]["recovery"] is False, state_mid
            assert state_mid["cursor"] == 10 and state_mid["fallback"] is False, state_mid
            current_before = sum(f"theme={current}" in url for url in state.warm_requests)
            assert current_before == 1, state.warm_requests
            state.stale_partials["enabled"] = False
            new_route = state.held["new"]
            assert new_route is not None
            await new_route.continue_()
            await _wait_charts_ready(page, current, expected_scope=f"task:{TASK_A}", seconds=30)
            await _verify_chart_assets(
                context,
                base,
                m.chart_dir,
                m.chart_dir / "task" / TASK_A / current,
                current,
                f"task:{TASK_A}",
            )
            assert await page.locator("html").get_attribute("data-theme") == current
            assert await page.locator(".chart-section").get_attribute("data-chart-theme") == current
            state_after = await page.evaluate("ArgusTaskLive.controller.inspect()")
            assert state_after["recovering_charts"] is False, state_after
            assert state_after["fallback"] is False and state_after["cursor"] == 10
            assert state_after["stopped"] is False
            current_after = sum(f"theme={current}" in url for url in state.warm_requests)
            assert current_after == 4, state.warm_requests
            initial_after = sum(f"theme={initial}" in url for url in state.warm_requests)
            assert initial_after == 1, state.warm_requests
            observations.append(
                {
                    "initial": initial,
                    "current": current,
                    "old_wire_aborted": True,
                    "late_old_completion_replayed": True,
                    "state_while_current_png_held": state_mid,
                    "final_state": state_after,
                    "warm_requests": state.warm_requests,
                }
            )
            checks.append(
                initial
                + "->"
                + current
                + ": obsolete warm abort, new progress, late completion harmless"
            )
            await m.close_context(context)
        finally:
            if not context.is_closed():
                await m.close_context(context)
    (m.evidence / "theme-warm-lifecycle.json").write_text(json.dumps(observations, indent=2) + "\n")
    await _page_errors_clean(m.diagnostics, "warm-theme-races")
    return checks


ES_PROBE = """(() => {
  const Native = window.EventSource;
  window.__matrixNativeSources = [];
  window.EventSource = class extends Native {
    constructor(url, config) {
      super(url, config);
      window.__matrixNativeSources.push(this);
    }
  };
})();"""


async def _case_navigation(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    snapshot = m.snapshot
    context, page = await _fake_context(
        m, "navigation", color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await page.goto(base + f"/tasks/{TASK_A}")
        await page.wait_for_load_state("load")
        await _source_count(page, 1)
        clone = copy.deepcopy(snapshot)
        clone["snapshot_cursor"] = 10
        await _emit(page, "open", {})
        await _emit(page, "snapshot", clone)
        await _wait_live(page, cursor=10)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        await page.evaluate(
            """() => {
              document.querySelector('#task-findings [data-findings-projection]')
                .dataset.matrixMarker = 'kept';
            }"""
        )
        pattern = f"**/partials/tasks/{TASK_A}/findings?**"
        held = HeldRequests()
        await page.route(pattern, held.hold)
        await page.evaluate("() => { void ArgusReports.refreshFindings(); }")
        await held.wait(1)
        await _emit(page, "error", {})
        await page.wait_for_function("() => ArgusTaskLive.controller.inspect().fallback === true")
        await held.wait(2, seconds=5)
        assert await page.evaluate("window.__matrixSources[0].closed === true")
        m.diagnostics.expect_requestfailed(
            "navigation",
            f"/partials/tasks/{TASK_A}/charts",
            "in-flight fallback poll chart request aborted by pagehide/pageshow transition",
        )
        m.diagnostics.expect_requestfailed(
            "navigation",
            f"/api/tasks/{TASK_A}/analytics",
            "in-flight fallback analytics poll aborted by pagehide stop",
        )
        await page.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pagehide'))")
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["stopped"] is True, state
        assert not any(state["timers"].values()), state
        assert state["fallback"] is False, state
        assert await page.evaluate("window.__matrixSources.every(source => source.closed === true)")
        assert await page.evaluate("ArgusReports.coordinator.active.size === 0")
        cursor = state["cursor"]
        queued = {
            "event": "task-status",
            "task_id": TASK_A,
            "cursor": int(cursor) + 500,
            "timestamp": snapshot["timestamp"],
            "current_data_revision": int(snapshot["current_data_revision"]) + 500,
            "status": "Failed",
            "allowed_actions": [],
            "can_export": False,
        }
        await _emit(page, "task-status", queued)
        await _emit(page, "task-status", queued, index=0)
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == cursor
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        await held.release_pending()
        await page.wait_for_timeout(200)
        marker = await page.evaluate(
            """() => document.querySelector('#task-findings [data-findings-projection]')
              ?.dataset.matrixMarker || null"""
        )
        assert marker == "kept", marker
        assert await page.locator("#task-status").get_attribute("data-status") == "Completed"
        assert await page.locator("#task-status").get_attribute("data-can-export") == "true"
        await page.unroute(pattern, held.hold)
        checks.append(
            "pagehide closes fake SSE source and timers, invalidates coordinator "
            "and ignores queued callbacks"
        )

        await page.evaluate(
            "() => window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}))"
        )
        await _source_count(page, 2, seconds=8)
        await _emit(page, "open", {})
        resumed = copy.deepcopy(snapshot)
        resumed["snapshot_cursor"] = 4
        await _emit(page, "snapshot", resumed)
        await _wait_live(page, cursor=4)
        await _wait_reconcile_idle(page)
        await _wait_findings_settled(page, "#task-findings", page_number=1)
        await _wait_charts_ready(page, "dark", expected_scope=f"task:{TASK_A}")
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["stopped"] is False and state["cursor"] == 4
        assert state["fallback"] is False and state["awaiting_snapshot"] is False
        assert await page.evaluate("window.__matrixSources[1].closed === false")
        assert await page.locator("#task-findings [data-finding-id]").count() == 50
        assert await page.locator("[data-findings-message]").is_hidden()
        checks.append("persisted pageshow restarts the stream and reinstalls the recovery snapshot")
        await _page_errors_clean(m.diagnostics, "navigation")
        await m.close_context(context)
    finally:
        if not context.is_closed():
            await m.close_context(context)

    native_context = await m.new_context(
        color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    try:
        await native_context.add_init_script(ES_PROBE)
        native_page = await native_context.new_page()
        m.attach(native_page, "navigation")
        await native_page.goto(base + f"/tasks/{TASK_A}")
        await native_page.wait_for_load_state("load")
        await _wait_live(native_page, cursor=snapshot["snapshot_cursor"])
        await _wait_reconcile_idle(native_page)
        await _wait_findings_settled(native_page, "#task-findings", page_number=1)
        await _wait_charts_ready(native_page, "dark", expected_scope=f"task:{TASK_A}")
        await native_page.evaluate(
            """() => {
              window.addEventListener('pagehide', () => {
                const sources = window.__matrixNativeSources || [];
                const controller = window.ArgusTaskLive && window.ArgusTaskLive.controller;
                sessionStorage.setItem('__matrixNavProbe', JSON.stringify({
                  source_count: sources.length,
                  source_states: sources.map(source => source.readyState),
                  controller: controller ? controller.inspect() : null
                }));
              });
            }"""
        )
        await native_page.goto(base + "/projects")
        await native_page.wait_for_load_state("load")
        raw_probe = await native_page.evaluate("sessionStorage.getItem('__matrixNavProbe')")
        probe = json.loads(raw_probe) if raw_probe else {}
        assert probe, "browser did not retain navigation probe"
        controller = probe["controller"]
        assert controller["stopped"] is True, probe
        assert not any(controller["timers"].values()), probe
        assert probe["source_count"] >= 1, probe
        assert all(state == 2 for state in probe["source_states"]), probe
        assert native_page.url == base + "/projects"
        checks.append("real browser navigation closes native EventSource and all task timers")
        await _page_errors_clean(m.diagnostics, "navigation")
        await m.close_context(native_context)
    finally:
        if not native_context.is_closed():
            await m.close_context(native_context)
    return checks


async def _case_observability(m: Matrix) -> list[str]:
    checks: list[str] = []
    base = m.origin
    shots: list[str] = []
    routes = (
        ("dashboard", "/"),
        ("projects", "/projects"),
        ("project-detail", f"/projects/{PROJECT_B}"),
        ("task-detail", f"/tasks/{TASK_A}?page=2&page_size=10"),
        ("templates", "/templates"),
    )
    for theme in ("dark", "light"):
        context = await m.new_context(color_scheme=theme, viewport={"width": 1440, "height": 1000})
        try:
            await context.add_init_script(
                "try { localStorage.setItem('argus-theme', "
                + json.dumps(theme)
                + "); } catch (_) {}"
            )
            page = await context.new_page()
            m.attach(page, "observability")
            for width, height in ((1440, 1000), (390, 844)):
                await page.set_viewport_size({"width": width, "height": height})
                for scope_name, path in routes:
                    target = path
                    if scope_name in {"dashboard", "project-detail", "task-detail"}:
                        separator = "&" if "?" in target else "?"
                        target = target + separator + "theme=" + theme
                    await page.goto(base + target)
                    await page.wait_for_load_state("load")
                    assert await page.locator("html").get_attribute("data-theme") == theme
                    if scope_name == "task-detail":
                        await _wait_live(page)
                        await _wait_reconcile_idle(page)
                        await _wait_findings_settled(page, "#task-findings", page_number=2)
                    if scope_name == "dashboard":
                        await _wait_charts_ready(page, theme, expected_scope="global")
                    elif scope_name == "project-detail":
                        await _wait_charts_ready(page, theme, expected_scope=f"project:{PROJECT_B}")
                    elif scope_name == "task-detail":
                        await _wait_charts_ready(page, theme, expected_scope=f"task:{TASK_A}")
                    assert await page.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth"
                    ), (scope_name, theme, width)
                    filename = f"observability-{scope_name}-{theme}-{width}.png"
                    await page.screenshot(path=str(m.evidence / filename), full_page=True)
                    shots.append(filename)
            await m.close_context(context)
        finally:
            if not context.is_closed():
                await m.close_context(context)
    checks.append(
        f"captured {len(shots)} both-theme desktop/390px screenshots across all five routes"
    )
    classification = m.diagnostics.classify()
    assert classification["pageerrors"] == [], classification["pageerrors"]
    assert classification["unexpected_console"] == [], classification["unexpected_console"]
    assert classification["unexpected_chart_failures"] == [], classification[
        "unexpected_chart_failures"
    ]
    assert classification["unexpected_requestfailed"] == [], classification[
        "unexpected_requestfailed"
    ]
    assert classification["unexpected_responses"] == [], classification["unexpected_responses"]
    (m.evidence / "diagnostics.json").write_text(json.dumps(classification, indent=2) + "\n")
    checks.append(
        "zero unexpected browser console, uncaught pageerror, failed chart request or HTTP errors"
    )
    checks.append(
        f"documented {len(classification['expected_console'])} intentional expected console "
        f"diagnostics and {len(classification['expected_chart_failures'])} expected chart failures"
    )
    return checks


CASE_RUNNERS: dict[str, Any] = {
    "project-record-create": project_record_cases.create,
    "page-scopes": _case_page_scopes,
    "template-inventory": _case_template_inventory,
    "filters-pagination": _case_filters_pagination,
    "projection-races": _case_projection_races,
    "theme-charts": _case_theme_charts,
    "exports": _case_exports,
    "live-snapshot": _case_live_snapshot,
    "live-deltas": _case_live_deltas,
    "live-fallback": _case_live_fallback,
    "cache-recovery": _case_cache_recovery,
    "warm-theme-races": _case_warm_theme_races,
    "navigation": _case_navigation,
    "observability": _case_observability,
    "project-record-edit": project_record_cases.edit,
    "project-record-errors": project_record_cases.errors,
}


async def _seed_reporting_fixture(matrix: Matrix) -> None:
    matrix.fixtures = await asyncio.to_thread(matrix.fixture_action, "seed")
    base_url, evidence = matrix.base_url, matrix.evidence
    captured = await _capture_snapshot(base_url, TASK_A)
    if captured["event"] != "snapshot":
        raise RuntimeError("Real stream first frame was not a snapshot event")
    (evidence / "real-snapshot-http.json").write_text(
        json.dumps(
            {
                "status": captured["status"],
                "content_type": captured["headers"].get("content-type"),
                "cache_control": captured["headers"].get("cache-control"),
                "event": captured["event"],
                "task_id": captured["payload"].get("task_id"),
                "snapshot_cursor": captured["payload"].get("snapshot_cursor"),
                "findings_count": len(captured["payload"].get("findings", [])),
                "steps_count": len(captured["payload"].get("steps", [])),
            },
            indent=2,
        )
        + "\n"
    )
    matrix.snapshot = captured["payload"]


async def run_real_matrix(
    base_url: str,
    evidence_path: str,
    *,
    chart_directory: str,
    fixture_action: Callable[..., dict[str, Any]],
) -> int:
    """Execute the real-app reporting and project record cases and return the count."""
    evidence = Path(evidence_path)
    await asyncio.to_thread(_prepare_evidence_layout, evidence)
    cases_dir = evidence / "cases"
    chart_dir = Path(chart_directory)
    playwright_module = _pw()
    async with playwright_module.async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            executable_path="/usr/bin/chromium", headless=True
        )
        diagnostics = Diagnostics(base_url)
        results: list[dict[str, Any]] = []
        try:
            matrix = Matrix(
                base_url=base_url,
                evidence=evidence,
                fixtures={},
                chart_dir=chart_dir,
                browser=browser,
                diagnostics=diagnostics,
                snapshot={},
                fixture_action=fixture_action,
            )
            executed = 0
            for name, description in CASES:
                try:
                    if not matrix.fixtures and name != "project-record-create":
                        await _seed_reporting_fixture(matrix)
                    checks = await CASE_RUNNERS[name](matrix)
                except Exception as error:
                    failure = {
                        "name": name,
                        "description": description,
                        "status": "failed",
                        "error": f"{type(error).__name__}: {error}",
                        "traceback": traceback.format_exc(),
                        "checks": matrix.case_checks.get(name, []),
                    }
                    (cases_dir / f"{name}.json").write_text(json.dumps(failure, indent=2) + "\n")
                    raise RuntimeError(f"Browser case {name} failed: {failure['error']}") from error
                if not checks:
                    raise RuntimeError(f"Browser case {name} produced no checks")
                result = {
                    "name": name,
                    "description": description,
                    "status": "passed",
                    "checks": checks,
                }
                results.append(result)
                executed += 1
                matrix.case_checks[name] = checks
                (cases_dir / f"{name}.json").write_text(json.dumps(result, indent=2) + "\n")
                (evidence / "browser-cases.json").write_text(
                    json.dumps(
                        {
                            "executed": executed,
                            "cases": results,
                        },
                        indent=2,
                    )
                    + "\n"
                )
            classification = diagnostics.classify()
            assert classification["pageerrors"] == [], classification["pageerrors"]
            assert classification["unexpected_console"] == [], classification["unexpected_console"]
            assert classification["unexpected_chart_failures"] == [], classification[
                "unexpected_chart_failures"
            ]
            assert classification["unexpected_requestfailed"] == [], classification[
                "unexpected_requestfailed"
            ]
            assert classification["unexpected_responses"] == [], classification[
                "unexpected_responses"
            ]
            expected_summary = []
            seen_reasons: set[tuple[str, str, str]] = set()
            for entry in (
                classification["expected_console"]
                + classification["expected_chart_failures"]
                + classification["expected_requestfailed"]
            ):
                key = (
                    str(entry.get("case")),
                    str(entry.get("url", "")),
                    str(entry.get("reason", "")),
                )
                if key not in seen_reasons:
                    seen_reasons.add(key)
                    expected_summary.append(
                        {
                            "case": entry.get("case"),
                            "url": entry.get("url"),
                            "reason": entry.get("reason"),
                        }
                    )
            summary = {
                "source": "isolated real-app fixture stack",
                "cases_requested": [name for name, _ in CASES],
                "cases_passed": executed,
                "cases": results,
                "seeded_totals": {
                    "projects": matrix.fixtures["projects"],
                    "tasks": matrix.fixtures["tasks"],
                    "findings": matrix.fixtures["findings"],
                    "base_findings": matrix.fixtures.get("base_findings"),
                    "extra_findings": matrix.fixtures.get("extra_findings"),
                },
                "fixture_ids": {
                    "project_a": PROJECT_A,
                    "project_b": PROJECT_B,
                    "project_empty": PROJECT_EMPTY,
                    "task_a": TASK_A,
                    "task_sibling": TASK_SIBLING,
                    "task_b": TASK_B,
                },
                "screenshots": await asyncio.to_thread(_observability_screenshot_names, evidence),
                "diagnostics": {
                    "expected_console": len(classification["expected_console"]),
                    "unexpected_console": len(classification["unexpected_console"]),
                    "pageerrors": len(classification["pageerrors"]),
                    "expected_chart_failures": len(classification["expected_chart_failures"]),
                    "unexpected_chart_failures": len(classification["unexpected_chart_failures"]),
                    "expected_requestfailed": len(classification["expected_requestfailed"]),
                    "unexpected_requestfailed": len(classification["unexpected_requestfailed"]),
                    "unexpected_http_responses": len(classification["unexpected_responses"]),
                },
                "expected_diagnostics": expected_summary,
                "contract_observations": _contract_observations(evidence),
            }
            (evidence / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
            return executed
        finally:
            diagnostics.suspended = True
            with contextlib.suppress(Exception):
                await browser.close()
