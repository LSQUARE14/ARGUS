"""Row3.5 real-browser protocol/race checks against the isolated tests-only server.

Usage: host-venv/python tests/browser/run_phase3_interactions.py BASE_URL /tmp/evidence
Controlled replay changes transport ordering, not application runtime or backend contracts.
"""

import asyncio
import csv
import json
import sys
from pathlib import Path

TASK = "/tasks/00000000-0000-0000-0000-0000000000c9"
PROJECT = "/projects/00000000-0000-0000-0000-000000000066"
EMPTY = "/projects/00000000-0000-0000-0000-000000000067"


class HeldResponses:
    """Fetch real fixture responses, then release them on explicit event barriers."""

    def __init__(self) -> None:
        self.responses: list[tuple] = []
        self.arrived = asyncio.Condition()

    async def hold(self, route: object) -> None:
        response = await route.fetch()
        body = await response.body()
        async with self.arrived:
            self.responses.append((route, response, body))
            self.arrived.notify_all()

    async def hold_ajax(self, route: object) -> None:
        if route.request.resource_type in {"fetch", "xhr"}:
            await self.hold(route)
        else:
            await route.continue_()

    async def hold_ineligible(self, route: object) -> None:
        separator = "&" if "?" in route.request.url else "?"
        response = await route.fetch(url=route.request.url + separator + "ineligible=true")
        async with self.arrived:
            self.responses.append((route, response, await response.body()))
            self.arrived.notify_all()

    async def wait(self, count: int) -> None:
        async with self.arrived:
            await asyncio.wait_for(self.arrived.wait_for(lambda: len(self.responses) >= count), 15)

    async def release(self, index: int, body: bytes | str | None = None) -> None:
        route, response, original = self.responses[index]
        await route.fulfill(response=response, body=original if body is None else body)


async def submit(page: object, query: str) -> None:
    await page.locator(".findings-filters").evaluate(
        "(form, q) => { form.elements.q.value=q; form.requestSubmit(); }", query
    )


async def filter_checks(page: object, base: str) -> list[str]:
    from playwright.async_api import expect

    checks = []
    await page.goto(base + TASK + "?tool=nmap&severity=high&page=2&page_size=1")
    await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
    await submit(page, "host")
    await expect(page.locator("[data-findings-projection]")).to_have_attribute("data-page", "1")
    assert "tool=nmap" in page.url and "severity=high" in page.url and "q=host" in page.url
    await page.get_by_role("link", name="Next", exact=True).click()
    await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
    assert "page=2" in page.url and "q=host" in page.url and "page_size=1" in page.url
    await page.get_by_label("Severity", exact=True).select_option("low")
    await expect(page.get_by_role("heading", name="No findings to display")).to_be_visible()
    assert "page=1" in page.url and "tool=nmap" in page.url and "q=host" in page.url
    await page.go_back()
    await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
    await expect(page.get_by_label("Severity", exact=True)).to_have_value("high")
    checks.append(
        "combined task filters, retained sibling parameters/page size, reset page and browser Back"
    )

    held = HeldResponses()
    pattern = "**/partials/tasks/*/findings?**"
    await page.route(pattern, held.hold)
    await page.evaluate("""() => {
      window.fixtureLoads=0;
      document.addEventListener('htmx:afterRequest', e => {
        if (e.detail.pathInfo.requestPath.includes('/findings')) window.fixtureLoads++;
      });
    }""")
    await submit(page, "host-401")
    await held.wait(1)
    await submit(page, "host-402")
    await held.wait(2)
    await held.release(0)
    await page.wait_for_function("window.fixtureLoads >= 1")
    await expect(page.locator("[data-findings-projection]")).to_have_attribute("aria-busy", "true")
    await expect(page.locator("[data-findings-message]")).to_have_text("Loading findings…")
    assert "q=host-402" in page.url
    await held.release(1)
    await expect(page.locator("[data-findings-projection]")).not_to_have_attribute(
        "aria-busy", "true"
    )
    await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
    await expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_have_count(0)
    checks.append(
        "obsolete HTMX completion cannot clear newer loading, URL intent or selected findings"
    )

    await submit(page, "host-401")
    await held.wait(3)
    await submit(page, "host-402")
    await held.wait(4)
    await held.release(3, '<section id="task-findings">Incomplete fixture response</section>')
    await expect(page.locator("[data-findings-message]")).to_have_text(
        "Incomplete reporting response"
    )
    await held.release(2)
    await page.wait_for_function("window.fixtureLoads >= 4")
    await expect(page.locator("[data-findings-message]")).to_have_text(
        "Incomplete reporting response"
    )
    assert "q=host-402" in page.url
    await page.unroute(pattern, held.hold)
    await submit(page, "host-402")
    await expect(page.locator("[data-findings-message]")).to_be_hidden()
    checks.append("late old success cannot clear a newer error; current filtered refresh recovers")
    baseline = await page.evaluate("window.fixtureLoads")
    debounce = HeldResponses()
    await page.route(pattern, debounce.hold)
    await submit(page, "host-401")
    await debounce.wait(1)
    assert await page.locator(".findings-filters").evaluate("""form => {
      const old=ArgusReports.coordinator.active.get('findings');
      form.elements.q.value='host-402';
      form.elements.q.dispatchEvent(new Event('input',{bubbles:true}));
      const invalidated=!ArgusReports.coordinator.current(old);
      form.requestSubmit(); return invalidated;
    }""")
    await debounce.wait(2)
    await debounce.release(1)
    await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
    await debounce.release(0)
    await page.wait_for_function("count=>window.fixtureLoads >= count", arg=baseline + 2)
    await expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_have_count(0)
    await page.unroute(pattern, debounce.hold)
    checks.append("typing invalidates old findings immediately inside the search debounce window")
    return checks


async def global_paging(page: object, base: str) -> str:
    from playwright.async_api import expect

    await page.goto(base + "/?page=2")
    # Force old fetches to finish: correctness must not depend on physical cancellation.
    await page.evaluate("""() => {
      const original=window.fetch; window.fixtureFetchBodies=0;
      window.fetch=async (url, options={}) => {
        const response=await original(url, {...options, signal:undefined});
        await response.clone().arrayBuffer(); window.fixtureFetchBodies++; return response;
      };
    }""")
    held = HeldResponses()

    async def handle(route: object) -> None:
        if route.request.resource_type == "fetch":
            await held.hold(route)
        else:
            await route.continue_()

    await page.route(base + "/?**", handle)
    await page.get_by_role("link", name="Previous", exact=True).click()
    await held.wait(1)
    await page.get_by_role("link", name="Next", exact=True).click()
    await held.wait(2)
    await held.release(1)
    await expect(page.get_by_role("cell", name="Finding 405", exact=False)).to_be_visible()
    await held.release(0)
    await page.wait_for_function(
        "!document.querySelector('[data-findings-projection]').hasAttribute('aria-busy')"
    )
    await page.wait_for_function("window.fixtureFetchBodies >= 2")
    await expect(page.get_by_role("cell", name="Finding 405", exact=False)).to_be_visible()
    await expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_have_count(0)
    assert "page=3" in page.url
    await page.unroute(base + "/?**", handle)
    return (
        "global paging ignores deliberately late full-page response without replacing scope or URL"
    )


async def chart_races(page: object, base: str) -> list[str]:
    from playwright.async_api import expect

    checks = []
    for path in ("/?page=2", PROJECT, TASK + "?q=host&page_size=1"):
        separator = "&" if "?" in path else "?"
        await page.goto(base + path + separator + "charts_ready=true&theme=dark")
        await page.evaluate("localStorage.setItem('argus-theme','dark')")
        await page.reload()
        await page.wait_for_function(
            "[...document.querySelectorAll('.chart-card img')]"
            ".every(i=>i.complete && i.naturalWidth>0)"
        )
        await page.locator("h1").evaluate("el=>el.dataset.fixturePreserved='yes'")
        if path.startswith("/tasks"):
            await page.get_by_label("Search findings").evaluate("el=>el.value='unsubmitted intent'")
            await page.evaluate("""() => { window.fixtureChartLoads=0;
              document.addEventListener('htmx:afterRequest', e => {
                if(e.detail.pathInfo.requestPath.includes('/charts')) window.fixtureChartLoads++;
              }); }""")
        else:
            await page.evaluate("""() => { const f=window.fetch; window.fixtureFetchBodies=0;
              window.fetch=async (url,o={})=>{
                const response=await f(url,{...o,signal:undefined});
                await response.clone().arrayBuffer(); window.fixtureFetchBodies++; return response;
              }; }""")
        held = HeldResponses()

        hold_chart = held.hold_ajax

        pattern = (
            "**/partials/tasks/*/charts?**"
            if path.startswith("/tasks")
            else base + path.split("?")[0] + "?**"
        )
        await page.route(pattern, hold_chart)
        await page.get_by_role("button", name="Use light theme").click()
        await held.wait(1)
        await page.get_by_role("button", name="Use dark theme").click()
        await held.wait(2)
        await held.release(1)
        await expect(page.locator(".chart-section")).not_to_have_attribute("aria-busy", "true")
        await held.release(0)
        await page.wait_for_function(
            "window.fixtureChartLoads >= 2"
            if path.startswith("/tasks")
            else "window.fixtureFetchBodies >= 2"
        )
        await expect(page.locator(".chart-section")).to_have_attribute("data-chart-theme", "dark")
        await expect(page.locator(".chart-card img")).to_have_count(4)
        for image in await page.locator(".chart-card img").all():
            assert "theme=dark" in await image.get_attribute("src")
            assert "v=707" in await image.get_attribute("src")
        assert await page.locator("h1").get_attribute("data-fixture-preserved") == "yes"
        if path.startswith("/tasks"):
            await expect(page.get_by_label("Search findings")).to_have_value("unsubmitted intent")
        await page.unroute(pattern, hold_chart)
        checks.append("theme race retains exact scope/cache URLs and surrounding intent: " + path)

    await page.goto(base + TASK + "?charts_ready=true&charts_stale=true")
    await expect(page.locator(".chart-section")).to_have_attribute("data-charts-pending", "true")
    await expect(page.locator(".chart-card img")).to_have_count(0)
    await page.evaluate("ArgusReports.markRevision(10)")
    await page.get_by_role("button", name="Retry charts").click()
    await expect(page.locator("[data-chart-message]")).to_contain_text(
        "Waiting for current chart data"
    )
    await expect(page.locator(".chart-section")).to_have_attribute(
        "data-current-data-revision", "10"
    )
    await expect(page.locator(".chart-card img")).to_have_count(0)
    checks.append(
        "old artifact and lower data revision stay pending independently of cache version"
    )
    return checks


async def image_states(page: object, base: str, evidence: Path) -> str:
    from playwright.async_api import expect

    held = HeldResponses()
    pattern = "**/api/tasks/*/charts/**"
    await page.route(pattern, held.hold)
    await page.goto(base + TASK + "?charts_ready=true", wait_until="domcontentloaded")
    await held.wait(4)
    await expect(page.locator('[data-image-state="loading"]')).to_have_count(4)
    for index in range(3):
        await held.release(index)
    await held.release(3, b"intentional fixture invalid PNG")
    await expect(page.locator('[data-image-state="error"]')).to_have_count(1)
    await expect(
        page.get_by_text("Chart unavailable. Retry charts to recover.", exact=True)
    ).to_be_visible()
    await page.screenshot(path=str(evidence / "chart-error.png"), full_page=True)
    await page.unroute(pattern, held.hold)
    await page.get_by_role("button", name="Retry charts").click()
    await expect(page.locator('[data-image-state="ready"]')).to_have_count(4)
    for image in await page.locator(".chart-card img").all():
        await expect(image).to_be_visible()
        await expect(image).to_have_css("opacity", "1")
        assert await image.evaluate("el=>el.complete && el.naturalWidth>0")
    return "real image loading, deliberate invalid PNG error and Retry charts recovery"


async def downloads(page: object, base: str, evidence: Path) -> list[str]:
    from playwright.async_api import expect

    checks = []
    for name, path, expected_count in (
        ("task", TASK, 2),
        ("project", PROJECT, 2),
        ("empty-project", EMPTY, 0),
    ):
        await page.goto(base + path)
        for format in ("json", "csv"):
            async with page.expect_download() as download_event:
                await page.get_by_role("link", name=format.upper(), exact=True).click()
            download = await download_event.value
            target = evidence / f"{name}.{format}"
            await download.save_as(target)
            assert download.suggested_filename.endswith("." + format)
            if format == "json":
                assert len(json.loads(target.read_text())) == expected_count
            else:
                with target.open(newline="") as source:
                    assert len(list(csv.DictReader(source))) == expected_count
        checks.append(name + " downloads real JSON and CSV with scoped fixture rows")
    for path in (
        "/projects/00000000-0000-0000-0000-000000000065",
        "/tasks/00000000-0000-0000-0000-0000000000ca",
    ):
        await page.goto(base + path)
        await expect(page.locator('.report-downloads [aria-disabled="true"]')).to_have_count(2)
        await expect(page.locator(".report-downloads a[href]")).to_have_count(0)
    checks.append("active-child project and nonterminal task expose no usable export links")
    for kind, path, partial in (
        ("task", TASK, "/partials" + TASK + "/status"),
        ("project", PROJECT, PROJECT),
    ):
        await page.goto(base + path)
        await page.locator("h1").evaluate("el=>el.dataset.fixturePreserved='yes'")

        async def conflict(route: object) -> None:
            await route.fulfill(
                status=409, content_type="application/json", body='{"detail":"Ineligible"}'
            )

        pending = HeldResponses()

        availability = pending.hold_ineligible

        export_pattern = "**/api/" + kind + "s/*/export?**"
        await page.route(export_pattern, conflict)
        await page.route(base + partial + "*", availability)
        await page.get_by_role("link", name="JSON", exact=True).click()
        await pending.wait(1)
        await expect(page.locator(".report-downloads a[href]")).to_have_count(0)
        await expect(page.locator("#report-feedback")).to_have_text(
            "Report eligibility changed. Refreshing availability…"
        )
        await pending.release(0)
        await expect(page.locator(".report-downloads")).to_have_attribute(
            "data-can-export", "false"
        )
        await expect(page.locator("#report-feedback")).to_contain_text("availability refreshed")
        assert await page.locator("h1").get_attribute("data-fixture-preserved") == "yes"
        await page.unroute(export_pattern, conflict)
        await page.unroute(base + partial + "*", availability)
        checks.append(
            kind + "409 blocks stale links and refreshes authoritative false without replacing page"
        )
    return checks


async def fallback_checks(browser: object, base: str) -> str:
    from playwright.async_api import expect

    context = await browser.new_context(java_script_enabled=False)
    try:
        page = await context.new_page()
        await page.goto(base + TASK + "?tool=nmap&severity=high&page=2&page_size=1")
        await page.get_by_label("Tool", exact=True).select_option("")
        await page.get_by_label("Severity", exact=True).select_option("")
        await page.get_by_label("Search findings").fill("host-401")
        await page.get_by_role("button", name="Apply filters", exact=True).click()
        await expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_be_visible()
        await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_have_count(0)
        assert "page=1" in page.url and "tool=" in page.url and "severity=" in page.url
        await page.goto(base + "/?page=2")
        await page.get_by_role("link", name="Next", exact=True).click()
        await expect(page.get_by_role("cell", name="Finding 405", exact=False)).to_be_visible()
    finally:
        await context.close()
    return "JavaScript-disabled GET filters normalize blanks/reset page; global paging works"


async def screenshots(page: object, base: str, evidence: Path) -> str:
    from playwright.async_api import expect

    for theme in ("dark", "light"):
        await page.evaluate("theme=>localStorage.setItem('argus-theme',theme)", theme)
        for width in (1440, 390):
            await page.set_viewport_size({"width": width, "height": 1000})
            for index, path in enumerate(
                ("/?page=2", PROJECT, TASK + "?tool=nmap&severity=high&page_size=1")
            ):
                await page.goto(base + path + ("&" if "?" in path else "?") + "charts_ready=true")
                await expect(page.locator(".chart-section")).to_have_attribute(
                    "data-chart-theme", theme
                )
                # Lazy images must be in range before awaiting completed renders.
                await page.locator(".chart-card").last.scroll_into_view_if_needed()
                await expect(page.locator('[data-image-state="ready"]')).to_have_count(4)
                assert await page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                await page.screenshot(
                    path=str(evidence / f"report-{theme}-{width}-{index}.png"), full_page=True
                )
    return "global/project/task charts and filters fit390px in both themes; real PNG screenshots"


async def run(base: str, evidence: Path) -> None:
    from playwright.async_api import async_playwright

    await asyncio.to_thread(evidence.mkdir, parents=True, exist_ok=True)
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            executable_path="/usr/bin/chromium", headless=True
        )
        try:
            context = await browser.new_context(color_scheme="dark", accept_downloads=True)
            page = await context.new_page()
            console_errors = []
            script_errors = []
            requests = []
            conflicts = []
            page.on("pageerror", lambda error: script_errors.append(str(error)))
            page.on(
                "console",
                lambda message: (
                    console_errors.append({"text": message.text, "location": message.location})
                    if message.type == "error"
                    else None
                ),
            )
            page.on("request", lambda request: requests.append(request.url))
            page.on(
                "response",
                lambda response: conflicts.append(response.url) if response.status == 409 else None,
            )
            checks = await filter_checks(page, base)
            assert await page.evaluate("""() => {
              const c=new ArgusReports.Coordinator(); const a=c.begin('findings');
              let cancelled=false; a.cancel=()=>cancelled=true;
              const b=c.begin('findings'); const d=c.begin('charts');
              if(c.current(a)||!c.current(b)||!c.current(d)||!cancelled) return false;
              c.invalidate(); const next=c.begin('findings');
              return !c.current(b)&&!c.current(d)&&c.current(next)&&next.epoch!==b.epoch;
            }""")
            checks.append(
                "generation tokens replace one channel independently; "
                "epoch invalidation rejects every old token"
            )
            checks.append(await global_paging(page, base))
            checks.extend(await chart_races(page, base))
            checks.append(await image_states(page, base, evidence))
            checks.extend(await downloads(page, base, evidence))
            checks.append(await fallback_checks(browser, base))
            checks.append(await screenshots(page, base, evidence))
            assert script_errors == [], script_errors
            # Keep deliberate 409 browser resource diagnostics as evidence; reject all others.
            expected_conflicts = {
                base + "/api" + TASK + "/export?format=json": "task409",
                base + "/api" + PROJECT + "/export?format=json": "project409",
            }
            assert len(conflicts) == 2 and set(conflicts) == set(expected_conflicts), conflicts
            assert len(console_errors) == 2, console_errors
            for error in console_errors:
                assert error["text"] == (
                    "Failed to load resource: the server responded with a status of 409 (Conflict)"
                ), error
                assert error["location"].get("url") in expected_conflicts, error
                error["expected_case"] = expected_conflicts[error["location"]["url"]]
            assert {error["expected_case"] for error in console_errors} == {"task409", "project409"}
            assert all(
                url.startswith(base + "/") or url.startswith("blob:" + base) for url in requests
            ), requests
            checks.append(
                "all request origins local; zero uncaught JS/unexpected console errors; "
                "two exact deliberate409 diagnostics recorded by request/status/case"
            )
            (evidence / "console.json").write_text(json.dumps(console_errors, indent=2) + "\n")
            (evidence / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
            await context.close()
        finally:
            await browser.close()
    sys.stdout.write(f"PASS row3.5: {len(checks)} interaction checks\n")


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1].rstrip("/"), Path(sys.argv[2])))
