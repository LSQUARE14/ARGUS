"""Staged row3.6: real EventSource fixture + adversarial browser transport replay.

Host-only Playwright entry; fixture controls/seeding exist only in tests/browser.
"""

import asyncio
import copy
import json
import sys
from pathlib import Path

from run_phase3_interactions import HeldResponses

TASK_ID = "00000000-0000-0000-0000-0000000000c9"
PROJECT_ID = "00000000-0000-0000-0000-000000000065"
TASK = "/tasks/" + TASK_ID
CONTROL = "/__fixture/live/" + TASK_ID
QUERY = "?tool=nmap&severity=high&q=host&page=2&page_size=1"
FAKE_SOURCE = """(() => {
  window.fixtureSources=[];
  window.fixtureCompleted=[]; window.fixtureSequence=0;
  document.addEventListener('htmx:configRequest',event=>{
    event.detail.headers['X-Fixture-Sequence']=String(++window.fixtureSequence);
  });
  document.addEventListener('htmx:afterRequest',event=>{
    window.fixtureCompleted.push(event.detail.requestConfig.headers['X-Fixture-Sequence']);
  });
  window.EventSource=class {
    constructor(url) {
      this.url=url;this.closed=false;this.handlers={};window.fixtureSources.push(this);
    }
    addEventListener(name, handler) {(this.handlers[name] ||= []).push(handler);}
    close() {this.closed=true;}
    emit(name, value) {
      for(const handler of this.handlers[name]||[]) handler({data:JSON.stringify(value)});
    }
  };
})();"""


async def get_snapshot(api: object, base: str) -> dict:
    response = await api.get(base + CONTROL)
    assert response.ok, await response.text()
    return (await response.json())["snapshot"]


async def control(api: object, base: str, **command: object) -> None:
    response = await api.post(base + CONTROL, data=command)
    assert response.ok, await response.text()


def shrink(snapshot: dict, cursor: int, revision: int) -> dict:
    value = copy.deepcopy(snapshot)
    value["snapshot_cursor"] = cursor
    value["current_data_revision"] = revision
    value["findings"] = value["findings"][:1]
    value["task"]["findings_count"] = 1
    value["analytics"]["total_findings"] = 1
    value["analytics"]["unique_findings"] = 1
    value["analytics"]["counts_by_severity"] = {"high": 1}
    value["chart_urls"] = {}
    value["artifact_input_revision"] = None
    value["chart_artifacts"] = []
    return value


def delta(snapshot: dict, name: str, cursor: int, revision: int, **fields: object) -> dict:
    return {
        "event": name,
        "task_id": TASK_ID,
        "cursor": cursor,
        "current_data_revision": revision,
        "timestamp": snapshot["timestamp"],
        **fields,
    }


async def wait_inactive(api: object, base: str) -> None:
    async def observe() -> None:
        while True:
            response = await api.get(base + CONTROL)
            if (await response.json())["active_streams"] == 0:
                return
            await asyncio.sleep(0.05)  # Bounded readiness polling, not a blind timing assertion.

    await asyncio.wait_for(observe(), 10)


async def real_sse(browser: object, base: str, evidence: Path) -> list[str]:
    from playwright.async_api import expect

    checks = []
    context = await browser.new_context(
        color_scheme="dark", viewport={"width": 1440, "height": 1000}
    )
    page = await context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on(
        "console", lambda message: errors.append(message.text) if message.type == "error" else None
    )
    traffic = []
    page.on(
        "request",
        lambda request: traffic.append({"url": request.url, "type": request.resource_type}),
    )
    try:
        await control(context.request, base, reset=True)
        snapshot = await get_snapshot(context.request, base)
        snapshot["snapshot_cursor"] = 70
        snapshot["current_data_revision"] = 25
        await control(context.request, base, snapshot=snapshot, clear_cache=True)
        await page.goto(base + TASK + QUERY)
        await page.wait_for_function("ArgusTaskLive.controller.inspect().cursor===70")
        await expect(page.locator("[data-findings-projection]")).to_have_attribute("data-page", "2")
        await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
        await expect(page.locator(".chart-section")).to_have_attribute(
            "data-charts-pending", "false"
        )
        await page.locator(".chart-card").last.scroll_into_view_if_needed()
        await expect(page.locator('[data-image-state="ready"]')).to_have_count(4)
        warm = [
            item["url"]
            for item in traffic
            if item["type"] == "fetch"
            and "/api/tasks/" in item["url"]
            and "/charts/" in item["url"]
        ]
        assert {url.split("/charts/")[1].split("?")[0] for url in warm} == {
            "port_distribution",
            "severity_breakdown",
            "discoveries_by_tool",
            "discovery_timeline",
        }
        await page.screenshot(path=str(evidence / "terminal-cache-recovered.png"), full_page=True)
        checks.append("real terminal snapshot recovers missing chart cache without scan events")

        await page.goto(base + "/projects")
        await wait_inactive(context.request, base)
        await control(context.request, base, reset=True)
        snapshot = await get_snapshot(context.request, base)
        snapshot["snapshot_cursor"] = 40
        snapshot["current_data_revision"] = 10
        snapshot["task"]["status"] = "Running"
        snapshot["task"]["completed_at"] = None
        snapshot["can_export"] = False
        for step in snapshot["steps"]:
            step["status"] = "Running"
        await control(context.request, base, snapshot=snapshot, clear_cache=True)
        await page.goto(base + TASK + QUERY)
        await page.wait_for_function("ArgusTaskLive.controller.inspect().cursor===40")
        updated = copy.deepcopy(snapshot["findings"][1])
        updated["title"] = '<img src=x onerror="window.liveAttack=true">'
        update = delta(snapshot, "new-finding", 41, 11, finding=updated)
        await control(context.request, base, publish=update)
        await page.wait_for_function("ArgusTaskLive.controller.inspect().cursor===41")
        await expect(page.get_by_role("cell", name=updated["title"], exact=False)).to_be_visible()
        assert await page.locator('[data-finding-id="' + updated["id"] + '"]').count() == 1
        assert await page.evaluate("ArgusTaskLive.controller.inspect().findings_count") == 2
        assert await page.evaluate("window.liveAttack===undefined")
        checks.append(
            "real SSE same-ID finding update stays one current row, scoped/filtered and escaped"
        )
        cursor = 41
        for step in snapshot["steps"]:
            cursor += 1
            await control(
                context.request,
                base,
                publish=delta(
                    snapshot,
                    "step-status",
                    cursor,
                    11,
                    step_id=step["id"],
                    tool_name=step["tool_name"],
                    status="Completed",
                    allowed_actions=[],
                ),
            )
        cursor += 1
        await control(
            context.request,
            base,
            publish=delta(
                snapshot,
                "task-status",
                cursor,
                11,
                status="Completed",
                allowed_actions=[],
                can_export=True,
            ),
        )
        await page.wait_for_function(
            "cursor=>ArgusTaskLive.controller.inspect().cursor===cursor", arg=cursor
        )
        await expect(page.locator("#task-status")).to_have_attribute("data-status", "Completed")
        await expect(page.locator("#task-status .report-downloads")).to_have_attribute(
            "data-can-export", "true"
        )
        await expect(page.locator(".step-list .badge")).to_have_text(["Completed"] * 4)
        checks.append("real step/task SSE updates status and eligibility without reconnect")

        restored = shrink(snapshot, 2, 1)
        restored["task"]["status"] = "Completed"
        restored["can_export"] = True
        before = len(traffic)
        await control(context.request, base, snapshot=restored, clear_cache=True, disconnect=True)
        await expect(page.locator("[data-live-status]")).to_have_attribute(
            "data-live-state", "fallback"
        )
        await page.wait_for_function(
            "()=>{const s=ArgusTaskLive.controller.inspect();return s.cursor===2&&!s.fallback;}"
        )
        await expect(page.locator("[data-findings-projection]")).to_have_attribute("data-page", "1")
        await expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_be_visible()
        assert (
            "tool=nmap" in page.url
            and "severity=high" in page.url
            and "q=host" in page.url
            and "page=1" in page.url
        )
        assert any("/analytics" in item["url"] for item in traffic[before:])
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert not state["fallback"] and not state["timers"]["poll"]
        assert state["finding_ids"] == [restored["findings"][0]["id"]]
        checks.append(
            "real disconnect/fallback/lower-cursor recovery clamps retained filtered page"
        )
        await page.goto(base + "/projects")
        await wait_inactive(context.request, base)
        assert errors == [], errors
        checks.append("native navigation closes all streams; zero server streams/browser errors")
    finally:
        await context.close()
    (evidence / "real-sse-requests.json").write_text(json.dumps(traffic, indent=2) + "\n")
    return checks


async def emit(page: object, name: str, value: dict, index: int = -1) -> None:
    await page.evaluate(
        "([name,value,index])=>fixtureSources.at(index).emit(name,value)", [name, value, index]
    )


async def released(page: object, held: HeldResponses, index: int) -> None:
    sequence = held.responses[index][0].request.headers["x-fixture-sequence"]
    await held.release(index)
    await page.wait_for_function("id=>fixtureCompleted.includes(id)", arg=sequence)


async def replay(browser: object, base: str, evidence: Path) -> list[str]:
    from playwright.async_api import expect

    checks = []
    context = await browser.new_context(color_scheme="dark")
    await context.add_init_script(FAKE_SOURCE)
    page = await context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on(
        "console", lambda message: errors.append(message.text) if message.type == "error" else None
    )
    try:
        await control(context.request, base, reset=True)
        snapshot = await get_snapshot(context.request, base)
        snapshot["snapshot_cursor"] = 100
        snapshot["current_data_revision"] = 20
        await control(context.request, base, snapshot=snapshot, clear_cache=True)
        await page.goto(base + TASK + QUERY)
        await page.wait_for_function("window.fixtureSources.length===1")
        await emit(page, "open", {})
        await emit(page, "snapshot", snapshot)
        await expect(page.locator("[data-findings-projection]")).to_have_attribute("data-page", "2")
        await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
        assert "page=2" in page.url
        checks.append("snapshot retains filters/non-first page with server pagination")

        held = HeldResponses()
        pattern = "**/partials/tasks/*/findings?**"
        await page.route(pattern, held.hold)
        await page.evaluate("() => { void ArgusReports.refreshFindings(); }")
        await held.wait(1)
        finding = copy.deepcopy(snapshot["findings"][1])
        finding["title"] = "New authoritative title"
        event = delta(snapshot, "new-finding", 101, 21, finding=finding)
        await control(context.request, base, publish=event)
        await emit(page, "new-finding", event)
        await held.wait(2)
        await held.release(1)
        await expect(
            page.get_by_role("cell", name="New authoritative title", exact=False)
        ).to_be_visible()
        await released(page, held, 0)
        await expect(
            page.get_by_role("cell", name="New authoritative title", exact=False)
        ).to_be_visible()
        await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_have_count(0)
        await page.unroute(pattern, held.hold)
        checks.append("newer event rejects old findings partial; current refresh converges")
        await emit(page, "new-finding", event)  # Duplicate cursor.
        old = copy.deepcopy(event)
        old["cursor"] = 99
        old["finding"]["title"] = "Out of order"
        await emit(page, "new-finding", old)
        foreign = copy.deepcopy(event)
        foreign["cursor"] = 999
        foreign["task_id"] = "00000000-0000-0000-0000-0000000000ca"
        await emit(page, "new-finding", foreign)
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == 101
        assert await page.evaluate("ArgusTaskLive.controller.inspect().findings_count") == 2
        await expect(
            page.get_by_role("cell", name="New authoritative title", exact=False)
        ).to_be_visible()
        checks.append(
            "duplicate/out-of-order/foreign-task deltas cannot advance cursor or duplicate findings"
        )

        # Freeze native analytics delivery, ignoring cancellation, to exercise the epoch barrier.
        await page.evaluate("""() => { const f=window.fetch; window.fixtureBodies=0;
          window.fixtureAnalyticsBodies=0;
          window.fetch=async(url, options={})=>{
            const response=await f(url,{...options,signal:undefined});
            await response.clone().arrayBuffer();window.fixtureBodies++;
            if(String(url).includes('/analytics')) window.fixtureAnalyticsBodies++;
            return response;
          }; }""")
        analytics = HeldResponses()
        await page.route("**/api/tasks/*/analytics", analytics.hold)
        polls = HeldResponses()
        await page.route(pattern, polls.hold)
        await emit(page, "error", {})
        await analytics.wait(1)
        await polls.wait(1)
        await expect(page.locator("[data-live-status]")).to_have_attribute(
            "data-live-state", "fallback"
        )
        await page.wait_for_function("fixtureSources.length===2")
        await emit(page, "open", {})
        assert await page.evaluate("ArgusTaskLive.controller.inspect().fallback")
        invalid = copy.deepcopy(snapshot)
        del invalid["can_export"]
        await emit(page, "snapshot", invalid)
        assert await page.evaluate("ArgusTaskLive.controller.inspect().fallback")
        await page.wait_for_function("fixtureSources.length===3")
        await emit(page, "open", {})
        # The first recovery snapshot is valid and lower, and retains page2 while both rows exist.
        lower = copy.deepcopy(snapshot)
        lower["snapshot_cursor"] = 3
        lower["current_data_revision"] = 2
        lower["task"]["name"] = '<svg onload="window.liveAttack=true">'
        lower["task"]["error_message"] = '<img src=x onerror="window.liveAttack=true">'
        lower["steps"][0]["error_message"] = "<script>window.liveAttack=true</script>"
        await control(context.request, base, snapshot=lower, clear_cache=True)
        await emit(page, "snapshot", lower)
        await polls.wait(2)
        await polls.release(1)
        await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
        await expect(page.locator("#task-report h1")).to_have_text(lower["task"]["name"])
        assert await page.evaluate("window.liveAttack===undefined")
        assert "page=2" in page.url
        await analytics.release(
            0, json.dumps({**lower["analytics"], "total_findings": 999, "unique_findings": 999})
        )
        await page.wait_for_function("window.fixtureAnalyticsBodies >= 1")
        await released(page, polls, 0)
        await expect(page.locator('[data-metric="total-findings"]')).to_have_text("2")
        await expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == 3
        assert not await page.evaluate("ArgusTaskLive.controller.inspect().fallback")
        await page.unroute(pattern, polls.hold)
        await page.unroute("**/api/tasks/*/analytics", analytics.hold)
        checks.append(
            "only valid lower snapshot stops polling; late polls/analytics rejected, fields escaped"
        )

        late = HeldResponses()
        await page.route("**/api/tasks/*/analytics", late.hold)
        await page.evaluate("()=>{void ArgusReports.refreshAnalytics();}")
        await late.wait(1)
        newer = delta(lower, "new-finding", 4, 5, finding=lower["findings"][0])
        await control(context.request, base, publish=newer)
        await emit(page, "new-finding", newer)
        await late.release(
            0, json.dumps({**lower["analytics"], "total_findings": 777, "unique_findings": 777})
        )
        await page.wait_for_function("window.fixtureAnalyticsBodies >= 2")
        await expect(page.locator('[data-metric="total-findings"]')).to_have_text("2")
        await page.unroute("**/api/tasks/*/analytics", late.hold)
        checks.append("late stored analytics cannot revert metrics after a newer accepted delta")
        chart_event = delta(
            lower,
            "charts-updated",
            5,
            5,
            scope_type="task",
            scope_id=TASK_ID,
            chart_urls={},
            cache_version=999999,
            artifact_input_revision=1,
            chart_artifacts=[],
        )
        await control(
            context.request,
            base,
            snapshot={
                **lower,
                "snapshot_cursor": 5,
                "current_data_revision": 5,
                "artifact_input_revision": 1,
            },
            clear_cache=True,
        )
        await emit(page, "charts-updated", chart_event)
        await expect(page.locator(".chart-section")).to_have_attribute(
            "data-current-data-revision", "5"
        )
        await expect(page.locator(".chart-section")).to_have_attribute(
            "data-charts-pending", "true"
        )
        await expect(page.locator(".chart-card img")).to_have_count(0)
        checks.append(
            "later cursor/cache version carrying older artifact never declares charts fresh"
        )
        await page.wait_for_function("!ArgusTaskLive.controller.inspect().timers.reconcile")
        await page.evaluate("ArgusReports.refreshStatus()")
        status = HeldResponses()
        status_path = base + "/partials/tasks/" + TASK_ID + "/status"
        await page.route(status_path, status.hold)
        await page.evaluate("()=>{void ArgusReports.refreshStatus();}")
        await status.wait(1)
        authority = await get_snapshot(context.request, base)
        authority["can_export"] = False
        await control(context.request, base, snapshot=authority)
        await page.evaluate("id=>{ArgusReports.refreshEligibility('task',id);}", TASK_ID)
        await status.wait(2)
        await released(page, status, 1)
        await expect(page.locator(".report-downloads")).to_have_attribute(
            "data-can-export", "false"
        )
        await released(page, status, 0)
        await expect(page.locator(".report-downloads")).to_have_attribute(
            "data-can-export", "false"
        )
        await page.unroute(status_path, status.hold)
        checks.append("late fallback status cannot undo newer authoritative export eligibility")
        await page.evaluate("window.dispatchEvent(new PageTransitionEvent('pagehide'))")
        state = await page.evaluate("ArgusTaskLive.controller.inspect()")
        assert state["stopped"] and not any(state["timers"].values())
        assert await page.evaluate("fixtureSources.every(source=>source.closed)")
        cursor = state["cursor"]
        await emit(
            page,
            "task-status",
            delta(
                lower,
                "task-status",
                500,
                500,
                status="Failed",
                can_export=False,
                allowed_actions=[],
            ),
            index=0,
        )
        assert await page.evaluate("ArgusTaskLive.controller.inspect().cursor") == cursor
        assert await page.evaluate("ArgusReports.coordinator.active.size") == 0
        checks.append("navigation closes all sources/timers and ignores queued callbacks")
        assert errors == [], errors
    finally:
        await context.close()
    return checks


async def pending_recovery(browser: object, base: str, evidence: Path) -> list[str]:
    from playwright.async_api import expect

    context = await browser.new_context(color_scheme="dark", viewport={"width": 390, "height": 844})
    await context.add_init_script(FAKE_SOURCE)
    page = await context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on(
        "console", lambda message: errors.append(message.text) if message.type == "error" else None
    )
    active = set()
    maximum = 0
    successful = []

    def warming(request: object) -> None:
        nonlocal maximum
        if (
            request.resource_type == "fetch"
            and "/api/tasks/" in request.url
            and "/charts/" in request.url
        ):
            active.add(request)
            maximum = max(maximum, len(active))

    page.on("request", warming)
    page.on("requestfinished", lambda request: active.discard(request))
    page.on("requestfailed", lambda request: active.discard(request))
    page.on(
        "response",
        lambda response: (
            successful.append(response.url)
            if response.status == 200
            and response.request.resource_type == "fetch"
            and "/charts/" in response.url
            else None
        ),
    )
    try:
        await control(context.request, base, reset=True)
        snapshot = await get_snapshot(context.request, base)
        await page.goto(base + TASK + "?charts_ready=true&charts_stale=true")
        await emit(page, "open", {})
        await emit(page, "snapshot", snapshot)
        await page.wait_for_function(
            "()=>{const s=ArgusTaskLive.controller.inspect();"
            "return s.recovery_attempts>=1&&!s.recovering_charts&&s.timers.recovery;}"
        )
        assert len(successful) >= 4 and maximum == 1
        await expect(page.locator(".chart-section")).to_have_attribute(
            "data-charts-pending", "true"
        )
        await expect(page.locator(".chart-card img")).to_have_count(0)
        await expect(page.get_by_role("button", name="Retry charts")).to_be_visible()
        await page.evaluate("""() => {
          ArgusTaskLive.controller.clear('recovery'); window.fixtureFetch=window.fetch;
          window.fetch=(url,options)=>String(url).includes('/api/tasks/')&&String(url).includes('/charts/')
            ? Promise.reject(new Error('fixture cache unavailable')) : fixtureFetch(url,options);
          ArgusTaskLive.controller.recoverCharts();
        }""")
        await expect(page.locator("[data-chart-message]")).to_contain_text("Charts are not ready")
        await expect(page.locator(".chart-section")).to_have_attribute(
            "data-charts-pending", "true"
        )
        await page.screenshot(path=str(evidence / "cache-still-pending.png"), full_page=True)
        await page.evaluate("""() => {
          window.fetch=window.fixtureFetch;
          const url=new URL(location.href);url.searchParams.delete('charts_stale');
          history.replaceState(null,'',url);window.dispatchEvent(new PopStateEvent('popstate'));
        }""")
        await page.get_by_role("button", name="Retry charts").click()
        await page.locator(".chart-card").last.scroll_into_view_if_needed()
        await expect(page.locator('[data-image-state="ready"]')).to_have_count(4)
        await expect(page.locator(".chart-section")).to_have_attribute(
            "data-charts-pending", "false"
        )
        assert await page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        await page.evaluate("window.dispatchEvent(new PageTransitionEvent('pagehide'))")
        assert not any(
            (await page.evaluate("ArgusTaskLive.controller.inspect()"))["timers"].values()
        )
        assert errors == [], errors
    finally:
        await context.close()
    (evidence / "recovery.json").write_text(
        json.dumps(
            {
                "max_parallel_warm_requests": maximum,
                "successful_png_requests": successful,
                "console_errors": errors,
            },
            indent=2,
        )
        + "\n"
    )
    return [
        "PNG success cannot override stale metadata; serial recovery uses bounded retries",
        "cache error stays pending with Retry; authoritative recovery shows four images",
    ]


async def theme_warm_lifecycle(browser: object, base: str, evidence: Path) -> list[str]:
    """Keep native SSE, abort the old PNG wire, then replay its obsolete continuation."""
    from playwright.async_api import expect

    checks = []
    observations = []

    async def one(initial: str, current: str) -> None:
        context = await browser.new_context(color_scheme=initial)
        page = await context.new_page()
        old_arrived = asyncio.Event()
        new_arrived = asyncio.Event()
        aborted = asyncio.Event()
        held = {}
        requests = []
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "console",
            lambda message: errors.append(message.text) if message.type == "error" else None,
        )

        def failed(request: object) -> None:
            if held.get("old") and request == held["old"].request:
                aborted.set()

        page.on("requestfailed", failed)

        async def hold(route: object) -> None:
            request = route.request
            if request.resource_type == "fetch" and "/charts/" in request.url:
                requests.append(request.url)
                if f"theme={initial}" in request.url and "old" not in held:
                    held["old"] = route
                    old_arrived.set()
                    return
                if f"theme={current}" in request.url and "new" not in held:
                    held["new"] = route
                    new_arrived.set()
                    return
            await route.continue_()

        try:
            await control(context.request, base, reset=True)
            snapshot = await get_snapshot(context.request, base)
            await control(context.request, base, snapshot=snapshot, clear_cache=True)
            await context.add_init_script(
                """(() => {
              const original=window.fetch; window.fixtureObsoleteBody=false;
              window.fetch=(url,options={})=>{
                const parsed=new URL(url,location.href);
                if(parsed.pathname.endsWith('/charts/port_distribution') &&
                   parsed.searchParams.get('theme')===__INITIAL__ &&
                   !parsed.searchParams.has('v') &&
                   !window.fixtureOldSignal) {
                  window.fixtureOldSignal=options.signal;
                  return original(url,options).catch(error=>{
                    if(error.name!=='AbortError') throw error;
                    return new Promise(resolve=>{window.fixtureReleaseObsolete=()=>{
                      const response=new Response(new Uint8Array(),{status:200});
                      response.arrayBuffer=async()=>{
                        window.fixtureObsoleteBody=true; return new ArrayBuffer(0);
                      };
                      resolve(response);
                    };});
                  });
                }
                return original(url,options);
              };
            })();""".replace("__INITIAL__", json.dumps(initial))
            )
            await page.route("**/api/tasks/*/charts/*", hold)
            await page.goto(base + TASK + "?theme=" + initial)
            await page.wait_for_function("!ArgusTaskLive.controller.inspect().awaiting_snapshot")
            await asyncio.wait_for(old_arrived.wait(), 10)
            assert not aborted.is_set()
            await page.get_by_role("button", name="Use " + current + " theme").click()
            await asyncio.wait_for(aborted.wait(), 10)
            await asyncio.wait_for(new_arrived.wait(), 10)
            await page.wait_for_function("window.fixtureReleaseObsolete!==undefined")
            assert await page.evaluate("window.fixtureOldSignal.aborted")
            await page.get_by_role("button", name="Retry charts").click()
            await expect(page.locator(".chart-section")).to_have_attribute(
                "data-chart-theme", current
            )
            await page.evaluate("window.fixtureReleaseObsolete()")
            await page.wait_for_function("window.fixtureObsoleteBody")
            state = await page.evaluate("ArgusTaskLive.controller.inspect()")
            assert state["recovering_charts"] and not state["timers"]["recovery"]
            assert sum(f"theme={current}" in url for url in requests) == 1
            assert state["cursor"] == 10 and not state["fallback"]
            await held["new"].continue_()
            await expect(page.locator(".chart-section")).to_have_attribute(
                "data-chart-theme", current
            )
            await expect(page.locator(".chart-section")).to_have_attribute(
                "data-charts-pending", "false"
            )
            await page.locator(".chart-card").last.scroll_into_view_if_needed()
            await expect(page.locator('[data-image-state="ready"]')).to_have_count(4)
            assert sum(f"theme={current}" in url for url in requests) == 4
            assert (
                await page.evaluate(
                    "document.querySelector('.chart-section').dataset.currentDataRevision"
                )
                == "2"
            )
            await page.evaluate("window.dispatchEvent(new PageTransitionEvent('pagehide'))")
            stopped = await page.evaluate("ArgusTaskLive.controller.inspect()")
            assert stopped["stopped"] and not stopped["recovering_charts"]
            assert not any(stopped["timers"].values())
            assert errors == [], errors
            observations.append(
                {
                    "initial": initial,
                    "current": current,
                    "old_wire_aborted": True,
                    "late_old_completion_replayed": True,
                    "state_while_current_png_held": state,
                    "warm_requests": requests,
                    "console_errors": errors,
                }
            )
            checks.append(
                initial
                + "→"
                + current
                + ": warm aborts; Retry progresses; late completion preserves new ownership"
            )
        finally:
            await context.close()

    for initial, current in (("dark", "light"), ("light", "dark")):
        await one(initial, current)
    (evidence / "theme-warm-lifecycle.json").write_text(json.dumps(observations, indent=2) + "\n")
    return checks


async def run(base: str, evidence: Path) -> None:
    from playwright.async_api import async_playwright

    await asyncio.to_thread(evidence.mkdir, parents=True, exist_ok=True)
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(
            executable_path="/usr/bin/chromium", headless=True
        )
        try:
            checks = await real_sse(browser, base, evidence)
            checks.extend(await replay(browser, base, evidence))
            checks.extend(await pending_recovery(browser, base, evidence))
            checks.extend(await theme_warm_lifecycle(browser, base, evidence))
        finally:
            await browser.close()
    (evidence / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
    sys.stdout.write(f"PASS row3.6: {len(checks)} live transport checks\n")


if __name__ == "__main__":
    asyncio.run(run(sys.argv[1].rstrip("/"), Path(sys.argv[2])))
