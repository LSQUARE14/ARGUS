"""Staged actual-template Playwright checks against reporting_fixture (no backend claim).

Usage: python tests/browser/run_phase3_pages.py BASE_URL /tmp/evidence 3.2
Host-only Playwright/Chromium; pytest continues to use unchanged DB safeguards.
"""

import json
import sys
from pathlib import Path


def row32(page: object, base: str) -> list[str]:
    from playwright.sync_api import expect

    checks: list[str] = []
    page.goto(base)
    expect(page.locator('[data-metric="total-findings"]')).to_have_text("5")
    expect(page.locator('[data-metric="projects"]')).to_have_text("2")
    expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_be_visible()
    page.get_by_role("link", name="Next", exact=True).click()
    expect(page).to_have_url(base + "/?page=2")
    expect(page.get_by_role("cell", name="Finding 404", exact=False)).to_be_visible()
    expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_have_count(0)
    checks.append("global totals and server-rendered second findings page")
    page.get_by_role("link", name="Projects", exact=True).click()
    expect(page.locator("[data-project-findings]")).to_have_text(["3", "2"])
    page.get_by_role("link", name="Project Alpha", exact=True).click()
    expect(page.locator('[data-metric="total-findings"]')).to_have_text("3")
    expect(page.get_by_role("link", name="Task A", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Sibling A", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Task B", exact=True)).to_have_count(0)
    expect(page.locator('[aria-disabled="true"]')).to_have_count(2)
    checks.append("project Alpha has only its sibling tasks and ineligible exports")
    page.get_by_role("link", name="Projects", exact=True).first.click()
    page.get_by_role("link", name="Project Beta", exact=True).click()
    expect(page.locator('[data-metric="total-findings"]')).to_have_text("2")
    expect(page.get_by_role("link", name="Task B", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Task A", exact=True)).to_have_count(0)
    expect(page.locator('[data-can-export="true"] a')).to_have_count(2)
    checks.append("project Beta report remains separate and shows eligible format links")
    for route, heading in (
        ("/?empty=true", "Your reporting workspace is ready"),
        ("/projects?empty=true", "No saved projects"),
        ("/projects/00000000-0000-0000-0000-000000000065?empty=true", "No saved tasks"),
    ):
        page.goto(base + route)
        expect(page.get_by_role("heading", name=heading, exact=True)).to_be_visible()
    checks.append("empty global/project/inventory pages provide useful guidance")
    return checks


def row33(page: object, base: str) -> list[str]:
    from playwright.sync_api import expect

    checks: list[str] = []
    task = "/tasks/00000000-0000-0000-0000-0000000000c9"
    sibling = "/tasks/00000000-0000-0000-0000-0000000000ca"
    page.goto(base + "/projects/00000000-0000-0000-0000-000000000065")
    page.get_by_role("link", name="Task A", exact=True).click()
    expect(page.get_by_role("heading", name="Task A", exact=True)).to_be_visible()
    expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_be_visible()
    page.reload()
    expect(page.get_by_role("cell", name="Finding 402", exact=False)).to_be_visible()
    expect(page.get_by_role("cell", name="Finding 403", exact=False)).to_have_count(0)
    page.goto(base + sibling)
    expect(page.get_by_role("cell", name="Finding 403", exact=False)).to_be_visible()
    expect(page.get_by_role("cell", name="Finding 401", exact=False)).to_have_count(0)
    checks.append("actual task links, completed reload and sibling task scope remain correct")
    for status in ("Pending", "Running", "Pausing", "Paused", "Stopped", "Completed", "Failed"):
        page.goto(base + task + "?status=" + status)
        expect(page.locator("#task-status")).to_have_attribute("data-status", status)
        expect(page.locator("#task-status .step-list .badge")).to_have_text([status] * 4)
        expect(page.get_by_role("button")).to_have_count(3)  # Theme, chart retry, GET filter.
        expect(page.get_by_role("button", name="Apply filters", exact=True)).to_be_visible()
        expect(page.get_by_role("button", name="Retry charts", exact=True)).to_be_visible()
        terminal = status in {"Stopped", "Completed", "Failed"}
        expect(page.locator("#task-status")).to_have_attribute(
            "data-can-export", str(terminal).lower()
        )
    checks.append("all seven task/step statuses and export eligibility; no execution controls")
    page.goto(base + task + "?empty=true")
    expect(page.get_by_role("heading", name="No findings to display")).to_be_visible()
    expect(page.get_by_role("status")).to_contain_text("Charts are updating")
    expect(page.locator("#task-charts img")).to_have_count(0)
    checks.append("empty completed results remain useful and pending charts show no stale image")
    page.goto(base + task + "?unsafe=true")
    expect(
        page.get_by_role(
            "cell", name='<img src=x onerror="window.fixtureAttack=true">', exact=False
        )
    ).to_be_visible()
    assert page.evaluate("window.fixtureAttack === undefined")
    expect(page.locator("#task-findings img")).to_have_count(0)
    checks.append("finding/task markup is text and cannot execute in the browser")
    return checks


def row34(page: object, base: str) -> list[str]:
    from playwright.sync_api import expect

    checks: list[str] = []
    page.goto(base + "/templates")
    for name in ("Quick", "Standard", "Deep", "Custom perimeter"):
        expect(page.get_by_role("heading", name=name, exact=True)).to_be_visible()
    expect(page.locator(".available-tool-list li")).to_have_text(
        ["subfinder", "nmap", "dirsearch", "nuclei"]
    )
    expect(page.get_by_label("Tools in Custom perimeter")).to_contain_text("17 threads")
    expect(page.get_by_label("Tools in Custom perimeter")).to_contain_text("Disabled")
    checks.append("all supplied preset/custom names, custom config and available tool inventory")
    target = page.get_by_role("link", name="Browse project reports", exact=False)
    for _ in range(8):
        page.keyboard.press("Tab")
        if target.evaluate("el => el === document.activeElement"):
            break
    expect(target).to_be_focused()
    page.keyboard.press("Enter")
    expect(page).to_have_url(base + "/projects")
    checks.append("keyboard reaches ordinary project reports link and Enter navigates")
    page.goto(base + "/templates?empty=true")
    expect(page.get_by_role("heading", name="No preset templates")).to_be_visible()
    expect(page.get_by_role("heading", name="No custom templates")).to_be_visible()
    expect(page.get_by_text("No tools reported as available.", exact=True)).to_be_visible()
    expect(page.locator(".template-card")).to_have_count(0)
    checks.append("empty preset/custom/tool inventories remain useful")
    return checks


def long_text_regression(page: object, base: str, evidence: Path, row: str) -> str:
    """Prove full stored text wraps into visible lines, rather than hiding overflow."""
    from playwright.sync_api import expect

    if row == "3.3":
        route = "/tasks/00000000-0000-0000-0000-0000000000c9?long_step_error=true"
        expected = "E" * 500
        text = page.locator(".step-list .help-text")
    else:
        route = "/templates?long_ports=true"
        expected = "T3 · Ports " + ",".join(str(port) for port in range(1, 101))
        text = (
            page.get_by_label("Tools in Custom perimeter")
            .locator("li")
            .filter(has_text="nmap")
            .locator(".help-text")
        )
    observations = []
    for theme in ("dark", "light"):
        page.goto(base)
        page.evaluate("theme => localStorage.setItem('argus-theme', theme)", theme)
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(base + route)
        expect(page.locator("html")).to_have_attribute("data-theme", theme)
        expect(text).to_have_text(expected)
        text.scroll_into_view_if_needed()
        metrics = text.evaluate("""el => {
          const range = document.createRange(); range.selectNodeContents(el);
          const rect = el.getBoundingClientRect();
          const lines = [...range.getClientRects()].filter(r => r.width && r.height);
          const clipping = [];
          for (let node = el; node; node = node.parentElement) {
            const style = getComputedStyle(node);
            if ([style.overflowX, style.overflowY].some(x => x === "hidden" || x === "clip")) {
              clipping.push(node.className || node.tagName);
            }
          }
          return {
            viewport: innerWidth, document_width: document.documentElement.scrollWidth,
            client_width: el.clientWidth, scroll_width: el.scrollWidth,
            client_height: el.clientHeight, scroll_height: el.scrollHeight,
            text: el.textContent.trim(), line_count: lines.length, clipping_ancestors: clipping,
            all_text_rects_inside: lines.every(r => r.left >= rect.left - 1 &&
              r.right <= rect.right + 1 && r.top >= rect.top - 1 && r.bottom <= rect.bottom + 1)
          };
        }""")
        metrics["theme"] = theme
        observations.append(metrics)
        page.screenshot(path=str(evidence / f"{row}-long-text-{theme}-390.png"), full_page=True)
    (evidence / f"row{row}-long-text.json").write_text(json.dumps(observations, indent=2) + "\n")
    for metrics in observations:
        assert metrics["document_width"] <= metrics["viewport"], metrics
        assert metrics["text"] == expected
        assert metrics["line_count"] > 1, metrics
        assert metrics["scroll_width"] <= metrics["client_width"] + 1, metrics
        assert metrics["scroll_height"] <= metrics["client_height"] + 1, metrics
        assert metrics["all_text_rects_inside"], metrics
        assert metrics["clipping_ancestors"] == [], metrics
    return (
        "full long stored text wraps visibly at 390px in both themes without clipping or lost data"
    )


def run(base: str, evidence: Path, row: str) -> None:
    from playwright.sync_api import sync_playwright

    evidence.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path="/usr/bin/chromium", headless=True)
        try:
            context = browser.new_context(
                viewport={"width": 1440, "height": 1000}, color_scheme="dark"
            )
            page = context.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on(
                "console",
                lambda message: errors.append(message.text) if message.type == "error" else None,
            )
            page.on("requestfailed", lambda request: errors.append(request.url))
            checks = {"3.2": row32, "3.3": row33, "3.4": row34}[row](page, base)
            if row in {"3.3", "3.4"}:
                checks.append(long_text_regression(page, base, evidence, row))
            routes = {
                "3.2": ("/", "/projects", "/projects/00000000-0000-0000-0000-000000000065"),
                "3.3": (
                    "/tasks/00000000-0000-0000-0000-0000000000c9",
                    "/tasks/00000000-0000-0000-0000-0000000000ca",
                    "/tasks/00000000-0000-0000-0000-0000000000c9?status=Failed&empty=true",
                ),
                "3.4": ("/templates", "/templates?empty=true"),
            }[row]
            for theme in ("dark", "light"):
                page.goto(base)
                page.evaluate("theme => localStorage.setItem('argus-theme', theme)", theme)
                for width in (1440, 390):
                    page.set_viewport_size({"width": width, "height": 1000})
                    for index, route in enumerate(routes):
                        page.goto(base + route)
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        assert page.locator("h1").count() == 1
                        page.screenshot(
                            path=str(evidence / f"{row}-{theme}-{width}-{index}.png"),
                            full_page=True,
                        )
            checks.append("all row pages fit 390px in both themes; desktop/mobile screenshots")
            assert errors == [], errors
            checks.append("zero browser console, JavaScript or failed-request errors")
            context.close()
        finally:
            browser.close()
    (evidence / f"row{row}-checks.json").write_text(json.dumps(checks, indent=2) + "\n")
    sys.stdout.write(f"PASS row {row}: {len(checks)} staged browser checks\n")


if __name__ == "__main__":
    run(sys.argv[1].rstrip("/"), Path(sys.argv[2]), sys.argv[3])
