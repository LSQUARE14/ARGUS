"""Focused row 3.1 Playwright checks against a separate tests-only fixture server.

Usage: python tests/browser/run_phase3_shell.py http://127.0.0.1:PORT /tmp/evidence
Install Playwright in a host-only test environment. Uses host Chromium, no main app/DB.
The full reporting/browser launcher belongs to row 3.7.
"""

import json
import sys
from pathlib import Path


def run(base_url: str, evidence: Path) -> None:
    from playwright.sync_api import expect, sync_playwright

    evidence.mkdir(parents=True, exist_ok=True)
    checks: list[str] = []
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
            page.goto(base_url)
            assert page.locator("html").get_attribute("data-theme") == "dark"
            page.keyboard.press("Tab")
            assert page.locator(".skip-link").evaluate("el => el === document.activeElement")
            page.keyboard.press("Enter")
            assert page.locator("main").evaluate("el => el === document.activeElement")
            checks.append("skip link is first keyboard stop and focuses main")
            page.goto(base_url)
            page.keyboard.press("Tab")
            page.keyboard.press("Tab")  # Brand.
            page.keyboard.press("Tab")  # Overview.
            assert page.get_by_role("link", name="Overview", exact=True).evaluate(
                "el => el === document.activeElement"
            )
            checks.append("navigation is keyboard reachable")
            page.screenshot(path=str(evidence / "shell-dark-desktop.png"), full_page=True)
            page.get_by_role("button", name="Use light theme").click()
            assert page.locator("html").get_attribute("data-theme") == "light"
            assert page.get_by_role("button", name="Use dark theme").is_visible()
            page.reload()
            assert page.locator("html").get_attribute("data-theme") == "light"
            page.screenshot(path=str(evidence / "shell-light-desktop.png"), full_page=True)
            checks.append("theme selection persists across reload with accurate accessible state")
            for theme in ("light", "dark"):
                if page.locator("html").get_attribute("data-theme") != theme:
                    page.locator(".theme-toggle").click()
                page.set_viewport_size({"width": 390, "height": 844})
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                assert page.locator("main").bounding_box()["width"] <= 390
                for link in page.get_by_role("navigation").get_by_role("link").all():
                    assert link.is_visible()
                    assert link.bounding_box()["height"] >= 44
                page.screenshot(path=str(evidence / f"shell-{theme}-390.png"), full_page=True)
            checks.append(
                "both themes fit 390px with long table target and visible touch navigation"
            )
            for route, active in (
                ("/", "Overview"),
                ("/projects", "Projects"),
                ("/projects/fixture", "Projects"),
                ("/tasks/fixture", "Projects"),
                ("/templates", "Templates"),
            ):
                page.goto(base_url + route)
                assert page.locator('[aria-current="page"]').inner_text() == active
            checks.append("all approved route shapes expose correct active navigation")
            context.close()

            denied = browser.new_context(color_scheme="light")
            denied.add_init_script("""Object.defineProperty(window, "localStorage", {
              get() { throw new DOMException("Storage denied", "SecurityError"); }
            });""")
            blocked = denied.new_page()
            blocked.on("pageerror", lambda error: errors.append(str(error)))
            blocked.goto(base_url)
            assert blocked.locator("html").get_attribute("data-theme") == "light"
            blocked.get_by_role("button", name="Use dark theme").click()
            assert blocked.locator("html").get_attribute("data-theme") == "dark"
            blocked.get_by_role("button", name="Use light theme").click()
            assert blocked.locator("html").get_attribute("data-theme") == "light"
            checks.append(
                "denied localStorage retains system initialization and repeated usable toggles"
            )
            denied.close()

            system = browser.new_context(color_scheme="dark")
            system_page = system.new_page()
            system_page.on("pageerror", lambda error: errors.append(str(error)))
            system_page.goto(base_url)
            system_page.evaluate("localStorage.setItem('argus-theme', 'invalid')")
            system_page.reload()
            assert system_page.locator("html").get_attribute("data-theme") == "dark"
            system_page.emulate_media(color_scheme="light")
            expect(system_page.locator("html")).to_have_attribute("data-theme", "light")
            system_page.locator(".theme-toggle").click()
            system_page.emulate_media(color_scheme="dark")
            system_page.emulate_media(color_scheme="light")
            assert system_page.locator("html").get_attribute("data-theme") == "dark"
            checks.append(
                "invalid preference falls back to system; explicit choice overrides system changes"
            )
            system.close()
            assert errors == [], errors
            checks.append("zero browser console or uncaught JavaScript errors")
        finally:
            browser.close()
    (evidence / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
    sys.stdout.write(f"PASS: {len(checks)} focused browser checks; evidence: {evidence}\n")


if __name__ == "__main__":
    run(sys.argv[1].rstrip("/"), Path(sys.argv[2]))
