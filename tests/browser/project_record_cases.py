"""Row 3.8 browser cases against the guarded, mounted reporting application."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from uuid import UUID

if TYPE_CHECKING:
    from tests.browser.reporting_cases import Matrix

CREATE = "project-record-create"
EDIT = "project-record-edit"
ERRORS = "project-record-errors"
TARGET = "[data-project-target]"
ADD = "[data-project-target-add]"
REMOVE = "[data-project-target-remove]"
SUBMIT = 'button[type="submit"], input[type="submit"]'
DRAFT_CONTROLS = f'[name="name"], [name="description"], {TARGET}, {ADD}, {REMOVE}, {SUBMIT}'
MARKUP_NAME = "<b data-project-markup>Record</b>"
MARKUP_DESCRIPTION = "<i data-project-markup>Stored description</i>"
TARGET_MARKUP = "<em data-project-markup>target</em>"
LOSSLESS_TARGETS = [
    "  inert.invalid  ",
    "duplicate.invalid",
    "",
    "duplicate.invalid",
    TARGET_MARKUP,
]


@dataclass
class Mutation:
    method: str
    path: str
    body: dict[str, Any]
    status: int
    delay: bool = False
    reject_origin: bool = False
    server_responded: asyncio.Event = field(default_factory=asyncio.Event)
    release: asyncio.Event = field(default_factory=asyncio.Event)


class ProjectBrowser:
    """Forward expected writes to the real app and capture both sides of the exchange."""

    def __init__(self, matrix: Matrix) -> None:
        self.matrix = matrix
        self.expected: Mutation | None = None
        self.exchanges: list[dict[str, Any]] = []
        self.fetches: list[tuple[str, str]] = []
        self.unexpected: list[str] = []

    async def route(self, route: Any) -> None:
        request = route.request
        url = urlsplit(request.url)
        origin = f"{url.scheme}://{url.netloc}"
        if origin != self.matrix.origin:
            self.unexpected.append(f"off-origin {request.method} {url.path}")
            await route.abort()
            return
        if request.method in {"GET", "HEAD"}:
            await route.continue_()
            return
        expected = self.expected
        if (
            expected is None
            or request.url != self.matrix.url(expected.path)
            or request.method != expected.method
        ):
            self.unexpected.append(f"{request.method} {url.path}")
            await route.abort()
            return
        self.expected = None
        headers = await request.all_headers()
        exchange = {
            "method": request.method,
            "path": url.path,
            "body": request.post_data_json,
            "content_type": headers.get("content-type", ""),
            "origin": headers.get("origin"),
            "fetch_site": headers.get("sec-fetch-site"),
        }
        self.exchanges.append(exchange)
        if expected.reject_origin:
            # Change only the Origin header. The actual request still goes to the owned port.
            headers["origin"] = f"http://localhost:{url.port}"
            exchange["server_origin"] = headers["origin"]
        response = await route.fetch(headers=headers, max_redirects=0, max_retries=0)
        exchange.update(status=response.status, response=await response.json())
        expected.server_responded.set()
        if expected.delay:
            await asyncio.wait_for(expected.release.wait(), timeout=20)
        await route.fulfill(response=response)

    async def save(
        self, page: Any, form: Any, mutation: Mutation, *, keyboard: bool = False
    ) -> dict[str, Any]:
        assert self.expected is None
        self.expected = mutation
        count = len(self.exchanges)
        initial_url = page.url
        submit = form.locator(SUBMIT)
        draft_before = await draft(form)
        async with page.expect_response(
            lambda response: (
                response.url == self.matrix.url(mutation.path)
                and response.request.method == mutation.method
            )
        ) as observed:
            try:
                if keyboard:
                    await form.locator('[name="name"]').press("Enter")
                else:
                    await submit.click()
                if mutation.delay:
                    await asyncio.wait_for(mutation.server_responded.wait(), timeout=15)
                    assert page.url == initial_url and await form.is_visible()
                    for control in await form.locator(DRAFT_CONTROLS).all():
                        assert await control.is_disabled(), await control.evaluate(
                            "e => e.outerHTML"
                        )
                    await page.keyboard.press("Tab")
                    await page.keyboard.type("pending edit must be ignored")
                    await page.keyboard.press("Enter")
                    await submit.evaluate("button => button.click()")
                    await form.evaluate("form => form.requestSubmit()")
                    assert await draft(form) == draft_before
                    assert len(self.exchanges) == count + 1
                    assert self.unexpected == []
            finally:
                mutation.release.set()
        response = await observed.value
        assert response.status == mutation.status
        assert len(self.exchanges) == count + 1 and self.unexpected == []
        exchange = self.exchanges[-1]
        assert exchange["status"] == mutation.status
        assert exchange["content_type"].split(";")[0] == "application/json"
        assert exchange["body"] == mutation.body, exchange
        assert exchange["origin"] == self.matrix.origin
        # Chromium can add Sec-Fetch-Site after Playwright's request interception.
        assert exchange["fetch_site"] in {None, "same-origin"}
        assert self.fetches[count:] == [(mutation.method, mutation.path)], self.fetches
        exchange["client_path"] = self.fetches[count][1]
        # The real response body was captured before the successful save navigated away.
        if mutation.delay:
            exchange["pending_draft_controls_disabled"] = True
            exchange["pending_repeated_activation"] = "keyboard, click and requestSubmit"
        return exchange["response"]


@asynccontextmanager
async def browser_case(
    matrix: Matrix, label: str, theme: str
) -> AsyncIterator[tuple[ProjectBrowser, Any]]:
    browser = ProjectBrowser(matrix)
    context = await matrix.new_context(
        color_scheme=theme, viewport={"width": 390, "height": 844}, service_workers="block"
    )
    try:
        await context.add_init_script(f"localStorage.setItem('argus-theme', {json.dumps(theme)})")
        await context.expose_function(
            "__observeProjectWrite", lambda method, path: browser.fetches.append((method, path))
        )
        await context.add_init_script(
            """(() => {
              const fetch = window.fetch;
              window.fetch = function (input, options) {
                const method = (options?.method || input?.method || 'GET').toUpperCase();
                if (!['GET', 'HEAD'].includes(method)) {
                  window.__observeProjectWrite(method, String(input?.url || input));
                }
                return fetch.apply(this, arguments);
              };
            })()"""
        )
        await context.route("**/*", browser.route)
        page = matrix.attach(await context.new_page(), label)
        yield browser, page
    finally:
        await matrix.close_context(context)
        target = matrix.evidence / "cases" / f"{label}-{theme}-http.json"
        target.write_text(json.dumps(browser.exchanges, indent=2) + "\n")
    assert browser.unexpected == [], browser.unexpected


async def project_state(matrix: Matrix, remove_empty: str | None = None) -> dict[str, Any]:
    arguments = () if remove_empty is None else (remove_empty,)
    return await asyncio.to_thread(matrix.fixture_action, "project-state", *arguments)


def record_state(matrix: Matrix, name: str, state: dict[str, Any]) -> None:
    (matrix.evidence / "cases" / f"{name}-db.json").write_text(json.dumps(state, indent=2) + "\n")


async def _settle_page(page: Any) -> None:
    await page.wait_for_load_state("load")
    await page.wait_for_load_state("networkidle")


async def _goto_settled(page: Any, url: str) -> None:
    await page.goto(url)
    await _settle_page(page)


async def _wait_project_charts(page: Any, identity: str) -> None:
    from tests.browser.reporting_cases import _wait_charts_ready

    theme = await page.locator("html").get_attribute("data-theme")
    assert theme in {"dark", "light"}, theme
    await _wait_charts_ready(page, theme, expected_scope=f"project:{identity}")
    await _settle_page(page)


async def open_form(page: Any, mode: str) -> Any:
    if mode == "edit":
        project_id = urlsplit(page.url).path.rstrip("/").rsplit("/", 1)[-1]
        await _wait_project_charts(page, project_id)
    form = page.locator(f'form[data-project-record-form="{mode}"]')
    await form.wait_for(state="attached")
    if not await form.is_visible():
        summary = form.locator("xpath=ancestor::details[1]/summary")
        if await summary.count():
            await summary.click()
        else:
            label = "Edit project" if mode == "edit" else r"(Create|New|Add) project"
            await page.get_by_role("button", name=re.compile(label, re.IGNORECASE)).click()
    await form.wait_for(state="visible")
    await page.wait_for_function(
        """mode => !document.querySelector(
          `form[data-project-record-form="${mode}"] [name="name"]`
        )?.matches(':disabled')""",
        arg=mode,
    )
    return form


async def draft(form: Any) -> tuple[str, str, list[str]]:
    return (
        await form.locator('[name="name"]').input_value(),
        await form.locator('[name="description"]').input_value(),
        await form.locator(TARGET).evaluate_all(
            "fields => fields.map(field => field.hasAttribute('aria-describedby') "
            "? JSON.parse(field.value) : field.value)"
        ),
    )


async def check_readonly_authorization(page: Any, form: Any, *, confirmed: bool) -> None:
    fields = form.locator('[name="authorized_confirmed"]')
    for control in await fields.all():
        assert not await control.is_editable()
    value = r"^(?:authorization\s*[:-]?\s*)?(?:unconfirmed|not confirmed|false|no)$"
    if confirmed:
        value = r"^(?:authorization\s*[:-]?\s*)?(?:confirmed|true|yes)$"
    status = page.locator("main").get_by_text(re.compile(value, re.IGNORECASE))
    await status.first.wait_for(state="visible")


async def check_mobile(page: Any, form: Any, theme: str) -> None:
    assert await page.locator("html").get_attribute("data-theme") == theme
    assert await page.evaluate("innerWidth === 390 && document.documentElement.scrollWidth <= 391")
    assert await form.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    name = form.get_by_role("textbox", name=re.compile(r"name", re.IGNORECASE))
    description = form.get_by_role("textbox", name=re.compile(r"description", re.IGNORECASE))
    await name.focus()
    await page.keyboard.press("Tab")
    assert await description.evaluate("el => el === document.activeElement")
    assert await description.evaluate(
        """el => {
          const style = getComputedStyle(el);
          const visibleOutline = !['none', 'hidden'].includes(style.outlineStyle) &&
            parseFloat(style.outlineWidth) > 0 && style.outlineColor !== 'transparent' &&
            style.outlineColor !== 'rgba(0, 0, 0, 0)';
          return el.matches(':focus-visible') && (visibleOutline || style.boxShadow !== 'none');
        }"""
    )
    add = form.get_by_role("button", name=re.compile(r"add.*target", re.IGNORECASE))
    assert await add.get_attribute("data-project-target-add") is not None
    if await form.locator(TARGET).count():
        targets = form.get_by_role("textbox", name=re.compile(r"target", re.IGNORECASE))
        assert await targets.count() == await form.locator(TARGET).count()
        removes = form.get_by_role("button", name=re.compile(r"remove", re.IGNORECASE))
        assert await removes.count() == await form.locator(REMOVE).count() == await targets.count()
    assert (
        await form.get_by_role("button", name=re.compile(r"\S")).and_(form.locator(SUBMIT)).count()
        == 1
    )


async def set_targets(form: Any, values: list[str]) -> None:
    for _ in range(await form.locator(TARGET).count()):
        await form.locator(REMOVE).last.click()
    for value in values:
        await form.locator(ADD).click()
        await form.locator(TARGET).last.fill(value)
    assert (await draft(form))[2] == values


async def report(page: Any, matrix: Matrix, identity: str) -> None:
    url = matrix.url(f"/projects/{identity}")
    await page.wait_for_url(url)
    await page.wait_for_load_state("load")
    assert page.url == url
    await _wait_project_charts(page, identity)


def check_saved(
    state: dict[str, Any],
    response: dict[str, Any],
    *,
    name: str,
    description: str | None,
    targets: list[str],
    confirmed: bool,
) -> str:
    identity = response["id"]
    assert str(UUID(identity)) == identity
    expected = {
        "id": identity,
        "name": name,
        "description": description,
        "targets": targets,
        "authorized_confirmed": confirmed,
    }
    for stored in (response, state["projects"][identity]):
        assert {key: stored[key] for key in expected} == expected
    return identity


async def check_rendered_record(
    matrix: Matrix, page: Any, identity: str, name: str, description: str
) -> Any:
    await _goto_settled(page, matrix.url("/projects"))
    card = page.locator(f'[data-project-id="{identity}"]')
    link = card.get_by_role("link", name=name, exact=True)
    assert await link.get_attribute("href") == f"/projects/{identity}"
    await card.get_by_text(description, exact=True).wait_for(state="visible")
    assert await card.locator("[data-project-markup]").count() == 0
    await link.click()
    await report(page, matrix, identity)
    await page.reload()
    await _settle_page(page)
    await page.get_by_role("heading", name=name, exact=True).wait_for(state="visible")
    await page.get_by_text(description, exact=True).first.wait_for(state="visible")
    form = await open_form(page, "edit")
    assert (await draft(form))[:2] == (name, description)
    assert await page.locator("[data-project-markup]").count() == 0
    return form


async def create(matrix: Matrix) -> list[str]:
    before = await project_state(matrix)
    assert before["projects"] == {}
    async with browser_case(matrix, CREATE, "dark") as (browser, page):
        await _goto_settled(page, matrix.url("/projects"))
        assert await page.locator("[data-project-id]").count() == 0
        form = await open_form(page, "create")
        await form.locator('[name="name"]').fill(MARKUP_NAME)
        await form.locator('[name="description"]').fill(MARKUP_DESCRIPTION)
        await set_targets(form, [])
        await check_mobile(page, form, "dark")
        await page.screenshot(path=str(matrix.evidence / "project-record-create-dark-390.png"))
        response = await browser.save(
            page,
            form,
            Mutation(
                "POST",
                "/api/projects",
                {"name": MARKUP_NAME, "description": MARKUP_DESCRIPTION, "targets": []},
                201,
                delay=True,
            ),
            keyboard=True,
        )
        after = await project_state(matrix)
        identity = check_saved(
            after,
            response,
            name=MARKUP_NAME,
            description=MARKUP_DESCRIPTION,
            targets=[],
            confirmed=False,
        )
        assert set(after["projects"]) == {identity}
        assert after["collateral"] == before["collateral"]
        await report(page, matrix, identity)
        form = await check_rendered_record(matrix, page, identity, MARKUP_NAME, MARKUP_DESCRIPTION)
        assert (await draft(form))[2] == []
        await check_readonly_authorization(page, form, confirmed=False)
    record_state(matrix, CREATE, after)
    # Restore the empty guard condition required by the separate reporting fixture seed.
    assert await project_state(matrix, identity) == before
    return [
        "Started from an empty database and project list at 390 px.",
        "Keyboard submitted one delayed POST; pending controls blocked edits and repeats.",
        "HTTP 201 ProjectRead UUID matched exact stored fields, report URL and reloaded views.",
        "Empty targets and false read-only authorization round-tripped with escaped record markup.",
    ]


async def save_edit(
    matrix: Matrix,
    browser: ProjectBrowser,
    page: Any,
    form: Any,
    baseline: dict[str, Any],
    body: dict[str, Any],
    *,
    delay: bool = False,
) -> tuple[Any, dict[str, Any]]:
    from tests.browser.reporting_cases import PROJECT_A

    url = matrix.url(f"/projects/{PROJECT_A}")
    async with page.expect_event(
        "framenavigated", predicate=lambda frame: frame == page.main_frame and frame.url == url
    ):
        response = await browser.save(
            page, form, Mutation("PATCH", f"/api/projects/{PROJECT_A}", body, 200, delay=delay)
        )
    await report(page, matrix, PROJECT_A)
    state = await project_state(matrix)
    prior = baseline["projects"][PROJECT_A]
    expected = prior | body
    assert (
        check_saved(
            state,
            response,
            name=expected["name"],
            description=expected["description"],
            targets=expected["targets"],
            confirmed=True,
        )
        == PROJECT_A
    )
    assert state["collateral"] == baseline["collateral"]
    assert {key: row for key, row in state["projects"].items() if key != PROJECT_A} == {
        key: row for key, row in baseline["projects"].items() if key != PROJECT_A
    }
    await page.reload()
    await _settle_page(page)
    await page.get_by_role("heading", name=expected["name"], exact=True).wait_for(state="visible")
    form = await open_form(page, "edit")
    assert await draft(form) == (
        expected["name"],
        expected["description"] or "",
        expected["targets"],
    )
    await check_readonly_authorization(page, form, confirmed=True)
    return form, state


async def edit(matrix: Matrix) -> list[str]:
    from tests.browser.reporting_cases import PROJECT_A

    baseline = await asyncio.to_thread(matrix.fixture_action, "project-endings")
    original = baseline["projects"][PROJECT_A]
    assert original["authorized_confirmed"] is True
    assert original["targets"]
    assert all(row["count"] > 0 for row in baseline["collateral"].values())
    record_state(matrix, f"{EDIT}-before", baseline)
    async with browser_case(matrix, EDIT, "light") as (browser, page):
        await _goto_settled(page, matrix.url("/projects"))
        create_form = await open_form(page, "create")
        await check_mobile(page, create_form, "light")
        await page.screenshot(path=str(matrix.evidence / "project-record-create-light-390.png"))

        await _goto_settled(page, matrix.url(f"/projects/{PROJECT_A}"))
        form = await open_form(page, "edit")
        await check_mobile(page, form, "light")
        await page.screenshot(path=str(matrix.evidence / "project-record-edit-light-390.png"))

        await form.locator('[name="description"]').fill(MARKUP_DESCRIPTION)
        form, state = await save_edit(
            matrix, browser, page, form, baseline, {"description": MARKUP_DESCRIPTION}, delay=True
        )
        # Read back the PATCH result in both the list and canonical detail report.
        form = await check_rendered_record(
            matrix, page, PROJECT_A, original["name"], MARKUP_DESCRIPTION
        )
        assert (await draft(form))[2] == original["targets"]

        line_ending_target = form.locator(TARGET).first
        assert await form.locator("[data-project-target-format]").first.is_visible()
        literal_targets = [original["targets"][0] + "z", *original["targets"][1:]]
        await line_ending_target.fill(json.dumps(literal_targets[0]))
        form, state = await save_edit(
            matrix, browser, page, form, state, {"targets": literal_targets}
        )

        await set_targets(form, LOSSLESS_TARGETS)
        form, state = await save_edit(
            matrix, browser, page, form, state, {"targets": LOSSLESS_TARGETS}
        )
        await page.get_by_text(TARGET_MARKUP, exact=True).first.wait_for(state="visible")
        assert await page.locator("[data-project-markup]").count() == 0

        await form.locator('[name="description"]').fill("")
        form, state = await save_edit(matrix, browser, page, form, state, {"description": None})
        await set_targets(form, [])
        form, state = await save_edit(matrix, browser, page, form, state, {"targets": []})

        await form.locator('[name="name"]').fill("Renamed project record")
        _, state = await save_edit(
            matrix, browser, page, form, state, {"name": "Renamed project record"}
        )
    async with browser_case(matrix, EDIT, "dark") as (_browser, page):
        await _goto_settled(page, matrix.url(f"/projects/{PROJECT_A}"))
        form = await open_form(page, "edit")
        await check_mobile(page, form, "dark")
        await page.screenshot(path=str(matrix.evidence / "project-record-edit-dark-390.png"))
    record_state(matrix, f"{EDIT}-after", state)
    return [
        "Delayed description-only PATCH returned one HTTP 200 and blocked edits and repeats.",
        "Response UUID matched the report URL, stored record and reloaded views.",
        "Confirmed authorization and untouched targets survived the description-only edit.",
        "Target edit kept order, duplicates, whitespace, blank item and escaped markup.",
        "Editing a stored target retained its CRLF and CR separators in the exact PATCH JSON.",
        "Clearing sent only description null or targets []; renaming sent only name.",
        "Labeled create and edit controls fit 390 px in both themes with visible keyboard focus.",
        "Stored task, step, finding and other project rows stayed unchanged across all edits.",
    ]


async def check_failed_save(
    matrix: Matrix,
    browser: ProjectBrowser,
    page: Any,
    form: Any,
    mutation: Mutation,
    before: dict[str, Any],
    expected_detail: str,
) -> None:
    initial_url = page.url
    initial_draft = await draft(form)
    matrix.diagnostics.expect_http(ERRORS, mutation.path, mutation.status, expected_detail)
    response = await browser.save(page, form, mutation)
    assert expected_detail.lower() in json.dumps(response["detail"]).lower()
    error = form.locator("[data-project-record-error]")
    await error.wait_for(state="visible")
    assert (await error.inner_text()).strip()
    assert await error.evaluate(
        """el => !!el.closest(
          '[role="alert"], [role="status"], [aria-live="assertive"], [aria-live="polite"]'
        )"""
    )
    assert page.url == initial_url
    assert await form.is_visible()
    assert await draft(form) == initial_draft
    for control in await form.locator(DRAFT_CONTROLS).all():
        assert await control.is_enabled(), await control.evaluate("e => e.outerHTML")
    after = await project_state(matrix)
    assert after == before
    record_state(matrix, f"{ERRORS}-{mutation.status}", after)


async def errors(matrix: Matrix) -> list[str]:
    from tests.browser.reporting_cases import PROJECT_A, PROJECT_EMPTY

    baseline = await project_state(matrix)
    record_state(matrix, f"{ERRORS}-before", baseline)
    async with browser_case(matrix, ERRORS, "dark") as (browser, page):
        await _goto_settled(page, matrix.url(f"/projects/{PROJECT_A}"))
        form = await open_form(page, "edit")
        description = "Keep this invalid\x00 description"
        await form.locator('[name="description"]').fill(description)
        assert (await draft(form))[1] == description
        path = f"/api/projects/{PROJECT_A}"
        await check_failed_save(
            matrix,
            browser,
            page,
            form,
            Mutation("PATCH", path, {"description": description}, 422),
            baseline,
            "project text cannot contain null characters",
        )
        description = "Keep this blocked description"
        await form.locator('[name="description"]').fill(description)
        await set_targets(form, ["  blocked.invalid  ", ""])
        await check_failed_save(
            matrix,
            browser,
            page,
            form,
            Mutation(
                "PATCH",
                path,
                {"description": description, "targets": ["  blocked.invalid  ", ""]},
                403,
                reject_origin=True,
            ),
            baseline,
            "Origin must match the request scheme, host and port",
        )

        # Keep the already-open edit form after the fixture removes its childless record.
        await _goto_settled(page, matrix.url(f"/projects/{PROJECT_EMPTY}"))
        form = await open_form(page, "edit")
        await form.locator('[name="name"]').fill("Keep this stale name")
        without_project = await project_state(matrix, PROJECT_EMPTY)
        assert without_project == baseline | {
            "projects": {
                key: row for key, row in baseline["projects"].items() if key != PROJECT_EMPTY
            }
        }
        record_state(matrix, f"{ERRORS}-before-404", without_project)
        await check_failed_save(
            matrix,
            browser,
            page,
            form,
            Mutation(
                "PATCH", f"/api/projects/{PROJECT_EMPTY}", {"name": "Keep this stale name"}, 404
            ),
            without_project,
            "Project not found",
        )
    return [
        "Mounted app returned 422 on invalid stored text, 403 on a mismatched loopback Origin, "
        "and 404 after the open draft's project was removed.",
        "All errors preserved the draft, restored controls and updated a live region.",
        "Each request left all project, task, step and finding rows at its pre-request state.",
        "Only the project POST and PATCH routes received browser case mutations.",
    ]
