"""Real shell rendering, independent of pending Phase 2 page registration."""

from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
from jinja2 import Environment, FileSystemLoader, StrictUndefined, UndefinedError, select_autoescape
from starlette.requests import Request

from app.models.enums import ChartName, TaskStatus
from app.schemas.finding import FindingFilterParams
from app.schemas.ui import FindingsTableViewModel
from tests.browser import reporting_fixtures as fixtures

ROOT = Path(__file__).resolve().parents[2]


class ShellParser(HTMLParser):
    """Collect landmarks and links without relying on formatting."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def render_shell(path: str, title: str = "Reports") -> str:
    environment = Environment(
        loader=FileSystemLoader(ROOT / "app/templates"),
        autoescape=select_autoescape(),
        undefined=StrictUndefined,
    )
    request = Request({"type": "http", "path": path, "headers": [], "scheme": "http"})
    return environment.get_template("base.html").render(request=request, page_title=title)


@pytest.mark.parametrize(
    ("path", "active"),
    [
        ("/", "/"),
        ("/projects", "/projects"),
        ("/projects/00000000-0000-0000-0000-000000000001", "/projects"),
        ("/tasks/00000000-0000-0000-0000-000000000002", "/projects"),
        ("/templates", "/templates"),
    ],
)
def test_reporting_navigation_and_landmarks(path: str, active: str) -> None:
    parser = ShellParser()
    parser.feed(render_shell(path))
    current = [attrs["href"] for tag, attrs in parser.tags if attrs.get("aria-current")]
    assert current == [active]
    links = [attrs["href"] for tag, attrs in parser.tags if tag == "a"]
    assert links == ["#main-content", "/", "/", "/projects", "/templates"]
    assert any(tag == "main" and attrs.get("id") == "main-content" for tag, attrs in parser.tags)
    assert any(
        tag == "nav" and attrs.get("aria-label") == "Main navigation" for tag, attrs in parser.tags
    )
    assert not any(tag == "form" for tag, _attrs in parser.tags)


def test_shell_escapes_title_and_uses_local_assets_before_styles() -> None:
    html = render_shell("/", "<script>alert('finding')</script>")
    assert "&lt;script&gt;" in html
    assert "<script>alert" not in html
    assert html.index("/static/js/theme.js") < html.index("/static/css/app.css")
    parser = ShellParser()
    parser.feed(html)
    icon_links = [
        attrs for tag, attrs in parser.tags if tag == "link" and attrs.get("rel") == "icon"
    ]
    assert icon_links == [{"rel": "icon", "type": "image/svg+xml", "href": "/static/favicon.svg"}]
    assets = [
        attrs.get("src", attrs.get("href", ""))
        for tag, attrs in parser.tags
        if tag in {"script", "link"}
    ]
    assert assets == [
        "/static/favicon.svg",
        "/static/js/theme.js",
        "/static/css/app.css",
        "/static/vendor/htmx-2.0.4.min.js",
        "/static/js/reporting.js",
        "/static/js/task-live.js",
    ]
    for asset in assets:
        assert isinstance(asset, str)
        assert (ROOT / "app" / asset.lstrip("/")).is_file()


def test_shell_can_be_extended_without_fake_runtime_data() -> None:
    environment = Environment(
        loader=FileSystemLoader(ROOT / "app/templates"), autoescape=select_autoescape()
    )
    template = environment.from_string(
        '{% extends "base.html" %}{% block content %}<h1>{{ heading }}</h1>{% endblock %}'
    )
    request = Request({"type": "http", "path": "/", "headers": []})
    html = template.render(request=request, heading="Saved reports")
    assert "<h1>Saved reports</h1>" in html
    assert "<h1>" not in render_shell("/")


def render_report(
    template: str, model: object, path: str, *, dump: bool = False, query: str = ""
) -> str:
    environment = Environment(
        loader=FileSystemLoader(ROOT / "app/templates"),
        autoescape=select_autoescape(),
        undefined=StrictUndefined,
    )
    request = Request(
        {
            "type": "http",
            "path": path,
            "headers": [],
            "scheme": "http",
            "server": ("fixture", 80),
            "query_string": query.encode(),
        }
    )
    context = (
        model.model_dump(mode="python")
        if dump
        else {field: getattr(model, field) for field in type(model).model_fields}
    )
    context.setdefault("theme", request.query_params.get("theme", "dark"))
    return environment.get_template(template).render(request=request, **context)


@pytest.mark.parametrize("editing", [False, True], ids=["create", "edit"])
def test_row38_project_record_form_wiring(editing: bool) -> None:
    if editing:
        model = fixtures.project_detail()
        model.project.name = "<b data-injected-project-markup>Record</b>"
        model.project.description = "</textarea><input data-injected-project-markup>"
        model.project.targets = ["  duplicate.invalid ", "", "  duplicate.invalid "]
        path = f"/projects/{model.project.id}"
        html = render_report("pages/project_detail.html", model, path)
    else:
        html = render_report("pages/projects.html", fixtures.projects(empty=True), "/projects")
    parser = ShellParser()
    parser.feed(html)
    forms = [attrs for tag, attrs in parser.tags if tag == "form"]
    record_forms = [form for form in forms if "data-project-record-form" in form]
    assert [form.get("data-project-record-form") for form in record_forms] == [
        "edit" if editing else "create"
    ]
    controls = {
        attrs.get("id"): attrs
        for tag, attrs in parser.tags
        if tag in {"input", "textarea"}
        and attrs.get("id") in {"project-record-name", "project-record-description"}
    }
    assert set(controls) == {"project-record-name", "project-record-description"}
    assert {attrs.get("name") for attrs in controls.values()} == {"name", "description"}
    labels = {attrs.get("for") for tag, attrs in parser.tags if tag == "label"}
    assert all(attrs.get("id") in labels for attrs in controls.values())
    errors = [attrs for _, attrs in parser.tags if "data-project-record-error" in attrs]
    assert len(errors) == 1
    assert errors[0].get("role") in {"alert", "status"}
    assert any(
        tag == "script" and attrs.get("src") == "/static/js/project-records.js"
        for tag, attrs in parser.tags
    )
    assert not any("data-injected-project-markup" in attrs for _, attrs in parser.tags)


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row32_global_totals_and_paged_findings(dump: bool) -> None:
    model = fixtures.dashboard()
    assert "scope_id" not in model.analytics.model_dump()
    first = render_report("pages/dashboard.html", model, "/", dump=dump)
    assert 'data-findings-projection data-page="1" data-pages="3"' in first
    assert 'data-metric="projects">2</strong>' in first
    assert 'data-metric="total-findings">5</strong>' in first
    assert "Finding 401" in first and "Finding 402" in first
    assert "Finding 403" not in first and "Finding 404" not in first
    assert 'href="http://fixture/?page=2"' in first
    second = render_report(
        "pages/dashboard.html", fixtures.dashboard(page=2), "/", dump=dump, query="page=2"
    )
    assert 'data-findings-projection data-page="2" data-pages="3"' in second
    assert "Finding 403" in second and "Finding 404" in second
    assert "Finding 401" not in second
    assert f'href="/tasks/{fixtures.TASK_B}"' in second
    assert f'href="/projects/{fixtures.PROJECT_B}"' in second
    assert 'rel="prev" href="http://fixture/?page=1"' in second
    assert 'rel="next" href="http://fixture/?page=3"' in second


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row32_two_project_counts_and_report_isolation(dump: bool) -> None:
    listing = render_report("pages/projects.html", fixtures.projects(), "/projects", dump=dump)
    assert "data-project-findings>3</dd>" in listing
    assert "data-project-findings>2</dd>" in listing
    assert f'href="/projects/{fixtures.PROJECT_A}"' in listing
    assert f'href="/projects/{fixtures.PROJECT_B}"' in listing
    alpha = render_report(
        "pages/project_detail.html",
        fixtures.project_detail(),
        f"/projects/{fixtures.PROJECT_A}",
        dump=dump,
    )
    beta = render_report(
        "pages/project_detail.html",
        fixtures.project_detail(fixtures.PROJECT_B),
        f"/projects/{fixtures.PROJECT_B}",
        dump=dump,
    )
    assert 'data-metric="total-findings">3</strong>' in alpha
    assert 'data-metric="total-findings">2</strong>' in beta
    assert f'href="/tasks/{fixtures.TASK_A}"' in alpha
    assert f'href="/tasks/{fixtures.TASK_SIBLING}"' in alpha
    assert str(fixtures.TASK_B) not in alpha
    assert str(fixtures.TASK_A) not in beta and str(fixtures.TASK_SIBLING) not in beta
    assert 'data-can-export="false"' in alpha
    assert f"/api/projects/{fixtures.PROJECT_A}/export" not in alpha
    assert f"/api/projects/{fixtures.PROJECT_B}/export?format=json" in beta
    assert f"/api/projects/{fixtures.PROJECT_B}/export?format=csv" in beta


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row32_empty_reports_have_useful_states(dump: bool) -> None:
    dashboard = render_report(
        "pages/dashboard.html", fixtures.dashboard(empty=True), "/", dump=dump
    )
    listing = render_report(
        "pages/projects.html", fixtures.projects(empty=True), "/projects", dump=dump
    )
    detail = render_report(
        "pages/project_detail.html",
        fixtures.project_detail(empty=True),
        f"/projects/{fixtures.PROJECT_A}",
        dump=dump,
    )
    assert "Your reporting workspace is ready" in dashboard
    assert "No findings to display" in dashboard and "No active tasks" in dashboard
    assert "No saved projects" in listing
    assert "No saved tasks" in detail
    assert 'data-can-export="true"' in detail
    assert f"/api/projects/{fixtures.PROJECT_A}/export?format=csv" in detail


def test_row32_untrusted_project_fields_are_escaped() -> None:
    model = fixtures.project_detail()
    model.project.name = '<img src=x onerror="alert(1)">'
    model.project.description = "<script>attack()</script>"
    model.project.targets = ["<svg onload=attack()>"]
    html = render_report("pages/project_detail.html", model, f"/projects/{fixtures.PROJECT_A}")
    assert "<img src=x" not in html and "<script>attack" not in html
    assert "&lt;img" in html and "&lt;script&gt;" in html and "&lt;svg" in html


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row32_chart_urls_preserve_global_and_project_scopes(dump: bool) -> None:
    dashboard = fixtures.dashboard()
    dashboard.artifact_input_revision = dashboard.current_data_revision
    dashboard.chart_urls = {
        ChartName.DISCOVERIES_BY_TOOL: "/api/dashboard/charts/discoveries_by_tool?theme=light&v=10"
    }
    global_html = render_report("pages/dashboard.html", dashboard, "/", dump=dump)
    assert (
        '<img src="/api/dashboard/charts/discoveries_by_tool?theme=light&amp;v=10"' in global_html
    )
    assert 'alt="Discoveries by tool for all projects"' in global_html
    project = fixtures.project_detail()
    project.artifact_input_revision = project.current_data_revision
    project.chart_urls = {
        ChartName.PORT_DISTRIBUTION: (
            f"/api/projects/{fixtures.PROJECT_A}/charts/port_distribution?theme=dark&v=11"
        )
    }
    html = render_report(
        "pages/project_detail.html", project, f"/projects/{fixtures.PROJECT_A}", dump=dump
    )
    assert f'<img src="/api/projects/{fixtures.PROJECT_A}/charts/port_distribution?' in html
    assert "theme=dark&amp;v=11" in html
    assert str(fixtures.PROJECT_B) not in html


@pytest.mark.parametrize("status", list(TaskStatus))
@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row33_all_task_and_step_statuses_without_execution_controls(
    status: TaskStatus, dump: bool
) -> None:
    model = fixtures.task_detail(status=status)
    html = render_report("pages/task_detail.html", model, f"/tasks/{fixtures.TASK_A}", dump=dump)
    assert f'data-status="{status}"' in html
    assert html.count(f'class="badge status-{status.lower()}"') == 5
    assert html.index("subfinder</strong>") < html.index("nmap</strong>")
    assert html.index("nmap</strong>") < html.index("dirsearch</strong>")
    assert html.index("dirsearch</strong>") < html.index("nuclei</strong>")
    parser = ShellParser()
    parser.feed(html)
    buttons = [attrs for tag, attrs in parser.tags if tag == "button"]
    action_buttons = [attrs for attrs in buttons if "data-task-action" in attrs]
    expected_actions = [
        action
        for action in model.allowed_actions
        if action in {"pause", "stop", "resume", "restart"}
    ]
    assert [attrs["data-task-action"] for attrs in action_buttons] == expected_actions
    assert len(buttons) == 3 + len(action_buttons)
    # Theme, charts retry, and the GET findings filter remain the only non-action buttons.
    assert all(
        attrs.get("class") == "theme-toggle"
        or "data-retry-charts" in attrs
        or attrs.get("type") == "submit"
        for attrs in buttons
        if "data-task-action" not in attrs
    )
    forms = [attrs for tag, attrs in parser.tags if tag == "form"]
    assert forms == [
        {
            "class": "findings-filters",
            "method": "get",
            "action": f"/tasks/{fixtures.TASK_A}",
            "aria-label": "Filter findings",
        }
    ]
    terminal = status in {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.STOPPED}
    assert f'data-can-export="{str(terminal).lower()}"' in html
    assert (f"/api/tasks/{fixtures.TASK_A}/export?format=json" in html) == terminal


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row33_sibling_task_reports_and_completed_reload_remain_isolated(dump: bool) -> None:
    first = render_report(
        "pages/task_detail.html", fixtures.task_detail(), f"/tasks/{fixtures.TASK_A}", dump=dump
    )
    sibling = render_report(
        "pages/task_detail.html",
        fixtures.task_detail(fixtures.TASK_SIBLING),
        f"/tasks/{fixtures.TASK_SIBLING}",
        dump=dump,
    )
    assert "Finding 401" in first and "Finding 402" in first and "Finding 403" not in first
    assert "Finding 403" in sibling and "Finding 401" not in sibling
    assert "Finding 404" not in first and "Finding 404" not in sibling
    assert 'data-metric="total-findings">2</strong>' in first
    assert 'data-metric="total-findings">1</strong>' in sibling
    assert first == render_report(
        "pages/task_detail.html", fixtures.task_detail(), f"/tasks/{fixtures.TASK_A}", dump=dump
    )


def test_row33_empty_results_and_authoritative_export_flag() -> None:
    model = fixtures.task_detail(empty=True)
    model.can_export = False  # Terminal status does not override backend eligibility.
    html = render_report("pages/task_detail.html", model, f"/tasks/{fixtures.TASK_A}")
    assert "No findings to display" in html and 'data-status="Completed"' in html
    assert f"/api/tasks/{fixtures.TASK_A}/export" not in html
    assert 'data-can-export="false"' in html
    model.steps = []
    model.task.started_at = None
    model.task.completed_at = None
    html = render_report("pages/task_detail.html", model, f"/tasks/{fixtures.TASK_A}")
    assert "No tool steps saved" in html and "Not started" in html and "Not finished" in html


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row33_untrusted_finding_task_and_step_text_is_escaped(dump: bool) -> None:
    model = fixtures.task_detail()
    model.task.name = "<svg onload=attack()>"
    model.task.error_message = "<script>taskAttack()</script>"
    model.steps[0].error_message = "<img src=x onerror=stepAttack()>"
    finding = model.findings_page.items[0]
    finding.title = "<img src=x onerror=findingAttack()>"
    finding.target = "<script>targetAttack()</script>"
    finding.url = "javascript:alert('urlAttack')"
    html = render_report("pages/task_detail.html", model, f"/tasks/{fixtures.TASK_A}", dump=dump)
    assert "&lt;svg" in html and "&lt;script&gt;taskAttack()" in html
    assert "&lt;img src=x onerror=stepAttack()" in html
    assert "&lt;img src=x onerror=findingAttack()" in html
    assert "&lt;script&gt;targetAttack()" in html
    assert 'href="javascript:' not in html
    parser = ShellParser()
    parser.feed(html)
    assert not any(attrs.get("onerror") or attrs.get("onload") for _tag, attrs in parser.tags)


@pytest.mark.parametrize("artifact", [None, 4, 5])
@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row33_chart_freshness_keeps_old_artifacts_pending(
    artifact: int | None, dump: bool
) -> None:
    model = fixtures.TargetChartsPanel(
        scope_type="task",
        scope_id=fixtures.TASK_A,
        theme="dark",
        cache_version=999,
        current_data_revision=5,
        artifact_input_revision=artifact,
        chart_urls={
            ChartName.SEVERITY_BREAKDOWN: (
                f"/api/tasks/{fixtures.TASK_A}/charts/severity_breakdown?theme=dark&v=999"
            )
        },
    )
    html = render_report(
        "partials/charts_panel.html", model, f"/partials/tasks/{fixtures.TASK_A}/charts", dump=dump
    )
    if artifact is None or artifact < 5:
        assert 'data-charts-pending="true"' in html
        assert "Charts are updating" in html and "<img" not in html
    else:
        assert 'data-charts-pending="false"' in html
        assert '<img src="/api/tasks/' in html
        assert "theme=dark&amp;v=999" in html
        assert 'alt="Severity breakdown for this task"' in html


def test_row33_missing_chart_revision_is_a_contract_error() -> None:
    model = fixtures.task_detail()
    environment = Environment(
        loader=FileSystemLoader(ROOT / "app/templates"),
        autoescape=select_autoescape(),
        undefined=StrictUndefined,
    )
    context = {
        field: getattr(model, field)
        for field in type(model).model_fields
        if field != "current_data_revision"
    }
    context.update(scope_type="task", scope_id=fixtures.TASK_A)
    with pytest.raises(UndefinedError, match="current_data_revision"):
        environment.get_template("partials/charts_panel.html").render(**context)


def test_row33_partials_have_exact_contexts_and_scoped_pagination_links() -> None:
    task = fixtures.task_detail()
    controls = fixtures.TargetTaskControls(
        task=task.task, steps=task.steps, allowed_actions=task.allowed_actions, can_export=False
    )
    html = render_report(
        "partials/task_controls.html", controls, f"/partials/tasks/{fixtures.TASK_A}/status"
    )
    assert 'data-can-export="false"' in html and f"/api/tasks/{fixtures.TASK_A}/export" not in html
    task.findings_page.pages = 2
    finding_model = FindingsTableViewModel(
        task_id=fixtures.TASK_A,
        findings_page=task.findings_page,
        filters=FindingFilterParams(tool="nmap", severity="high", q="host"),
    )
    html = render_report(
        "partials/findings_table.html",
        finding_model,
        f"/partials/tasks/{fixtures.TASK_A}/findings",
        query="tool=nmap&severity=high&q=host&page=1",
    )
    assert 'data-findings-projection data-page="1" data-pages="2"' in html
    assert (
        f'href="http://fixture/tasks/{fixtures.TASK_A}?tool=nmap&amp;severity=high&amp;q=host&amp;page=2"'
        in html
    )
    assert "/partials/tasks/" not in html


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row34_template_inventory_renders_supplied_configs_and_available_tools(dump: bool) -> None:
    html = render_report("pages/templates.html", fixtures.templates(), "/templates", dump=dump)
    for name in ("Quick", "Standard", "Deep", "Custom perimeter"):
        assert f"<h3>{name}</h3>" in html
    assert 'aria-label="Tools in Custom perimeter"' in html
    assert "17 threads" in html  # Custom value, not a preset-label-based approximation.
    assert "T3 · Top 1000 ports" in html and "Ports 1-65535" in html
    assert ">Disabled</span>" in html
    assert html.count('class="target-chip mono">') == 4
    parser = ShellParser()
    parser.feed(html)
    assert any(tag == "a" and attrs.get("href") == "/projects" for tag, attrs in parser.tags)
    buttons = [attrs for tag, attrs in parser.tags if tag == "button"]
    assert buttons[0].get("class") == "theme-toggle"
    assert any("data-template-new" in attrs for attrs in buttons)
    # Only the custom template exposes edit/delete actions; presets stay read-only.
    assert sum(attrs.get("data-template-action") == "edit" for attrs in buttons) == 1
    assert sum(attrs.get("data-template-action") == "delete" for attrs in buttons) == 1
    assert any(tag == "dialog" for tag, _attrs in parser.tags)
    assert any(tag == "form" for tag, _attrs in parser.tags)


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row34_empty_template_groups_and_available_tools(dump: bool) -> None:
    html = render_report(
        "pages/templates.html", fixtures.templates(empty=True), "/templates", dump=dump
    )
    assert "No preset templates" in html
    assert "No custom templates" in html
    assert "No tools reported as available" in html
    assert "data-template-id=" not in html


def test_row34_template_names_are_escaped_and_disabled_configs_are_not_advertised() -> None:
    model = fixtures.templates()
    model.custom_templates[0].name = '<img src=x onerror="attack()">'
    model.custom_templates[0].tool_configs.dirsearch.threads = 187
    html = render_report("pages/templates.html", model, "/templates")
    assert "&lt;img" in html and "<img src=x" not in html
    assert "187 threads" not in html
    assert 'aria-label="Tools in &lt;img' in html


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row33_long_step_error_retains_every_character(dump: bool) -> None:
    model = fixtures.task_detail(long_step_error=True)
    assert model.steps[-1].error_message == fixtures.LONG_STEP_ERROR
    html = render_report("pages/task_detail.html", model, f"/tasks/{fixtures.TASK_A}", dump=dump)
    assert f'<p class="help-text">{fixtures.LONG_STEP_ERROR}</p>' in html


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row34_long_valid_port_list_retains_every_port(dump: bool) -> None:
    model = fixtures.templates(long_ports=True)
    config = model.custom_templates[0].tool_configs.nmap
    assert config.nmap_top_ports is None and config.port_range == fixtures.LONG_PORT_RANGE
    html = render_report("pages/templates.html", model, "/templates", dump=dump)
    assert f"T3 · Ports {fixtures.LONG_PORT_RANGE}</span>" in html


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row35_findings_form_is_scoped_get_and_retains_combined_filters(dump: bool) -> None:
    html = render_report(
        "pages/task_detail.html",
        fixtures.task_detail(),
        f"/tasks/{fixtures.TASK_A}",
        dump=dump,
        query="tool=nmap&severity=high&q=host&page=2&page_size=1",
    )
    parser = ShellParser()
    parser.feed(html)
    forms = [attrs for tag, attrs in parser.tags if tag == "form"]
    assert len(forms) == 1 and forms[0]["method"] == "get"
    assert forms[0]["action"] == f"/tasks/{fixtures.TASK_A}"
    assert '<option value="nmap" selected>' in html and '<option value="high" selected>' in html
    assert 'name="q" value="host"' in html
    assert 'name="page" value="1"' in html
    assert 'name="page_size" value="1"' in html
    assert all(
        attrs.get("for") in {"filter-tool", "filter-severity", "filter-query"}
        for tag, attrs in parser.tags
        if tag == "label"
    )


def test_row35_search_and_chart_metadata_escape_without_script_execution() -> None:
    model = fixtures.task_detail()
    html = render_report(
        "pages/task_detail.html",
        model,
        f"/tasks/{fixtures.TASK_A}",
        query="q=%22%3E%3Csvg%20onload%3Dattack()%3E&theme=light",
    )
    assert 'data-chart-theme="light"' in html
    assert f'data-chart-scope="task:{fixtures.TASK_A}"' in html
    parser = ShellParser()
    parser.feed(html)
    assert not any(attrs.get("onload") for tag, attrs in parser.tags)
    assert any(
        tag == "input" and attrs.get("value") == '"><svg onload=attack()>'
        for tag, attrs in parser.tags
    )


@pytest.mark.parametrize("dump", [False, True], ids=["typed", "python-dump"])
def test_row36_live_status_hooks_keep_full_messages_escaped(dump: bool) -> None:
    model = fixtures.task_detail(long_step_error=True)
    model.task.error_message = '<img src=x onerror="attack()">'
    html = render_report("pages/task_detail.html", model, f"/tasks/{fixtures.TASK_A}", dump=dump)
    assert 'data-live-status role="status" hidden' in html
    assert "data-task-started" in html and "data-task-finished" in html
    assert "data-task-error" in html and "&lt;img" in html
    assert fixtures.LONG_STEP_ERROR in html
    assert "<img src=x" not in html


async def test_row36_fixture_stream_is_complete_before_transport_and_cache_recovers() -> None:
    """Stage fixture-wire proof, not acceptance of the still-pending production router."""
    from tests.browser import live_fixtures
    from tests.browser.reporting_fixture import app as fixture_app

    transport = httpx.ASGITransport(app=fixture_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://fixture") as client:
        path = f"/tasks/{fixtures.TASK_A}"
        page = await client.get(path, params={"tool": "nmap", "page": 2, "page_size": 1})
        assert "Finding 402" in page.text and "Finding 401" not in page.text
        frame = await client.get(f"/partials/tasks/{fixtures.TASK_A}/stream?once=true")
        assert frame.headers["content-type"].startswith("text/event-stream")
        assert frame.text.startswith("event: snapshot\ndata: ")
        payload = live_fixtures.Snapshot.model_validate_json(
            frame.text.split("data: ", 1)[1].strip()
        )
        assert payload.snapshot_cursor == 10
        assert {item.id for item in payload.findings} == {
            row.id for row in fixtures.all_findings() if row.task_id == fixtures.TASK_A
        }
        assert len(payload.findings) == 2 and payload.artifact_input_revision is None
        for name in ChartName:
            response = await client.get(f"/api/tasks/{fixtures.TASK_A}/charts/{name}?theme=dark")
            assert response.headers["content-type"] == "image/png"
            assert response.content.startswith(b"\x89PNG\r\n\x1a\n")
        partial = await client.get(f"/partials/tasks/{fixtures.TASK_A}/charts?theme=dark")
        assert 'data-charts-pending="false"' in partial.text
        assert 'data-artifact-input-revision="2"' in partial.text
        assert partial.text.count('<img src="/api/tasks/') == 4
        assert len(live_fixtures.QUEUES[fixtures.TASK_A]) == 0
        live_fixtures.CACHE.clear()
