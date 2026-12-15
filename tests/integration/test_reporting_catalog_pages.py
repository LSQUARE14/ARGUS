"""Guarded PostgreSQL and ASGI contract checks for catalog page routes."""

from __future__ import annotations

import hashlib
import re
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.routing import APIRoute
from fastapi.templating import Jinja2Templates
from jinja2 import DictLoader, Environment
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.background import BackgroundTask
from starlette.requests import Request

from app.db.session import get_db
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.reporting_catalog_pages import get_templates, router
from app.schemas.project import ProjectSummary
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig
from app.schemas.template import TemplateRead

BASE_TIME = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

_TEMPLATE_SOURCES: dict[str, str] = {
    "pages/projects.html": (
        "{% for project in projects %}"
        '<article data-project-id="{{ project.id }}">'
        "{{ project.name }}|{{ project.task_count }}|{{ project.findings_count }}"
        "</article>"
        "{% else %}<p>No projects recorded.</p>{% endfor %}"
    ),
    "pages/templates.html": (
        "{% for template in presets %}"
        '<article data-kind="preset">{{ template.name }}|'
        "{{ template.tool_configs.subfinder.threads }}|"
        "{{ template.tool_configs.nmap.threads }}</article>"
        "{% else %}<p>No presets recorded.</p>{% endfor %}"
        "{% for template in custom_templates %}"
        '<article data-kind="custom">{{ template.name }}|'
        "{{ template.tool_configs.subfinder.threads }}|"
        "{{ template.tool_configs.nmap.threads }}</article>"
        "{% else %}<p>No custom templates recorded.</p>{% endfor %}"
        '<p class="tools">{% for tool in available_tools %}{{ tool }},{% endfor %}</p>'
    ),
}

_UI_ROOTS = (Path("app/templates"), Path("app/static"))


@dataclass(frozen=True)
class _TemplateCall:
    """Record one template render requested by a catalog page handler."""

    name: str
    context: dict[str, Any]
    request: Request


class _RecordingTemplates:
    """Test-only wrapper recording exact template names and flattened contexts."""

    def __init__(self, env: Environment) -> None:
        self.env = env
        self._templates = Jinja2Templates(env=env)
        self.calls: list[_TemplateCall] = []

    def TemplateResponse(  # noqa: N802 - mirrors the Starlette method name
        self,
        request: Request,
        name: str,
        context: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
    ) -> HTMLResponse:
        self.calls.append(_TemplateCall(name=name, context=dict(context or {}), request=request))
        return self._templates.TemplateResponse(
            request=request,
            name=name,
            context=context,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )


@dataclass(frozen=True)
class _TaskScope:
    project_id: UUID
    task_id: UUID
    step_id: UUID


async def _assert_recon_test(session: AsyncSession) -> None:
    database = await session.scalar(text("SELECT current_database()"))
    assert database == "recon_test"


@asynccontextmanager
async def _guarded_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        await _assert_recon_test(session)
        yield session


@asynccontextmanager
async def _client(application: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


def _ui_paths() -> set[Path]:
    paths: set[Path] = set()
    for root in _UI_ROOTS:
        if root.exists():
            paths.update(root.rglob("*"))
    return paths


@pytest.fixture()
def recording_templates() -> _RecordingTemplates:
    """Build an autoescaping in-memory template environment for tests only."""
    environment = Environment(loader=DictLoader(_TEMPLATE_SOURCES), autoescape=True)
    return _RecordingTemplates(environment)


@pytest.fixture()
async def guarded_session_factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Prove the test session factory connects to the isolated recon_test database."""
    async with session_factory() as session:
        await _assert_recon_test(session)
    yield session_factory


@pytest.fixture()
async def catalog_app(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> AsyncIterator[FastAPI]:
    """Mount only the catalog router with guarded DB and test templates."""
    application = FastAPI()
    application.include_router(router)

    async def override_get_db() -> AsyncIterator[AsyncSession]:
        async with guarded_session_factory() as session:
            yield session

    def override_get_templates() -> _RecordingTemplates:
        return recording_templates

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[get_templates] = override_get_templates
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


async def _create_project(
    session: AsyncSession,
    *,
    name: str,
    project_id: UUID | None = None,
    description: str | None = None,
    targets: list[str] | None = None,
    authorized_confirmed: bool = True,
    created_at: datetime = BASE_TIME,
    updated_at: datetime = BASE_TIME,
) -> Project:
    project = Project(
        id=project_id or uuid4(),
        name=name,
        description=description,
        targets=["example.test"] if targets is None else targets,
        authorized_confirmed=authorized_confirmed,
        created_at=created_at,
        updated_at=updated_at,
    )
    session.add(project)
    await session.flush()
    return project


async def _create_task(
    session: AsyncSession,
    project_id: UUID,
    *,
    name: str,
    status: TaskStatus = TaskStatus.PENDING,
) -> _TaskScope:
    task_id = uuid4()
    step_id = uuid4()
    session.add(
        ScanTask(
            id=task_id,
            project_id=project_id,
            name=name,
            targets=["example.test"],
            execution_mode=ExecutionMode.SEQUENTIAL,
            chain_discovered_assets=False,
            resolved_config={},
            status=status,
        )
    )
    await session.flush()
    session.add(
        TaskStep(
            id=step_id,
            task_id=task_id,
            tool_name=ToolName.NMAP,
            step_order=0,
            input_targets=["example.test"],
            status=TaskStatus.PENDING,
            checkpoint_data={},
        )
    )
    await session.flush()
    return _TaskScope(project_id=project_id, task_id=task_id, step_id=step_id)


async def _add_finding(session: AsyncSession, scope: _TaskScope, label: str) -> UUID:
    finding_id = uuid4()
    session.add(
        Finding(
            id=finding_id,
            task_id=scope.task_id,
            step_id=scope.step_id,
            project_id=scope.project_id,
            tool_name=ToolName.NMAP,
            finding_type=FindingType.PORT,
            target="example.test",
            title=f"Finding {label}",
            severity=Severity.INFO,
            details={"label": label},
            raw_line=f"raw {label}",
            dedup_key=hashlib.sha256(label.encode()).hexdigest(),
            discovered_at=BASE_TIME,
        )
    )
    await session.flush()
    return finding_id


async def _create_template(
    session: AsyncSession,
    *,
    name: str,
    is_preset: bool,
    tool_configs: ToolExecutionConfig,
    template_id: UUID | None = None,
    created_at: datetime = BASE_TIME,
    updated_at: datetime = BASE_TIME,
) -> ScanTemplate:
    template = ScanTemplate(
        id=template_id or uuid4(),
        name=name,
        is_preset=is_preset,
        tool_configs=tool_configs.model_dump(mode="json"),
        created_at=created_at,
        updated_at=updated_at,
    )
    session.add(template)
    await session.flush()
    return template


def test_catalog_router_registers_only_get_routes() -> None:
    api_routes = [route for route in router.routes if isinstance(route, APIRoute)]
    assert len(api_routes) == 2
    assert {route.path: route.methods for route in api_routes} == {
        "/projects": {"GET"},
        "/templates": {"GET"},
    }


async def test_catalog_routes_reject_mutation_methods(catalog_app: FastAPI) -> None:
    async with _client(catalog_app) as client:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            for path in ("/projects", "/templates"):
                response = await client.request(method, path)
                assert response.status_code == 405


def test_get_templates_default_provider_does_not_create_ui_files() -> None:
    before = _ui_paths()
    templates = get_templates()
    assert isinstance(templates, Jinja2Templates)
    assert _ui_paths() == before


async def test_catalog_routes_do_not_create_ui_owned_files(
    catalog_app: FastAPI,
    recording_templates: _RecordingTemplates,
) -> None:
    before = _ui_paths()
    async with _client(catalog_app) as client:
        for path in ("/projects", "/templates"):
            response = await client.get(path)
            assert response.status_code == 200
    assert len(recording_templates.calls) == 2
    assert _ui_paths() == before


async def test_projects_page_renders_persisted_projects_in_deterministic_order(
    catalog_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    alpha_early_id = UUID("00000000-0000-0000-0000-000000000001")
    alpha_late_id = UUID("00000000-0000-0000-0000-000000000002")
    bravo_id = uuid4()
    zulu_id = uuid4()
    alpha_early_time = BASE_TIME + timedelta(days=1)
    bravo_created_time = BASE_TIME + timedelta(days=2)
    bravo_updated_time = BASE_TIME + timedelta(days=3)
    alpha_late_time = BASE_TIME + timedelta(days=4)
    zulu_time = BASE_TIME + timedelta(days=5)

    async with _guarded_session(guarded_session_factory) as session:
        await _create_project(
            session,
            project_id=zulu_id,
            name="zulu",
            targets=["zulu.test"],
            created_at=zulu_time,
            updated_at=zulu_time,
        )
        await _create_project(
            session,
            project_id=alpha_late_id,
            name="alpha",
            targets=["late.test"],
            created_at=alpha_late_time,
            updated_at=alpha_late_time,
        )
        await _create_project(
            session,
            project_id=bravo_id,
            name="bravo",
            description="Two tasks",
            targets=["bravo.test", "192.0.2.0/24"],
            authorized_confirmed=False,
            created_at=bravo_created_time,
            updated_at=bravo_updated_time,
        )
        await _create_project(
            session,
            project_id=alpha_early_id,
            name="alpha",
            description="Early alpha",
            targets=["early.test"],
            authorized_confirmed=False,
            created_at=alpha_early_time,
            updated_at=alpha_early_time,
        )
        await _create_task(
            session,
            alpha_early_id,
            name="alpha task",
            status=TaskStatus.PAUSED,
        )
        bravo_task_one = await _create_task(
            session,
            bravo_id,
            name="bravo one",
            status=TaskStatus.RUNNING,
        )
        bravo_task_two = await _create_task(
            session,
            bravo_id,
            name="bravo two",
            status=TaskStatus.COMPLETED,
        )
        await _add_finding(session, bravo_task_one, "bravo-1")
        await _add_finding(session, bravo_task_one, "bravo-2")
        await _add_finding(session, bravo_task_two, "bravo-3")
        await session.commit()

    async with _client(catalog_app) as client:
        first = await client.get("/projects")
        second = await client.get("/projects")

    assert first.status_code == 200
    assert first.headers["content-type"].startswith("text/html")
    assert first.text == second.text
    assert len(recording_templates.calls) == 2
    expected_order = [alpha_early_id, alpha_late_id, bravo_id, zulu_id]
    for call in recording_templates.calls:
        assert call.name == "pages/projects.html"
        assert set(call.context) == {"projects", "request"}
        request = call.context["request"]
        assert isinstance(request, Request)
        assert request.url.path == "/projects"
        raw_projects = call.context["projects"]
        assert isinstance(raw_projects, list)
        assert all(isinstance(project, ProjectSummary) for project in raw_projects)
        projects = cast(list[ProjectSummary], raw_projects)
        assert [project.id for project in projects] == expected_order

    assert (
        recording_templates.calls[0].context["projects"]
        == (recording_templates.calls[1].context["projects"])
    )
    projects = cast(list[ProjectSummary], recording_templates.calls[0].context["projects"])
    by_id = {project.id: project for project in projects}

    alpha_early = by_id[alpha_early_id]
    assert alpha_early.name == "alpha"
    assert alpha_early.description == "Early alpha"
    assert alpha_early.targets == ["early.test"]
    assert alpha_early.authorized_confirmed is False
    assert alpha_early.created_at == alpha_early_time
    assert alpha_early.updated_at == alpha_early_time
    assert alpha_early.task_count == 1
    assert alpha_early.findings_count == 0

    alpha_late = by_id[alpha_late_id]
    assert alpha_late.name == "alpha"
    assert alpha_late.description is None
    assert alpha_late.targets == ["late.test"]
    assert alpha_late.authorized_confirmed is True
    assert alpha_late.created_at == alpha_late_time
    assert alpha_late.updated_at == alpha_late_time
    assert alpha_late.task_count == 0
    assert alpha_late.findings_count == 0

    bravo = by_id[bravo_id]
    assert bravo.name == "bravo"
    assert bravo.description == "Two tasks"
    assert bravo.targets == ["bravo.test", "192.0.2.0/24"]
    assert bravo.authorized_confirmed is False
    assert bravo.created_at == bravo_created_time
    assert bravo.updated_at == bravo_updated_time
    assert bravo.task_count == 2
    assert bravo.findings_count == 3

    zulu = by_id[zulu_id]
    assert zulu.name == "zulu"
    assert zulu.description is None
    assert zulu.targets == ["zulu.test"]
    assert zulu.authorized_confirmed is True
    assert zulu.created_at == zulu_time
    assert zulu.updated_at == zulu_time
    assert zulu.task_count == 0
    assert zulu.findings_count == 0

    rendered = re.findall(
        r'<article data-project-id="([0-9a-f-]+)">([^<]*)</article>',
        first.text,
    )
    assert rendered == [
        (str(alpha_early_id), "alpha|1|0"),
        (str(alpha_late_id), "alpha|0|0"),
        (str(bravo_id), "bravo|2|3"),
        (str(zulu_id), "zulu|0|0"),
    ]


async def test_projects_page_renders_meaningful_empty_view(
    catalog_app: FastAPI,
    recording_templates: _RecordingTemplates,
) -> None:
    async with _client(catalog_app) as client:
        response = await client.get("/projects")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "No projects recorded." in response.text
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    assert call.name == "pages/projects.html"
    assert set(call.context) == {"projects", "request"}
    assert call.context["projects"] == []
    request = call.context["request"]
    assert isinstance(request, Request)
    assert request.url.path == "/projects"


async def test_templates_page_splits_presets_and_custom_templates_with_tools(
    catalog_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    alpha_preset_id = uuid4()
    zulu_preset_id = uuid4()
    beta_custom_id = uuid4()
    zeta_custom_id = uuid4()
    alpha_config = PRESET_CONFIGS["Deep"]
    zulu_config = PRESET_CONFIGS["Quick"]
    beta_config = PRESET_CONFIGS["Standard"].model_copy(deep=True)
    beta_config.nmap.threads = 187
    beta_config.dirsearch.headers = {"X-Catalog": "custom"}
    zeta_config = PRESET_CONFIGS["Standard"]
    timestamps = {
        "alpha-preset": BASE_TIME + timedelta(days=1),
        "zulu-preset": BASE_TIME + timedelta(days=2),
        "beta-custom": BASE_TIME + timedelta(days=3),
        "zeta-custom": BASE_TIME + timedelta(days=4),
    }

    async with _guarded_session(guarded_session_factory) as session:
        await _create_template(
            session,
            template_id=zulu_preset_id,
            name="zulu-preset",
            is_preset=True,
            tool_configs=zulu_config,
            created_at=timestamps["zulu-preset"],
            updated_at=timestamps["zulu-preset"],
        )
        await _create_template(
            session,
            template_id=zeta_custom_id,
            name="zeta-custom",
            is_preset=False,
            tool_configs=zeta_config,
            created_at=timestamps["zeta-custom"],
            updated_at=timestamps["zeta-custom"],
        )
        await _create_template(
            session,
            template_id=alpha_preset_id,
            name="alpha-preset",
            is_preset=True,
            tool_configs=alpha_config,
            created_at=timestamps["alpha-preset"],
            updated_at=timestamps["alpha-preset"],
        )
        await _create_template(
            session,
            template_id=beta_custom_id,
            name="beta-custom",
            is_preset=False,
            tool_configs=beta_config,
            created_at=timestamps["beta-custom"],
            updated_at=timestamps["beta-custom"],
        )
        await session.commit()

    async with _client(catalog_app) as client:
        response = await client.get("/templates")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    assert call.name == "pages/templates.html"
    assert set(call.context) == {
        "presets",
        "custom_templates",
        "available_tools",
        "request",
    }
    request = call.context["request"]
    assert isinstance(request, Request)
    assert request.url.path == "/templates"

    raw_presets = call.context["presets"]
    assert isinstance(raw_presets, list)
    assert all(isinstance(template, TemplateRead) for template in raw_presets)
    presets = cast(list[TemplateRead], raw_presets)
    assert [template.name for template in presets] == ["alpha-preset", "zulu-preset"]

    raw_custom = call.context["custom_templates"]
    assert isinstance(raw_custom, list)
    assert all(isinstance(template, TemplateRead) for template in raw_custom)
    custom_templates = cast(list[TemplateRead], raw_custom)
    assert [template.name for template in custom_templates] == ["beta-custom", "zeta-custom"]

    expected_templates = {
        "alpha-preset": (alpha_preset_id, True, alpha_config),
        "zulu-preset": (zulu_preset_id, True, zulu_config),
        "beta-custom": (beta_custom_id, False, beta_config),
        "zeta-custom": (zeta_custom_id, False, zeta_config),
    }
    for template in [*presets, *custom_templates]:
        expected_id, expected_preset, expected_config = expected_templates[template.name]
        assert template.id == expected_id
        assert template.is_preset is expected_preset
        assert template.tool_configs == expected_config
        assert template.created_at == timestamps[template.name]
        assert template.updated_at == timestamps[template.name]

    available_tools = call.context["available_tools"]
    assert isinstance(available_tools, list)
    assert available_tools == list(ToolName)
    assert [tool.value for tool in available_tools] == [
        "subfinder",
        "nmap",
        "dirsearch",
        "nuclei",
    ]
    assert all(isinstance(tool, ToolName) for tool in available_tools)

    rendered = re.findall(
        r'<article data-kind="([^"]+)">([^<]*)</article>',
        response.text,
    )
    assert rendered == [
        ("preset", "alpha-preset|25|10"),
        ("preset", "zulu-preset|10|10"),
        ("custom", "beta-custom|25|187"),
        ("custom", "zeta-custom|25|10"),
    ]
    tools_match = re.search(r'<p class="tools">([^<]*)</p>', response.text)
    assert tools_match is not None
    assert tools_match.group(1) == "subfinder,nmap,dirsearch,nuclei,"


async def test_templates_page_empty_state_keeps_available_enum_tools(
    catalog_app: FastAPI,
    recording_templates: _RecordingTemplates,
) -> None:
    async with _client(catalog_app) as client:
        response = await client.get("/templates")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "No presets recorded." in response.text
    assert "No custom templates recorded." in response.text
    assert len(recording_templates.calls) == 1
    call = recording_templates.calls[0]
    assert call.name == "pages/templates.html"
    assert set(call.context) == {
        "presets",
        "custom_templates",
        "available_tools",
        "request",
    }
    assert call.context["presets"] == []
    assert call.context["custom_templates"] == []
    assert call.context["available_tools"] == list(ToolName)
    request = call.context["request"]
    assert isinstance(request, Request)
    assert request.url.path == "/templates"


async def test_injected_loader_preserves_raw_context_and_autoescapes_output(
    catalog_app: FastAPI,
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    project_markup = '<script>alert("project")</script>'
    template_markup = '<img src=x onerror="alert(1)">'
    async with _guarded_session(guarded_session_factory) as session:
        await _create_project(session, name=project_markup)
        await _create_template(
            session,
            name=template_markup,
            is_preset=False,
            tool_configs=PRESET_CONFIGS["Quick"],
        )
        await session.commit()

    async with _client(catalog_app) as client:
        projects_response = await client.get("/projects")
        templates_response = await client.get("/templates")

    assert projects_response.status_code == 200
    assert templates_response.status_code == 200
    assert len(recording_templates.calls) == 2

    project_call = recording_templates.calls[0]
    raw_projects = project_call.context["projects"]
    assert isinstance(raw_projects, list)
    assert len(raw_projects) == 1
    assert isinstance(raw_projects[0], ProjectSummary)
    assert raw_projects[0].name == project_markup
    assert project_markup not in projects_response.text
    assert "&lt;script&gt;alert(" in projects_response.text

    templates_call = recording_templates.calls[1]
    raw_custom = templates_call.context["custom_templates"]
    assert isinstance(raw_custom, list)
    assert len(raw_custom) == 1
    assert isinstance(raw_custom[0], TemplateRead)
    assert raw_custom[0].name == template_markup
    assert template_markup not in templates_response.text
    assert "&lt;img src=x onerror=" in templates_response.text


async def test_catalog_pages_do_not_autoflush_or_persist_pending_writes(
    guarded_session_factory: async_sessionmaker[AsyncSession],
    recording_templates: _RecordingTemplates,
) -> None:
    async with _guarded_session(guarded_session_factory) as session:
        baseline_project = await _create_project(session, name="commit-project")
        baseline_template = await _create_template(
            session,
            name="commit-template",
            is_preset=False,
            tool_configs=PRESET_CONFIGS["Quick"],
        )
        await session.commit()

    async with _guarded_session(guarded_session_factory) as pending_session:
        pending_project = Project(
            id=uuid4(),
            name="pending-project",
            description=None,
            targets=["pending.test"],
            authorized_confirmed=True,
            created_at=BASE_TIME,
            updated_at=BASE_TIME,
        )
        pending_template = ScanTemplate(
            id=uuid4(),
            name="pending-template",
            is_preset=True,
            tool_configs=PRESET_CONFIGS["Quick"].model_dump(mode="json"),
            created_at=BASE_TIME,
            updated_at=BASE_TIME,
        )
        pending_session.add_all([pending_project, pending_template])

        application = FastAPI()
        application.include_router(router)

        async def override_get_db() -> AsyncIterator[AsyncSession]:
            yield pending_session

        def override_get_templates() -> _RecordingTemplates:
            return recording_templates

        application.dependency_overrides[get_db] = override_get_db
        application.dependency_overrides[get_templates] = override_get_templates
        try:
            async with _client(application) as client:
                projects_response = await client.get("/projects")
                templates_response = await client.get("/templates")
        finally:
            application.dependency_overrides.clear()

        assert projects_response.status_code == 200
        assert templates_response.status_code == 200
        assert len(pending_session.new) == 2
        assert any(obj is pending_project for obj in pending_session.new)
        assert any(obj is pending_template for obj in pending_session.new)
        assert len(pending_session.dirty) == 0

        async with _guarded_session(guarded_session_factory) as verify_session:
            project_names = (
                await verify_session.scalars(
                    select(Project.name)
                    .order_by(Project.name.asc())
                    .execution_options(autoflush=False)
                )
            ).all()
            template_names = (
                await verify_session.scalars(
                    select(ScanTemplate.name)
                    .order_by(ScanTemplate.name.asc())
                    .execution_options(autoflush=False)
                )
            ).all()
        assert list(project_names) == ["commit-project"]
        assert list(template_names) == ["commit-template"]

        assert len(recording_templates.calls) == 2
        project_call = recording_templates.calls[0]
        assert project_call.name == "pages/projects.html"
        assert set(project_call.context) == {"projects", "request"}
        raw_projects = project_call.context["projects"]
        assert isinstance(raw_projects, list)
        assert all(isinstance(project, ProjectSummary) for project in raw_projects)
        projects = cast(list[ProjectSummary], raw_projects)
        assert [project.name for project in projects] == ["commit-project"]
        assert projects[0].id == baseline_project.id
        assert projects[0].task_count == 0
        assert projects[0].findings_count == 0
        assert "pending-project" not in projects_response.text

        template_call = recording_templates.calls[1]
        assert template_call.name == "pages/templates.html"
        assert set(template_call.context) == {
            "presets",
            "custom_templates",
            "available_tools",
            "request",
        }
        assert template_call.context["presets"] == []
        raw_custom = template_call.context["custom_templates"]
        assert isinstance(raw_custom, list)
        assert all(isinstance(template, TemplateRead) for template in raw_custom)
        custom_templates = cast(list[TemplateRead], raw_custom)
        assert [template.name for template in custom_templates] == ["commit-template"]
        assert custom_templates[0].id == baseline_template.id
        assert "pending-template" not in templates_response.text
