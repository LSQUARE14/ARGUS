"""Read-only HTML catalog pages for persisted projects and scan templates.

This standalone router owns ``GET /projects`` and ``GET /templates`` for the
reporting handoff. It exposes its own injectable Jinja2 template provider so
tests can render the exact page templates through a tests-only ``DictLoader``
without importing other reporting routers or creating production UI files.

Projects are listed in a deterministic ``(name ASC, id ASC)`` order with
persisted task and finding counts. Templates are listed in the same
deterministic order, split into preset and custom lists, and paired with the
canonical ``ToolName`` members as display metadata. Every query disables
session autoflush; no handler writes, flushes, or commits.
"""

from __future__ import annotations

from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.enums import ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.task import ScanTask
from app.models.template import ScanTemplate
from app.schemas.project import ProjectSummary
from app.schemas.template import TemplateRead
from app.schemas.ui import ProjectListViewModel, TemplateListViewModel

_PROJECTS_TEMPLATE: Final[str] = "pages/projects.html"
_TEMPLATES_TEMPLATE: Final[str] = "pages/templates.html"

router = APIRouter(tags=["pages"])

_DEFAULT_TEMPLATES: Final[Jinja2Templates] = Jinja2Templates(directory="app/templates")


def get_templates() -> Jinja2Templates:
    """Return the Jinja2 environment used to render the catalog pages.

    Tests override this dependency with an in-memory, autoescaping loader
    without creating or modifying production ``app/templates`` files.
    """
    return _DEFAULT_TEMPLATES


async def _list_projects(session: AsyncSession) -> list[ProjectSummary]:
    """Read projects with their stored task and finding counts."""
    task_count = (
        select(func.count(ScanTask.id))
        .where(ScanTask.project_id == Project.id)
        .correlate(Project)
        .scalar_subquery()
        .label("task_count")
    )
    findings_count = (
        select(func.count(Finding.id))
        .where(Finding.project_id == Project.id)
        .correlate(Project)
        .scalar_subquery()
        .label("findings_count")
    )
    statement = (
        select(
            Project.id,
            Project.name,
            Project.description,
            Project.targets,
            Project.authorized_confirmed,
            Project.created_at,
            Project.updated_at,
            task_count,
            findings_count,
        )
        .order_by(Project.name.asc(), Project.id.asc())
        .execution_options(autoflush=False)
    )
    rows = (await session.execute(statement)).all()
    return [ProjectSummary.model_validate(dict(row._mapping)) for row in rows]


async def _list_templates(session: AsyncSession) -> list[TemplateRead]:
    """Read persisted scan templates in deterministic name order."""
    statement = (
        select(
            ScanTemplate.id,
            ScanTemplate.name,
            ScanTemplate.is_preset,
            ScanTemplate.tool_configs,
            ScanTemplate.created_at,
            ScanTemplate.updated_at,
        )
        .order_by(ScanTemplate.name.asc(), ScanTemplate.id.asc())
        .execution_options(autoflush=False)
    )
    rows = (await session.execute(statement)).all()
    return [TemplateRead.model_validate(dict(row._mapping)) for row in rows]


@router.get("/projects", response_class=HTMLResponse)
async def projects_page(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    templates: Annotated[Jinja2Templates, Depends(get_templates)],
) -> HTMLResponse:
    """Render the persisted project catalog, including an empty list."""
    view_model = ProjectListViewModel(projects=await _list_projects(session))
    context: dict[str, Any] = {
        "projects": view_model.projects,
        "request": request,
    }
    return templates.TemplateResponse(
        request=request,
        name=_PROJECTS_TEMPLATE,
        context=context,
    )


@router.get("/templates", response_class=HTMLResponse)
async def templates_page(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db)],
    templates: Annotated[Jinja2Templates, Depends(get_templates)],
) -> HTMLResponse:
    """Render preset/custom template inventories and available tools."""
    stored_templates = await _list_templates(session)
    view_model = TemplateListViewModel(
        presets=[template for template in stored_templates if template.is_preset],
        custom_templates=[template for template in stored_templates if not template.is_preset],
        available_tools=list(ToolName),
    )
    context: dict[str, Any] = {
        "presets": view_model.presets,
        "custom_templates": view_model.custom_templates,
        "available_tools": view_model.available_tools,
        "request": request,
    }
    return templates.TemplateResponse(
        request=request,
        name=_TEMPLATES_TEMPLATE,
        context=context,
    )
