"""Standalone typed CRUD for passive Project records.

The router owns stored project metadata only. It never creates or controls
scan tasks, configures scanners, executes discovered assets, or contacts
targets. ``targets`` values are stored verbatim as inert text, and
``authorized_confirmed`` is display-only: requests cannot enable it through
this API and updates preserve the stored value.
"""

from __future__ import annotations

from typing import Annotated, Self
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import ConfigDict, model_validator
from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.finding import Finding
from app.models.project import Project
from app.models.task import ScanTask
from app.schemas.project import ProjectCreate, ProjectRead, ProjectUpdate

router = APIRouter(prefix="/api/projects", tags=["projects"])

_PROJECT_NOT_FOUND = "Project not found"
_PROJECT_NOT_EMPTY = "Project has child records"
_AUTHORIZATION_ERROR = "authorized_confirmed cannot be enabled through this API"


def _validate_project_text(
    name: str | None, description: str | None, targets: list[str] | None
) -> None:
    if any(
        value is not None and "\x00" in value for value in (name, description, *(targets or ()))
    ):
        raise ValueError("project text cannot contain null characters")


class ProjectRecordCreate(ProjectCreate):
    """Strict project creation payload with display-only authorization."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _validate_create_fields(self) -> Self:
        if self.authorized_confirmed:
            raise ValueError(_AUTHORIZATION_ERROR)
        _validate_project_text(self.name, self.description, self.targets)
        return self


class ProjectRecordUpdate(ProjectUpdate):
    """Strict partial update payload that preserves stored authorization."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def _validate_update_fields(self) -> Self:
        provided = self.model_fields_set
        if "name" in provided and self.name is None:
            raise ValueError("name cannot be null")
        if "targets" in provided and self.targets is None:
            raise ValueError("targets cannot be null")
        if self.authorized_confirmed:
            raise ValueError(_AUTHORIZATION_ERROR)
        _validate_project_text(self.name, self.description, self.targets)
        return self


def _project_not_found() -> HTTPException:
    """Build the uniform unknown-project response."""
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=_PROJECT_NOT_FOUND,
    )


@router.get("", response_model=list[ProjectRead])
async def list_project_records(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[ProjectRead]:
    """List stored project records in deterministic name/id order."""
    statement = (
        select(Project)
        .order_by(Project.name.asc(), Project.id.asc())
        .execution_options(autoflush=False)
    )
    projects = (await session.scalars(statement)).all()
    return [ProjectRead.model_validate(project) for project in projects]


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
async def create_project_record(
    payload: ProjectRecordCreate,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ProjectRead:
    """Store one passive project record with authorization forced off."""
    project = Project(
        name=payload.name,
        description=payload.description,
        # Store the supplied targets as inert JSONB text.
        targets=list(payload.targets),
        authorized_confirmed=False,
    )
    session.add(project)
    await session.flush()
    await session.refresh(project)
    await session.commit()
    return ProjectRead.model_validate(project)


@router.get("/{project_id}", response_model=ProjectRead)
async def get_project_record(
    project_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ProjectRead:
    """Read one stored project record or return 404."""
    statement = select(Project).where(Project.id == project_id).execution_options(autoflush=False)
    project = await session.scalar(statement)
    if project is None:
        raise _project_not_found()
    return ProjectRead.model_validate(project)


@router.patch("/{project_id}", response_model=ProjectRead)
async def update_project_record(
    project_id: UUID,
    payload: ProjectRecordUpdate,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> ProjectRead:
    """Update mutable stored metadata while preserving authorization."""
    statement = (
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(autoflush=False)
    )
    project = await session.scalar(statement)
    if project is None:
        await session.rollback()
        raise _project_not_found()

    provided = payload.model_fields_set
    if "name" in provided and payload.name is not None:
        project.name = payload.name
    if "description" in provided:
        project.description = payload.description
    if "targets" in provided and payload.targets is not None:
        project.targets = list(payload.targets)
    # ``authorized_confirmed`` is display-only: never assign the stored value.

    await session.flush()
    await session.refresh(project)
    await session.commit()
    return ProjectRead.model_validate(project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project_record(
    project_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    """Delete an empty project, rejecting any project with child records.

    The parent row is locked with ``FOR UPDATE`` before the child checks.
    PostgreSQL foreign-key checks for concurrent ``scan_tasks`` or
    ``findings`` inserts take ``FOR KEY SHARE`` on that row, which conflicts
    with ``FOR UPDATE``: inserts already in flight finish before the checks
    run, and inserts arriving later wait and fail if deletion commits.
    """
    statement = (
        select(Project)
        .where(Project.id == project_id)
        .with_for_update()
        .execution_options(autoflush=False)
    )
    project = await session.scalar(statement)
    if project is None:
        await session.rollback()
        raise _project_not_found()

    has_tasks = bool(
        await session.scalar(
            select(exists().where(ScanTask.project_id == project_id)).execution_options(
                autoflush=False
            )
        )
    )
    has_findings = bool(
        await session.scalar(
            select(exists().where(Finding.project_id == project_id)).execution_options(
                autoflush=False
            )
        )
    )
    if has_tasks or has_findings:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=_PROJECT_NOT_EMPTY,
        )

    await session.delete(project)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
