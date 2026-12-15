"""Typed CRUD for stored scan templates.

Preset and custom templates share the same stored contract. Creating a custom
template always stores ``is_preset=False``; updates never modify ``is_preset``.
Deleting a template leaves existing tasks intact: their frozen
``resolved_config`` stays and ``scan_tasks.template_id`` is cleared by the
database foreign key.
"""

from __future__ import annotations

from typing import Annotated, Self
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.template import ScanTemplate
from app.schemas.scanner import ToolExecutionConfig
from app.schemas.template import TemplateRead

router = APIRouter(prefix="/api/templates", tags=["templates"])

_TEMPLATE_NOT_FOUND = "Template not found"
_TEMPLATE_NAME_EXISTS = "Template name already exists"


class TemplateRecordCreate(BaseModel):
    """Strict template creation payload for user-saved templates."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    tool_configs: ToolExecutionConfig

    @model_validator(mode="after")
    def _validate_name(self) -> Self:
        if "\x00" in self.name:
            raise ValueError("template name cannot contain null characters")
        return self


class TemplateRecordUpdate(BaseModel):
    """Strict partial template update payload."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    tool_configs: ToolExecutionConfig | None = None

    @model_validator(mode="after")
    def _validate_update_fields(self) -> Self:
        provided = self.model_fields_set
        if "name" in provided and self.name is None:
            raise ValueError("name cannot be null")
        if "tool_configs" in provided and self.tool_configs is None:
            raise ValueError("tool_configs cannot be null")
        if self.name is not None and "\x00" in self.name:
            raise ValueError("template name cannot contain null characters")
        return self


def _template_not_found() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=_TEMPLATE_NOT_FOUND,
    )


def _name_exists() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=_TEMPLATE_NAME_EXISTS,
    )


@router.get("", response_model=list[TemplateRead])
async def list_templates(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> list[TemplateRead]:
    """List stored templates in deterministic name/id order."""
    statement = (
        select(ScanTemplate)
        .order_by(ScanTemplate.name.asc(), ScanTemplate.id.asc())
        .execution_options(autoflush=False)
    )
    templates = (await session.scalars(statement)).all()
    return [TemplateRead.model_validate(template) for template in templates]


@router.post("", response_model=TemplateRead, status_code=status.HTTP_201_CREATED)
async def create_template(
    payload: TemplateRecordCreate,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TemplateRead:
    """Create one user-saved custom template."""
    template = ScanTemplate(
        name=payload.name,
        is_preset=False,
        tool_configs=payload.tool_configs.model_dump(mode="json"),
    )
    session.add(template)
    try:
        await session.flush()
        await session.refresh(template)
        response = TemplateRead.model_validate(template)
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise _name_exists() from exc
    return response


@router.patch("/{template_id}", response_model=TemplateRead)
async def update_template(
    template_id: UUID,
    payload: TemplateRecordUpdate,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> TemplateRead:
    """Update mutable template fields while preserving ``is_preset``."""
    statement = (
        select(ScanTemplate)
        .where(ScanTemplate.id == template_id)
        .with_for_update()
        .execution_options(autoflush=False)
    )
    template = await session.scalar(statement)
    if template is None:
        await session.rollback()
        raise _template_not_found()

    provided = payload.model_fields_set
    if not provided:
        response = TemplateRead.model_validate(template)
        await session.rollback()
        return response

    if "name" in provided and payload.name is not None:
        template.name = payload.name
    if "tool_configs" in provided and payload.tool_configs is not None:
        template.tool_configs = payload.tool_configs.model_dump(mode="json")

    try:
        await session.flush()
        await session.refresh(template)
        response = TemplateRead.model_validate(template)
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise _name_exists() from exc
    return response


@router.delete("/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_template(
    template_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
) -> Response:
    """Delete any stored template; referencing tasks keep frozen config."""
    statement = (
        select(ScanTemplate)
        .where(ScanTemplate.id == template_id)
        .with_for_update()
        .execution_options(autoflush=False)
    )
    template = await session.scalar(statement)
    if template is None:
        await session.rollback()
        raise _template_not_found()

    await session.delete(template)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
