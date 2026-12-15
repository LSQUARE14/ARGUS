"""Read-only Pending Review listing for stored subdomain findings."""

from datetime import datetime
from typing import Annotated, Final, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.enums import FindingType
from app.models.finding import Finding
from app.models.project import Project

PENDING_REVIEW_STATUS: Final[Literal["Pending Review"]] = "Pending Review"
DEFAULT_PAGE_SIZE: Final[int] = 50
MAX_PAGE_SIZE: Final[int] = 200

router = APIRouter(prefix="/api/projects", tags=["pending-review"])


class PendingReviewItem(BaseModel):
    """Minimal read-only projection of one stored subdomain finding."""

    source_id: UUID
    display_name: str = Field(min_length=1, max_length=512)
    discovered_at: datetime
    status: Literal["Pending Review"] = PENDING_REVIEW_STATUS


class PendingReviewPage(BaseModel):
    """Deterministic page of Pending Review items within one project."""

    project_id: UUID
    items: list[PendingReviewItem]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=MAX_PAGE_SIZE)
    pages: int = Field(ge=0)


@router.get("/{project_id}/pending-review", response_model=PendingReviewPage)
async def list_pending_review(
    project_id: UUID,
    session: Annotated[AsyncSession, Depends(get_db)],
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
) -> PendingReviewPage:
    """List stored subdomain findings for a project as fixed Pending Review items.

    The listing is read-only: it projects the stored target as the display name
    and the source finding ID, orders by ``(discovered_at DESC, id DESC)``, and
    exposes no approval or queueing action.
    """
    scope_filters = (
        Finding.project_id == project_id,
        Finding.finding_type == FindingType.SUBDOMAIN,
    )
    offset = (page - 1) * page_size
    items: list[PendingReviewItem] = []
    with session.no_autoflush:
        project_exists = await session.scalar(select(Project.id).where(Project.id == project_id))
        if project_exists is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Project not found",
            )
        total = int(
            (await session.scalar(select(func.count(Finding.id)).where(*scope_filters))) or 0
        )
        if offset < total:
            rows = (
                await session.execute(
                    select(Finding.id, Finding.target, Finding.discovered_at)
                    .where(*scope_filters)
                    .order_by(Finding.discovered_at.desc(), Finding.id.desc())
                    .offset(offset)
                    .limit(page_size)
                )
            ).all()
            items = [
                PendingReviewItem(
                    source_id=source_id,
                    display_name=display_name,
                    discovered_at=discovered_at,
                )
                for source_id, display_name, discovered_at in rows
            ]

    return PendingReviewPage(
        project_id=project_id,
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )
