"""Deduplicated reconnaissance finding model."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    desc,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKeyMixin
from app.models.enums import FindingType, Severity, ToolName, enum_values


class Finding(UUIDPrimaryKeyMixin, Base):
    """One normalized scanner observation with monotonic enrichment identity."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("task_id", "dedup_key", name="uq_findings_task_dedup"),
        Index(
            "ix_findings_task_discovered_at_id",
            "task_id",
            desc("discovered_at"),
            desc("id"),
        ),
        Index("ix_findings_project_severity", "project_id", "severity"),
    )

    task_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scan_tasks.id", ondelete="CASCADE"),
    )
    step_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("task_steps.id", ondelete="CASCADE"),
    )
    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("projects.id", ondelete="CASCADE"),
    )
    tool_name: Mapped[ToolName] = mapped_column(
        Enum(
            ToolName,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        )
    )
    finding_type: Mapped[FindingType] = mapped_column(
        Enum(
            FindingType,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        )
    )
    target: Mapped[str] = mapped_column(String(512))
    title: Mapped[str] = mapped_column(String(512))
    severity: Mapped[Severity] = mapped_column(
        Enum(
            Severity,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        ),
        server_default=Severity.INFO.value,
    )
    port: Mapped[int | None] = mapped_column(Integer)
    status_code: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))
    url: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        server_default=text("'{}'::jsonb"),
    )
    raw_line: Mapped[str] = mapped_column(Text)
    dedup_key: Mapped[str] = mapped_column(String(64))
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )
