"""Scan task model."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, Text, true
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import ExecutionMode, TaskStatus, enum_values


class ScanTask(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A frozen, executable scan within a project."""

    __tablename__ = "scan_tasks"

    project_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("projects.id", ondelete="CASCADE"),
    )
    template_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scan_templates.id", ondelete="SET NULL"),
    )
    name: Mapped[str] = mapped_column(String(200))
    targets: Mapped[list[str]] = mapped_column(JSONB)
    execution_mode: Mapped[ExecutionMode] = mapped_column(
        Enum(
            ExecutionMode,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        )
    )
    chain_discovered_assets: Mapped[bool] = mapped_column(Boolean, server_default=true())
    resolved_config: Mapped[dict[str, Any]] = mapped_column(JSONB)
    status: Mapped[TaskStatus] = mapped_column(
        Enum(
            TaskStatus,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        ),
        server_default=TaskStatus.PENDING.value,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    paused_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)
