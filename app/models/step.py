"""Individual tool execution step model."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UUIDPrimaryKeyMixin
from app.models.enums import TaskStatus, ToolName, enum_values


class TaskStep(UUIDPrimaryKeyMixin, Base):
    """One ordered scanner invocation belonging to a scan task."""

    __tablename__ = "task_steps"

    task_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("scan_tasks.id", ondelete="CASCADE"),
    )
    tool_name: Mapped[ToolName] = mapped_column(
        Enum(
            ToolName,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        )
    )
    step_order: Mapped[int] = mapped_column(Integer)
    input_targets: Mapped[list[str]] = mapped_column(JSONB)
    status: Mapped[TaskStatus] = mapped_column(
        Enum(
            TaskStatus,
            native_enum=False,
            length=32,
            values_callable=enum_values,
        ),
        server_default=TaskStatus.PENDING.value,
    )
    pid: Mapped[int | None] = mapped_column(Integer)
    pgid: Mapped[int | None] = mapped_column(Integer)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    checkpoint_data: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        server_default=text("'{}'::jsonb"),
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_message: Mapped[str | None] = mapped_column(Text)
