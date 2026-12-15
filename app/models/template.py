"""Reusable scan template model."""

from typing import Any

from sqlalchemy import Boolean, String, UniqueConstraint, false
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ScanTemplate(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A preset or user-saved collection of per-tool configuration."""

    __tablename__ = "scan_templates"
    __table_args__ = (UniqueConstraint("name", name="uq_scan_templates_name"),)

    name: Mapped[str] = mapped_column(String(120))
    is_preset: Mapped[bool] = mapped_column(Boolean, server_default=false())
    tool_configs: Mapped[dict[str, Any]] = mapped_column(JSONB)
