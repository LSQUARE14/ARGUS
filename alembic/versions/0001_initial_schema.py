"""Create the canonical five-table schema and recursive JSONB merge helper."""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op
from app.models.enums import (
    ExecutionMode,
    FindingType,
    Severity,
    TaskStatus,
    ToolName,
    enum_values,
)

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DEEP_MERGE_SQL = """
SELECT CASE
    WHEN jsonb_typeof(original) = 'object' AND jsonb_typeof(incoming) = 'object' THEN
        COALESCE(
            (
                SELECT jsonb_object_agg(
                    merged_keys.key,
                    CASE
                        WHEN original ? merged_keys.key AND incoming ? merged_keys.key THEN
                            recon_jsonb_deep_merge(
                                original -> merged_keys.key,
                                incoming -> merged_keys.key
                            )
                        WHEN incoming ? merged_keys.key THEN incoming -> merged_keys.key
                        ELSE original -> merged_keys.key
                    END
                )
                FROM (
                    SELECT jsonb_object_keys(original) AS key
                    UNION
                    SELECT jsonb_object_keys(incoming)
                ) AS merged_keys
            ),
            '{}'::jsonb
        )
    ELSE incoming
END
"""


def upgrade() -> None:
    """Create tables, constraints, indexes, and the recursive merge function."""
    op.execute(
        "CREATE FUNCTION recon_jsonb_deep_merge(original jsonb, incoming jsonb) "
        "RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$" + _DEEP_MERGE_SQL + "$$"
    )

    op.create_table(
        "projects",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            primary_key=True,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("targets", postgresql.JSONB(), nullable=False),
        sa.Column(
            "authorized_confirmed",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_table(
        "scan_templates",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            primary_key=True,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("is_preset", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("tool_configs", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("name", name="uq_scan_templates_name"),
    )
    op.create_table(
        "scan_tasks",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            primary_key=True,
        ),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("template_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("targets", postgresql.JSONB(), nullable=False),
        sa.Column(
            "execution_mode",
            sa.Enum(
                ExecutionMode,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            nullable=False,
        ),
        sa.Column(
            "chain_discovered_assets",
            sa.Boolean(),
            server_default=sa.true(),
            nullable=False,
        ),
        sa.Column("resolved_config", postgresql.JSONB(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                TaskStatus,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            server_default=TaskStatus.PENDING.value,
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["template_id"], ["scan_templates.id"], ondelete="SET NULL"),
    )
    op.create_table(
        "task_steps",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            primary_key=True,
        ),
        sa.Column("task_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "tool_name",
            sa.Enum(
                ToolName,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            nullable=False,
        ),
        sa.Column("step_order", sa.Integer(), nullable=False),
        sa.Column("input_targets", postgresql.JSONB(), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                TaskStatus,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            server_default=TaskStatus.PENDING.value,
            nullable=False,
        ),
        sa.Column("pid", sa.Integer(), nullable=True),
        sa.Column("pgid", sa.Integer(), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column(
            "checkpoint_data",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["task_id"], ["scan_tasks.id"], ondelete="CASCADE"),
    )
    op.create_table(
        "findings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            primary_key=True,
        ),
        sa.Column("task_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("step_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "tool_name",
            sa.Enum(
                ToolName,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            nullable=False,
        ),
        sa.Column(
            "finding_type",
            sa.Enum(
                FindingType,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            nullable=False,
        ),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column(
            "severity",
            sa.Enum(
                Severity,
                native_enum=False,
                length=32,
                values_callable=enum_values,
            ),
            server_default=Severity.INFO.value,
            nullable=False,
        ),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=16), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("raw_line", sa.Text(), nullable=False),
        sa.Column("dedup_key", sa.String(length=64), nullable=False),
        sa.Column(
            "discovered_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["task_id"], ["scan_tasks.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["step_id"], ["task_steps.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("task_id", "dedup_key", name="uq_findings_task_dedup"),
    )
    op.create_index(
        "ix_findings_task_discovered_at_id",
        "findings",
        ["task_id", sa.text("discovered_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_findings_project_severity",
        "findings",
        ["project_id", "severity"],
    )


def downgrade() -> None:
    """Remove the schema in dependency order, then remove the helper."""
    op.drop_index("ix_findings_project_severity", table_name="findings")
    op.drop_index("ix_findings_task_discovered_at_id", table_name="findings")
    op.drop_table("findings")
    op.drop_table("task_steps")
    op.drop_table("scan_tasks")
    op.drop_table("scan_templates")
    op.drop_table("projects")
    op.execute("DROP FUNCTION recon_jsonb_deep_merge(jsonb, jsonb)")
