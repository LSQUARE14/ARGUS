"""Idempotent, non-clobbering scan-template preset seeding."""

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.template import ScanTemplate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig


async def seed_preset_templates(session: AsyncSession) -> None:
    """Insert missing presets while preserving all operator edits on restart."""
    validated_presets = [
        (name, ToolExecutionConfig.model_validate(config))
        for name, config in PRESET_CONFIGS.items()
    ]

    for name, preset_config in validated_presets:
        statement = (
            insert(ScanTemplate)
            .values(
                name=name,
                is_preset=True,
                tool_configs=preset_config.model_dump(mode="json"),
            )
            .on_conflict_do_nothing(constraint="uq_scan_templates_name")
        )
        await session.execute(statement)

    await session.commit()
