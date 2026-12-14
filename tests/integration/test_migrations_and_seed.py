"""Guarded PostgreSQL migration and preset-seed integration checks for row 1.5."""

import asyncio
import json
import os
import subprocess
import sys
from argparse import Namespace
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, cast
from uuid import UUID

import httpx
import pytest
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from fastapi import Depends, FastAPI
from pydantic import ValidationError
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from alembic import command
from app import models as _models  # noqa: F401  # Populate canonical metadata.
from app.db import seed as seed_module
from app.db.base import Base
from app.db.seed import seed_preset_templates
from app.db.session import get_db
from app.models.template import ScanTemplate
from app.schemas.scanner import PRESET_CONFIGS

ROOT = Path(__file__).resolve().parents[2]
TEST_DATABASE_URL = os.environ["TEST_DATABASE_URL"]
PRODUCTION_DATABASE_URL = "postgresql+asyncpg://recon:recon@db:5432/recon"

STANDALONE_GUARD_PROBE = """
import os
from argparse import Namespace
from importlib import import_module

import asyncpg
import sqlalchemy
import sqlalchemy.ext.asyncio
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext


def forbidden_database_access(*args, **kwargs):
    print("FORBIDDEN_DATABASE_ACCESS", flush=True)
    raise SystemExit(97)


sqlalchemy.create_engine = forbidden_database_access
sqlalchemy.create_async_engine = forbidden_database_access
sqlalchemy.ext.asyncio.create_async_engine = forbidden_database_access
sqlalchemy.ext.asyncio.async_engine_from_config = forbidden_database_access
asyncpg.connect = forbidden_database_access
asyncpg.create_pool = forbidden_database_access
async_engine_module = import_module("sqlalchemy.ext.asyncio.engine")
async_engine_module.create_async_engine = forbidden_database_access
async_engine_module.async_engine_from_config = forbidden_database_access
MigrationContext.run_migrations = forbidden_database_access

configuration = Config("alembic.ini")
configuration.cmd_opts = Namespace(x=["db_url=" + os.environ["OVERRIDE_DB_URL"]])
command.current(configuration)
"""


def _test_alembic_config() -> Config:
    configuration = Config(str(ROOT / "alembic.ini"))
    configuration.set_main_option("script_location", str(ROOT / "alembic"))
    configuration.cmd_opts = Namespace(x=[f"db_url={TEST_DATABASE_URL}"])
    return configuration


async def _assert_recon_test(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        database_name = (await connection.execute(text("SELECT current_database()"))).scalar_one()
    assert database_name == "recon_test"


async def _table_names(engine: AsyncEngine) -> set[str]:
    def read_names(connection: Connection) -> set[str]:
        return set(inspect(connection).get_table_names())

    async with engine.connect() as connection:
        return await connection.run_sync(read_names)


def _compare_canonical_metadata(connection: Connection) -> list[Any]:
    context = MigrationContext.configure(
        connection,
        opts={"compare_type": True, "compare_server_default": True},
    )
    return compare_metadata(context, Base.metadata)


async def _metadata_differences(engine: AsyncEngine) -> list[Any]:
    async with engine.connect() as connection:
        return await connection.run_sync(_compare_canonical_metadata)


async def _assert_reflected_server_defaults(engine: AsyncEngine) -> None:
    expected = {
        "projects": {
            "id": "gen_random_uuid()",
            "authorized_confirmed": "false",
            "created_at": "now()",
            "updated_at": "now()",
        },
        "scan_templates": {
            "id": "gen_random_uuid()",
            "is_preset": "false",
            "created_at": "now()",
            "updated_at": "now()",
        },
        "scan_tasks": {
            "id": "gen_random_uuid()",
            "chain_discovered_assets": "true",
            "status": "'Pending'::character varying",
            "created_at": "now()",
            "updated_at": "now()",
        },
        "task_steps": {
            "id": "gen_random_uuid()",
            "status": "'Pending'::character varying",
            "checkpoint_data": "'{}'::jsonb",
        },
        "findings": {
            "id": "gen_random_uuid()",
            "severity": "'info'::character varying",
            "details": "'{}'::jsonb",
            "discovered_at": "now()",
        },
    }

    def read_defaults(connection: Connection) -> dict[str, dict[str, str | None]]:
        inspector = inspect(connection)
        return {
            table_name: {
                column["name"]: column["default"]
                for column in inspector.get_columns(table_name)
                if column["name"] in expected_columns
            }
            for table_name, expected_columns in expected.items()
        }

    async with engine.connect() as connection:
        reflected = await connection.run_sync(read_defaults)
    assert reflected == expected


@pytest.mark.asyncio
async def test_engine_session_factory_and_dependency_use_recon_test(
    test_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    app: FastAPI,
    client: httpx.AsyncClient,
) -> None:
    """Prove both direct and FastAPI dependency sessions use the disposable DB."""
    from app.db import session as application_session

    assert application_session.engine is test_engine
    assert application_session.async_session_maker is session_factory
    await _assert_recon_test(test_engine)

    @app.get("/_test/current-database")
    async def current_database(
        session: Annotated[AsyncSession, Depends(get_db)],
    ) -> dict[str, str]:
        result = await session.execute(text("SELECT current_database()"))
        return {"database": cast("str", result.scalar_one())}

    response = await client.get("/_test/current-database")
    assert response.status_code == 200
    assert response.json() == {"database": "recon_test"}


def test_empty_explicit_db_url_is_rejected_before_connection() -> None:
    environment = os.environ.copy()
    environment["DATABASE_URL"] = TEST_DATABASE_URL
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "-x", "db_url=", "current"],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "ValueError: Alembic -x db_url must be non-empty when provided" in output


@pytest.mark.parametrize(
    ("override_url", "production_url", "expected_error"),
    [
        (
            f"{TEST_DATABASE_URL}?database=recon&passfile=_test",
            PRODUCTION_DATABASE_URL,
            "Alembic -x db_url must not contain query parameters",
        ),
        (
            f"{TEST_DATABASE_URL}?database=recon&application_name=recon_test",
            PRODUCTION_DATABASE_URL,
            "Alembic -x db_url must not contain query parameters",
        ),
        (
            f"{TEST_DATABASE_URL}?host=db&port=5432&passfile=_test",
            PRODUCTION_DATABASE_URL,
            "Alembic -x db_url must not contain query parameters",
        ),
        (
            "postgresql+asyncpg://recon:recon@other-db:5432/recon_test",
            PRODUCTION_DATABASE_URL,
            "Alembic -x db_url must exactly match settings.TEST_DATABASE_URL",
        ),
        (
            "postgresql+asyncpg://recon:recon@db:5432/other_test",
            PRODUCTION_DATABASE_URL,
            "Alembic -x db_url parsed database must be 'recon_test'",
        ),
        (
            TEST_DATABASE_URL,
            TEST_DATABASE_URL,
            "Alembic -x db_url must differ from settings.DATABASE_URL",
        ),
        (
            "postgresql+asyncpg://other:other@db:5432/recon_test",
            TEST_DATABASE_URL,
            "Alembic -x db_url normalized host/port/database identity",
        ),
        (
            TEST_DATABASE_URL,
            "postgresql+asyncpg://recon:recon@other-db:5432/recon_test",
            "Alembic -x db_url parsed database must differ from settings.DATABASE_URL database",
        ),
    ],
    ids=(
        "exact-database-passfile-attack",
        "database-query-override",
        "host-port-query-override",
        "arbitrary-test-host",
        "arbitrary-test-database",
        "raw-production-equality",
        "normalized-production-identity",
        "production-database-equality",
    ),
)
def test_standalone_explicit_url_attacks_abort_before_connection_or_migration(
    override_url: str,
    production_url: str,
    expected_error: str,
) -> None:
    environment = os.environ.copy()
    environment["TEST_DATABASE_URL"] = TEST_DATABASE_URL
    environment["DATABASE_URL"] = production_url
    environment["OVERRIDE_DB_URL"] = override_url
    result = subprocess.run(
        [sys.executable, "-c", STANDALONE_GUARD_PROBE],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode not in (0, 97)
    assert expected_error in output
    assert "FORBIDDEN_DATABASE_ACCESS" not in output


def test_valid_explicit_test_url_current_passes_live_identity_assertion() -> None:
    environment = os.environ.copy()
    environment["TEST_DATABASE_URL"] = TEST_DATABASE_URL
    environment["DATABASE_URL"] = PRODUCTION_DATABASE_URL
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-x",
            f"db_url={TEST_DATABASE_URL}",
            "current",
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "0001 (head)" in output


def test_downgrade_upgrade_restores_exact_schema_and_head(test_engine: AsyncEngine) -> None:
    """Run destructive migration work only after proving the live DB identity."""
    asyncio.run(_assert_recon_test(test_engine))
    configuration = _test_alembic_config()
    try:
        command.downgrade(configuration, "base")
        assert asyncio.run(_table_names(test_engine)) == {"alembic_version"}
    finally:
        command.upgrade(configuration, "head")

    assert asyncio.run(_metadata_differences(test_engine)) == []
    assert asyncio.run(_table_names(test_engine)) == {
        "alembic_version",
        *Base.metadata.tables.keys(),
    }
    asyncio.run(_assert_reflected_server_defaults(test_engine))


@pytest.mark.asyncio
async def test_recursive_jsonb_deep_merge(test_engine: AsyncEngine) -> None:
    original = {
        "nested": {"keep": 1, "replace": "old"},
        "array": [1, 2],
        "scalar": "old",
        "original_only": True,
    }
    incoming = {
        "nested": {"replace": "new", "added": 2},
        "array": [3],
        "scalar": None,
        "incoming_only": {"x": 1},
    }
    async with test_engine.connect() as connection:
        merged = (
            await connection.execute(
                text(
                    "SELECT recon_jsonb_deep_merge("
                    "CAST(:original AS JSONB), CAST(:incoming AS JSONB))"
                ),
                {"original": json.dumps(original), "incoming": json.dumps(incoming)},
            )
        ).scalar_one()
        replaced_array = (
            await connection.execute(
                text(
                    "SELECT recon_jsonb_deep_merge("
                    "CAST(:original AS JSONB), CAST(:incoming AS JSONB))"
                ),
                {"original": json.dumps({"key": [1]}), "incoming": json.dumps([2, 3])},
            )
        ).scalar_one()

    assert merged == {
        "nested": {"keep": 1, "replace": "new", "added": 2},
        "array": [3],
        "scalar": None,
        "original_only": True,
        "incoming_only": {"x": 1},
    }
    assert replaced_array == [2, 3]


@pytest.mark.asyncio
async def test_raw_sql_inserts_use_every_server_default(test_engine: AsyncEngine) -> None:
    async with test_engine.begin() as connection:
        project = (
            await connection.execute(
                text(
                    "INSERT INTO projects (name, targets) "
                    "VALUES ('raw project', CAST(:targets AS JSONB)) "
                    "RETURNING id, authorized_confirmed, created_at, updated_at"
                ),
                {"targets": json.dumps(["example.test"])},
            )
        ).one()
        assert isinstance(project.id, UUID)
        assert project.authorized_confirmed is False
        assert isinstance(project.created_at, datetime)
        assert isinstance(project.updated_at, datetime)
        assert project.created_at.tzinfo is not None

        template = (
            await connection.execute(
                text(
                    "INSERT INTO scan_templates (name, tool_configs) "
                    "VALUES ('raw template', '{}'::jsonb) "
                    "RETURNING id, is_preset, created_at, updated_at"
                )
            )
        ).one()
        assert isinstance(template.id, UUID)
        assert template.is_preset is False
        assert isinstance(template.created_at, datetime)
        assert isinstance(template.updated_at, datetime)

        task = (
            await connection.execute(
                text(
                    "INSERT INTO scan_tasks "
                    "(project_id, template_id, name, targets, execution_mode, resolved_config) "
                    "VALUES (:project_id, :template_id, 'raw task', '[]'::jsonb, "
                    "'sequential', '{}'::jsonb) "
                    "RETURNING id, chain_discovered_assets, status, created_at, updated_at"
                ),
                {"project_id": project.id, "template_id": template.id},
            )
        ).one()
        assert isinstance(task.id, UUID)
        assert task.chain_discovered_assets is True
        assert task.status == "Pending"
        assert isinstance(task.created_at, datetime)
        assert isinstance(task.updated_at, datetime)

        step = (
            await connection.execute(
                text(
                    "INSERT INTO task_steps (task_id, tool_name, step_order, input_targets) "
                    "VALUES (:task_id, 'nmap', 1, '[]'::jsonb) "
                    "RETURNING id, status, checkpoint_data"
                ),
                {"task_id": task.id},
            )
        ).one()
        assert isinstance(step.id, UUID)
        assert step.status == "Pending"
        assert step.checkpoint_data == {}

        finding = (
            await connection.execute(
                text(
                    "INSERT INTO findings "
                    "(task_id, step_id, project_id, tool_name, finding_type, target, title, "
                    "raw_line, dedup_key) VALUES (:task_id, :step_id, :project_id, "
                    "'nmap', 'port', 'example.test', 'raw finding', 'raw line', :dedup_key) "
                    "RETURNING id, severity, details, discovered_at"
                ),
                {
                    "task_id": task.id,
                    "step_id": step.id,
                    "project_id": project.id,
                    "dedup_key": "a" * 64,
                },
            )
        ).one()
        assert isinstance(finding.id, UUID)
        assert finding.severity == "info"
        assert finding.details == {}
        assert isinstance(finding.discovered_at, datetime)
        assert finding.discovered_at.tzinfo is not None


@pytest.mark.asyncio
async def test_seed_validates_all_presets_before_writing(
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        seed_module,
        "PRESET_CONFIGS",
        {"Would Be Valid": PRESET_CONFIGS["Quick"], "Invalid": {"nmap": {}}},
    )
    with pytest.raises(ValidationError):
        await seed_preset_templates(db_session)
    assert (await db_session.execute(select(ScanTemplate))).scalars().all() == []


@pytest.mark.asyncio
async def test_seed_restart_preserves_operator_patch(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Fresh sessions simulate restart and prove ON CONFLICT DO NOTHING semantics."""
    async with session_factory() as first_session:
        await seed_preset_templates(first_session)
        quick = (
            await first_session.execute(select(ScanTemplate).where(ScanTemplate.name == "Quick"))
        ).scalar_one()
        original_id = quick.id
        edited_config = quick.tool_configs.copy()
        edited_config["operator_edit"] = {"nested": {"preserved": True}}
        quick.tool_configs = edited_config
        await first_session.commit()
        await first_session.refresh(quick)
        edited_updated_at = quick.updated_at

    async with session_factory() as restart_session:
        await seed_preset_templates(restart_session)

    async with session_factory() as verification_session:
        templates = (await verification_session.execute(select(ScanTemplate))).scalars().all()
        by_name = {template.name: template for template in templates}
        assert set(by_name) == {"Quick", "Standard", "Deep"}
        assert by_name["Quick"].id == original_id
        assert by_name["Quick"].tool_configs == edited_config
        assert by_name["Quick"].updated_at == edited_updated_at
        assert all(template.is_preset for template in templates)
        assert by_name["Standard"].tool_configs == PRESET_CONFIGS["Standard"].model_dump(
            mode="json"
        )
        assert by_name["Deep"].tool_configs == PRESET_CONFIGS["Deep"].model_dump(mode="json")
