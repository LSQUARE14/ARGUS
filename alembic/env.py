"""Async Alembic environment with an explicit database URL override."""

import asyncio
import sys
from logging.config import fileConfig

from sqlalchemy import pool, text
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.ext.asyncio import async_engine_from_config

from alembic import context
from app import models as _models  # noqa: F401  # Register every table on Base.metadata.
from app.config import get_settings
from app.db.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _validate_explicit_test_url(
    override: str,
    configured_test_url: str,
    production_url: str,
) -> str:
    """Pin standalone test migrations to the validated disposable database."""
    configured_test_url = configured_test_url.strip()
    production_url = production_url.strip()
    if not override:
        raise ValueError("Alembic -x db_url must be non-empty when provided")
    if not override.endswith("_test"):
        raise ValueError("Alembic -x db_url must end with '_test'")
    if override == production_url:
        raise ValueError("Alembic -x db_url must differ from settings.DATABASE_URL")

    try:
        parsed_test = make_url(override)
        parsed_production = make_url(production_url)
    except ArgumentError as exc:
        raise ValueError("Alembic database URLs must be valid SQLAlchemy URLs") from exc

    if parsed_test.query:
        raise ValueError("Alembic -x db_url must not contain query parameters")
    if parsed_test.database != "recon_test":
        raise ValueError("Alembic -x db_url parsed database must be 'recon_test'")

    test_identity = (parsed_test.host, parsed_test.port, parsed_test.database)
    production_identity = (
        parsed_production.host,
        parsed_production.port,
        parsed_production.database,
    )
    if test_identity == production_identity:
        raise ValueError(
            "Alembic -x db_url normalized host/port/database identity "
            "must differ from settings.DATABASE_URL"
        )
    if parsed_test.database == parsed_production.database:
        raise ValueError(
            "Alembic -x db_url parsed database must differ from settings.DATABASE_URL database"
        )
    if override != configured_test_url:
        raise ValueError("Alembic -x db_url must exactly match settings.TEST_DATABASE_URL")
    return override


def _get_database_url() -> str:
    """Return a pinned explicit test URL or the unchanged development URL."""
    overrides = context.get_x_argument(as_dictionary=True)
    settings = get_settings()
    if "db_url" in overrides:
        production_url = settings.DATABASE_URL
        if production_url == settings.TEST_DATABASE_URL:
            # The strict pytest guard saves the original URL before pinning the
            # process to TEST_DATABASE_URL. Standalone equal URLs still fail.
            pytest_guard = sys.modules.get("tests.conftest") or sys.modules.get("conftest")
            production_url = getattr(
                pytest_guard,
                "_ORIGINAL_DATABASE_URL",
                production_url,
            )
        return _validate_explicit_test_url(
            overrides["db_url"].strip(),
            settings.TEST_DATABASE_URL,
            production_url,
        )
    return settings.DATABASE_URL


def _migration_configuration() -> dict[str, object]:
    """Build engine options without ConfigParser interpreting URL percent signs."""
    configuration = config.get_section(config.config_ini_section, {}) or {}
    configuration["sqlalchemy.url"] = _get_database_url()
    return configuration


def _do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def _run_async_migrations() -> None:
    explicit_test_connection = "db_url" in context.get_x_argument(as_dictionary=True)
    connectable = async_engine_from_config(
        _migration_configuration(),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    try:
        async with connectable.connect() as connection:
            if explicit_test_connection:
                current_database = (
                    await connection.execute(text("SELECT current_database()"))
                ).scalar_one()
                assert current_database == "recon_test", (
                    f"Explicit test migration connected to {current_database!r}, "
                    "not 'recon_test'"
                )
                await connection.commit()
            await connection.run_sync(_do_run_migrations)
    finally:
        await connectable.dispose()


def run_migrations_offline() -> None:
    """Run migrations with literal SQL and without creating an engine."""
    context.configure(
        url=_get_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations through the async SQLAlchemy engine."""
    asyncio.run(_run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
