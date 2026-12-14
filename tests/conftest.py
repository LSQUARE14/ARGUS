"""Strict test-database guards and isolated async database fixtures."""

import asyncio
import os
from argparse import Namespace
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError, SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from alembic import command

_ROOT = Path(__file__).resolve().parents[1]


def _parse_database_url(raw_url: str, variable_name: str) -> URL:
    """Parse with SQLAlchemy so validation uses the driver's URL boundaries."""
    try:
        return make_url(raw_url)
    except ArgumentError as exc:
        raise pytest.UsageError(f"{variable_name} must be a valid SQLAlchemy URL") from exc


def _enforce_test_database_url() -> None:
    """Abort collection unless the disposable test URL is explicitly isolated."""
    test_url = os.environ.get("TEST_DATABASE_URL", "").strip()
    database_url = os.environ.get("DATABASE_URL", "").strip()

    if not test_url:
        raise pytest.UsageError("TEST_DATABASE_URL must be non-empty")
    if test_url == database_url:
        raise pytest.UsageError("TEST_DATABASE_URL must differ from DATABASE_URL")
    if not test_url.endswith("_test"):
        raise pytest.UsageError("TEST_DATABASE_URL must end with '_test'")

    parsed_test = _parse_database_url(test_url, "TEST_DATABASE_URL")
    parsed_production = _parse_database_url(database_url, "DATABASE_URL")

    if parsed_test.query:
        raise pytest.UsageError("TEST_DATABASE_URL must not contain query parameters")

    test_database = parsed_test.database
    if not test_database:
        raise pytest.UsageError("TEST_DATABASE_URL must include a parsed database component")

    test_identity = (parsed_test.host, parsed_test.port, test_database)
    production_identity = (
        parsed_production.host,
        parsed_production.port,
        parsed_production.database,
    )
    if test_identity == production_identity:
        raise pytest.UsageError(
            "TEST_DATABASE_URL normalized host/port/database identity must differ from DATABASE_URL"
        )
    if not test_database.endswith("_test"):
        raise pytest.UsageError("TEST_DATABASE_URL parsed database must end with '_test'")
    if test_database == parsed_production.database:
        raise pytest.UsageError(
            "TEST_DATABASE_URL parsed database must differ from DATABASE_URL database"
        )


_enforce_test_database_url()

# Any application module imported by a test module now sees only the disposable URL.
# The original production value is restored after every engine and cache is torn down.
_TEST_DATABASE_URL = os.environ["TEST_DATABASE_URL"].strip()
_ORIGINAL_DATABASE_URL = os.environ.get("DATABASE_URL")
os.environ["DATABASE_URL"] = _TEST_DATABASE_URL


def _alembic_config() -> Config:
    """Build a migration configuration pinned to the validated test URL."""
    configuration = Config(str(_ROOT / "alembic.ini"))
    configuration.set_main_option("script_location", str(_ROOT / "alembic"))
    configuration.cmd_opts = Namespace(x=[f"db_url={_TEST_DATABASE_URL}"])
    return configuration


async def _assert_recon_test(engine: AsyncEngine) -> None:
    """Prove the live connection identity in Python before destructive work."""
    async with engine.connect() as connection:
        current_database = (
            await connection.execute(text("SELECT current_database()"))
        ).scalar_one()
    assert current_database == "recon_test", (
        f"Pytest connected to {current_database!r}, not the isolated 'recon_test' database"
    )


async def _wait_for_test_database(engine: AsyncEngine) -> None:
    """Wait for PostgreSQL with per-attempt and overall bounded timeouts."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 15.0
    last_error: SQLAlchemyError | OSError | None = None

    while loop.time() < deadline:
        try:
            async with asyncio.timeout(1.0):
                await _assert_recon_test(engine)
            return
        except (SQLAlchemyError, OSError) as exc:
            last_error = exc
            await asyncio.sleep(0.2)

    raise RuntimeError("Timed out waiting for the isolated recon_test database") from last_error


async def _truncate_domain_rows(engine: AsyncEngine) -> None:
    """Remove committed rows between tests without changing the migrated schema."""
    async with engine.begin() as connection:
        current_database = (
            await connection.execute(text("SELECT current_database()"))
        ).scalar_one()
        assert current_database == "recon_test"
        await connection.execute(
            text(
                "TRUNCATE findings, task_steps, scan_tasks, scan_templates, projects "
                "RESTART IDENTITY CASCADE"
            )
        )


@pytest.fixture(scope="session", autouse=True)
def _isolate_settings_cache() -> Iterator[None]:
    """Clear configuration caches around the test-only URL pinning."""
    from app.config import get_settings

    get_settings.cache_clear()
    try:
        yield
    finally:
        get_settings.cache_clear()
        if _ORIGINAL_DATABASE_URL is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = _ORIGINAL_DATABASE_URL
        get_settings.cache_clear()


@pytest.fixture(scope="session")
def test_engine(_isolate_settings_cache: None) -> Iterator[AsyncEngine]:
    """Provide one async engine that can connect only to recon_test."""
    engine = create_async_engine(_TEST_DATABASE_URL, poolclass=NullPool)
    try:
        asyncio.run(_wait_for_test_database(engine))
        yield engine
    finally:
        asyncio.run(engine.dispose())


@pytest.fixture(scope="session")
def schema_at_head(test_engine: AsyncEngine) -> Iterator[None]:
    """Start from a clean base, migrate to head, and restore head on teardown."""
    command.downgrade(_alembic_config(), "base")
    command.upgrade(_alembic_config(), "head")
    try:
        yield
    finally:
        command.upgrade(_alembic_config(), "head")


@pytest.fixture(scope="session")
def session_factory(
    test_engine: AsyncEngine,
    schema_at_head: None,
) -> async_sessionmaker[AsyncSession]:
    """Create sessions exclusively from the isolated test engine."""
    return async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)


@pytest.fixture(scope="session", autouse=True)
def _override_application_database(
    test_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
) -> Iterator[None]:
    """Replace the application engine and session factory for every DB consumer."""
    from app.db import session as application_session

    original_engine = application_session.engine
    original_factory = application_session.async_session_maker
    assert original_engine.url.database == "recon_test"
    asyncio.run(original_engine.dispose())
    application_session.engine = test_engine
    application_session.async_session_maker = session_factory
    try:
        yield
    finally:
        application_session.engine = original_engine
        application_session.async_session_maker = original_factory


@pytest.fixture(autouse=True)
async def _isolate_rows(
    test_engine: AsyncEngine,
    schema_at_head: None,
) -> AsyncIterator[None]:
    """Isolate committed database rows even when a test uses multiple sessions."""
    await _truncate_domain_rows(test_engine)
    try:
        yield
    finally:
        await _truncate_domain_rows(test_engine)


@pytest.fixture()
async def db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Provide a test session; committed rows are cleaned by the row fixture."""
    async with session_factory() as session:
        yield session


@pytest.fixture()
def app(session_factory: async_sessionmaker[AsyncSession]) -> Iterator[FastAPI]:
    """Provide an application with an explicit test-session dependency override."""
    from app.db.session import get_db
    from app.main import create_app

    application = create_app()

    async def override_get_db() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    application.dependency_overrides[get_db] = override_get_db
    try:
        yield application
    finally:
        application.dependency_overrides.clear()


@pytest.fixture()
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """Issue ASGI requests without opening sockets or touching production services."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as test_client:
        yield test_client
