"""Exhaustive ORM metadata and test-database isolation checks for row 1.3."""

from __future__ import annotations

import os
import subprocess
import sys
from enum import Enum as PythonEnum
from pathlib import Path

import pytest
from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.schema import CreateIndex

from app.db.base import Base
from app.models import Finding, Project, ScanTask, ScanTemplate, TaskStep
from app.models.enums import (
    SEVERITY_RANK,
    ChartName,
    ExecutionMode,
    FindingType,
    Severity,
    TaskStatus,
    ToolName,
)

ROOT = Path(__file__).resolve().parents[2]
POSTGRES = postgresql.dialect()

EXPECTED_ENUM_VALUES = {
    TaskStatus: ("Pending", "Running", "Pausing", "Paused", "Stopped", "Completed", "Failed"),
    ExecutionMode: ("sequential", "parallel"),
    ToolName: ("subfinder", "nmap", "dirsearch", "nuclei"),
    FindingType: ("subdomain", "port", "endpoint", "vulnerability"),
    Severity: ("info", "low", "medium", "high", "critical"),
    ChartName: (
        "port_distribution",
        "severity_breakdown",
        "discoveries_by_tool",
        "discovery_timeline",
    ),
}

# type, nullable, exact server-default SQL expression (None means no default)
EXPECTED_COLUMNS = {
    "projects": {
        "id": (("uuid",), False, "gen_random_uuid()"),
        "name": (("string", 200), False, None),
        "description": (("text",), True, None),
        "targets": (("jsonb",), False, None),
        "authorized_confirmed": (("boolean",), False, "false"),
        "created_at": (("timestamp",), False, "now()"),
        "updated_at": (("timestamp",), False, "now()"),
    },
    "scan_templates": {
        "id": (("uuid",), False, "gen_random_uuid()"),
        "name": (("string", 120), False, None),
        "is_preset": (("boolean",), False, "false"),
        "tool_configs": (("jsonb",), False, None),
        "created_at": (("timestamp",), False, "now()"),
        "updated_at": (("timestamp",), False, "now()"),
    },
    "scan_tasks": {
        "id": (("uuid",), False, "gen_random_uuid()"),
        "project_id": (("uuid",), False, None),
        "template_id": (("uuid",), True, None),
        "name": (("string", 200), False, None),
        "targets": (("jsonb",), False, None),
        "execution_mode": (("enum", ExecutionMode), False, None),
        "chain_discovered_assets": (("boolean",), False, "true"),
        "resolved_config": (("jsonb",), False, None),
        "status": (("enum", TaskStatus), False, "Pending"),
        "started_at": (("timestamp",), True, None),
        "paused_at": (("timestamp",), True, None),
        "completed_at": (("timestamp",), True, None),
        "error_message": (("text",), True, None),
        "created_at": (("timestamp",), False, "now()"),
        "updated_at": (("timestamp",), False, "now()"),
    },
    "task_steps": {
        "id": (("uuid",), False, "gen_random_uuid()"),
        "task_id": (("uuid",), False, None),
        "tool_name": (("enum", ToolName), False, None),
        "step_order": (("integer",), False, None),
        "input_targets": (("jsonb",), False, None),
        "status": (("enum", TaskStatus), False, "Pending"),
        "pid": (("integer",), True, None),
        "pgid": (("integer",), True, None),
        "exit_code": (("integer",), True, None),
        "checkpoint_data": (("jsonb",), False, "'{}'::jsonb"),
        "started_at": (("timestamp",), True, None),
        "finished_at": (("timestamp",), True, None),
        "error_message": (("text",), True, None),
    },
    "findings": {
        "id": (("uuid",), False, "gen_random_uuid()"),
        "task_id": (("uuid",), False, None),
        "step_id": (("uuid",), False, None),
        "project_id": (("uuid",), False, None),
        "tool_name": (("enum", ToolName), False, None),
        "finding_type": (("enum", FindingType), False, None),
        "target": (("string", 512), False, None),
        "title": (("string", 512), False, None),
        "severity": (("enum", Severity), False, "info"),
        "port": (("integer",), True, None),
        "status_code": (("integer",), True, None),
        "protocol": (("string", 16), True, None),
        "url": (("text",), True, None),
        "details": (("jsonb",), False, "'{}'::jsonb"),
        "raw_line": (("text",), False, None),
        "dedup_key": (("string", 64), False, None),
        "discovered_at": (("timestamp",), False, "now()"),
    },
}

EXPECTED_FOREIGN_KEYS = {
    ("scan_tasks", "project_id"): ("projects", "id", "CASCADE"),
    ("scan_tasks", "template_id"): ("scan_templates", "id", "SET NULL"),
    ("task_steps", "task_id"): ("scan_tasks", "id", "CASCADE"),
    ("findings", "task_id"): ("scan_tasks", "id", "CASCADE"),
    ("findings", "step_id"): ("task_steps", "id", "CASCADE"),
    ("findings", "project_id"): ("projects", "id", "CASCADE"),
}

EXPECTED_UNIQUE_CONSTRAINTS = {
    "projects": {},
    "scan_templates": {"uq_scan_templates_name": ("name",)},
    "scan_tasks": {},
    "task_steps": {},
    "findings": {"uq_findings_task_dedup": ("task_id", "dedup_key")},
}

EXPECTED_INDEX_DDL = {
    "projects": {},
    "scan_templates": {},
    "scan_tasks": {},
    "task_steps": {},
    "findings": {
        "ix_findings_task_discovered_at_id": (
            "CREATE INDEX ix_findings_task_discovered_at_id "
            "ON findings (task_id, discovered_at DESC, id DESC)"
        ),
        "ix_findings_project_severity": (
            "CREATE INDEX ix_findings_project_severity ON findings (project_id, severity)"
        ),
    },
}

MODEL_TABLES = {
    Project: "projects",
    ScanTemplate: "scan_templates",
    ScanTask: "scan_tasks",
    TaskStep: "task_steps",
    Finding: "findings",
}


def _assert_column_type(column: object, spec: tuple[object, ...]) -> None:
    """Assert the exact SQL type, including every parameterized contract."""
    column_type = column.type  # type: ignore[attr-defined]
    kind = spec[0]
    if kind == "uuid":
        assert isinstance(column_type, UUID)
        assert column_type.as_uuid is True
    elif kind == "string":
        assert isinstance(column_type, String)
        assert not isinstance(column_type, Text)
        assert column_type.length == spec[1]
    elif kind == "text":
        assert isinstance(column_type, Text)
    elif kind == "jsonb":
        assert isinstance(column_type, JSONB)
    elif kind == "boolean":
        assert isinstance(column_type, Boolean)
    elif kind == "integer":
        assert isinstance(column_type, Integer)
    elif kind == "timestamp":
        assert isinstance(column_type, DateTime)
        assert column_type.timezone is True
    elif kind == "enum":
        enum_class = spec[1]
        assert isinstance(column_type, SqlEnum)
        assert column_type.enum_class is enum_class
        assert column_type.native_enum is False
        assert column_type.length == 32
        assert tuple(column_type.enums) == EXPECTED_ENUM_VALUES[enum_class]
    else:
        raise AssertionError(f"Unknown test type specifier: {kind!r}")


@pytest.mark.parametrize(
    ("enum_class", "expected_values"),
    EXPECTED_ENUM_VALUES.items(),
    ids=[enum_class.__name__ for enum_class in EXPECTED_ENUM_VALUES],
)
def test_canonical_enum_values(
    enum_class: type[PythonEnum], expected_values: tuple[str, ...]
) -> None:
    assert issubclass(enum_class, str)
    assert tuple(member.value for member in enum_class) == expected_values
    assert len({member.value for member in enum_class}) == len(expected_values)


def test_severity_rank_is_canonical_and_strictly_monotonic() -> None:
    assert SEVERITY_RANK == {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    assert tuple(SEVERITY_RANK) == tuple(Severity)
    assert list(SEVERITY_RANK.values()) == sorted(set(SEVERITY_RANK.values()))


def test_metadata_contains_exactly_the_five_canonical_models() -> None:
    assert set(Base.metadata.tables) == set(EXPECTED_COLUMNS)
    assert {model: model.__tablename__ for model in MODEL_TABLES} == MODEL_TABLES
    assert {model.__table__ for model in MODEL_TABLES} == set(Base.metadata.tables.values())


@pytest.mark.parametrize("table_name", tuple(EXPECTED_COLUMNS))
def test_exhaustive_columns_types_nullability_and_defaults(table_name: str) -> None:
    table = Base.metadata.tables[table_name]
    expected_columns = EXPECTED_COLUMNS[table_name]
    assert len(table.c) == len(expected_columns)
    assert set(table.c.keys()) == set(expected_columns)
    assert tuple(column.name for column in table.primary_key.columns) == ("id",)

    for column_name, (type_spec, nullable, default_sql) in expected_columns.items():
        column = table.c[column_name]
        assert column.nullable is nullable, f"{table_name}.{column_name} nullability"
        assert column.primary_key is (column_name == "id")
        _assert_column_type(column, type_spec)
        assert column.default is None, f"{table_name}.{column_name} uses an ORM-only default"
        if default_sql is None:
            assert column.server_default is None, f"{table_name}.{column_name} default"
        else:
            assert column.server_default is not None, f"{table_name}.{column_name} default"
            assert str(column.server_default.arg) == default_sql


@pytest.mark.parametrize("table_name", tuple(EXPECTED_COLUMNS))
def test_exhaustive_foreign_keys_and_delete_cascades(table_name: str) -> None:
    table = Base.metadata.tables[table_name]
    for column in table.c:
        expected = EXPECTED_FOREIGN_KEYS.get((table_name, column.name))
        if expected is None:
            assert not column.foreign_keys, f"Unexpected FK on {table_name}.{column.name}"
            continue
        assert len(column.foreign_keys) == 1
        foreign_key = next(iter(column.foreign_keys))
        assert foreign_key.column.table.name == expected[0]
        assert foreign_key.column.name == expected[1]
        assert foreign_key.ondelete == expected[2]

    unexpected_fk_constraints = {
        constraint.name
        for constraint in table.constraints
        if isinstance(constraint, ForeignKeyConstraint)
        and len(constraint.elements) != 1
    }
    assert unexpected_fk_constraints == set()


@pytest.mark.parametrize("table_name", tuple(EXPECTED_COLUMNS))
def test_exact_unique_constraints_and_no_extra_constraint_types(table_name: str) -> None:
    table = Base.metadata.tables[table_name]
    actual_unique = {
        constraint.name: tuple(column.name for column in constraint.columns)
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    assert actual_unique == EXPECTED_UNIQUE_CONSTRAINTS[table_name]
    allowed_types = {PrimaryKeyConstraint, ForeignKeyConstraint, UniqueConstraint}
    assert {type(constraint) for constraint in table.constraints} <= allowed_types


@pytest.mark.parametrize("table_name", tuple(EXPECTED_COLUMNS))
def test_exact_postgresql_indexes(table_name: str) -> None:
    table = Base.metadata.tables[table_name]
    expected_indexes = EXPECTED_INDEX_DDL[table_name]
    assert {index.name for index in table.indexes} == set(expected_indexes)
    for index in table.indexes:
        assert index.unique is False
        compiled = CreateIndex(index).compile(dialect=POSTGRES)
        assert str(compiled) == expected_indexes[index.name]


@pytest.mark.parametrize(
    ("test_url", "database_url", "expected_error"),
    [
        ("", "not-a-database-url", "TEST_DATABASE_URL must be non-empty"),
        (
            "not-a-database-url_test",
            "not-a-database-url_test",
            "TEST_DATABASE_URL must differ from DATABASE_URL",
        ),
        (
            "not-a-database-url",
            "postgresql+asyncpg://recon:recon@db:5432/recon_test",
            "TEST_DATABASE_URL must end with '_test'",
        ),
    ],
    ids=("empty", "equal-to-production", "missing-test-suffix"),
)
def test_invalid_test_database_urls_abort_before_database_imports(
    test_url: str,
    database_url: str,
    expected_error: str,
) -> None:
    """A child pytest must fail in conftest, before importing this test module."""
    environment = os.environ.copy()
    environment["TEST_DATABASE_URL"] = test_url
    environment["DATABASE_URL"] = database_url
    environment.pop("PYTEST_CURRENT_TEST", None)

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests/unit/test_models_and_guards.py",
        ],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert expected_error in output
    assert "no tests ran" not in output


PRODUCTION_URL = "postgresql+asyncpg://recon:recon@db:5432/recon"
EXACT_DSN_ATTACK = (
    "postgresql+asyncpg://recon:recon@db:5432/recon"
    "?dsn=postgresql://recon:recon@db:5432/recon?application_name=recon_test"
)

# If validation regresses, the next engine operation exits 97 before any real connection.
GUARD_CONNECTION_PROBE = """
import os
import runpy

import asyncpg
import sqlalchemy
import sqlalchemy.ext.asyncio


def forbidden_database_access(*args, **kwargs):
    print("FORBIDDEN_DATABASE_ACCESS", flush=True)
    raise SystemExit(97)


sqlalchemy.create_engine = forbidden_database_access
sqlalchemy.create_async_engine = forbidden_database_access
sqlalchemy.ext.asyncio.create_async_engine = forbidden_database_access
asyncpg.connect = forbidden_database_access

runpy.run_path("tests/conftest.py", run_name="row_1_3_guard_probe")
sqlalchemy.create_async_engine(os.environ["TEST_DATABASE_URL"])
raise AssertionError("guard returned without triggering the connection sentinel")
"""


QUERY_REJECTION = "TEST_DATABASE_URL must not contain query parameters"


@pytest.mark.parametrize(
    ("test_url", "database_url", "expected_error"),
    [
        (EXACT_DSN_ATTACK, PRODUCTION_URL, QUERY_REJECTION),
        (
            "postgresql+asyncpg://recon:recon@db:5432/recon_test"
            "?dsn=postgresql://recon:recon@db:5432/recon?application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
        (
            "postgresql+asyncpg://recon:recon@db:5432/recon"
            "?application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
        (
            "postgresql+asyncpg://_test",
            PRODUCTION_URL,
            "TEST_DATABASE_URL must include a parsed database component",
        ),
        (
            "postgresql+asyncpg://recon:recon@other-db:5432/other?_test",
            PRODUCTION_URL,
            "TEST_DATABASE_URL parsed database must end with '_test'",
        ),
        (
            "postgresql+asyncpg://recon:recon@other-db:5432/recon_test",
            "postgresql+asyncpg://recon:recon@db:5432/recon_test",
            "TEST_DATABASE_URL parsed database must differ from DATABASE_URL database",
        ),
        (
            "postgresql+asyncpg://recon:recon@db:5432/recon_test",
            "postgresql+asyncpg://other:other@db:5432/recon_test",
            "TEST_DATABASE_URL normalized host/port/database identity",
        ),
        (
            "postgresql+asyncpg://recon:recon@db:5432/recon_test"
            "?database=recon&application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
        (
            "postgresql+asyncpg://recon:recon@db:5432/recon_test"
            "?host=db&port=5432&database=recon&application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
        (
            "postgresql+asyncpg://recon:recon@isolated-db:5432/recon_test"
            "?host=db&application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
        (
            "postgresql+asyncpg://recon:recon@db:6543/recon_test"
            "?port=5432&application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
        (
            "postgresql+asyncpg://recon:recon@db:5432/recon_test"
            "?application_name=recon_test",
            PRODUCTION_URL,
            QUERY_REJECTION,
        ),
    ],
    ids=(
        "exact-nested-dsn-attack",
        "nested-dsn-with-test-outer-database",
        "same-target-benign-query",
        "empty-parsed-database",
        "non-test-parsed-database",
        "same-parsed-database-different-host",
        "same-target-different-credentials",
        "exact-database-override-attack",
        "host-port-database-override-attack",
        "individual-host-override",
        "individual-port-override",
        "benign-query-on-valid-test-url",
    ),
)
def test_url_target_bypasses_abort_before_any_connection(
    test_url: str,
    database_url: str,
    expected_error: str,
) -> None:
    """Invalid targets abort before patched engine/connection sentinels can fire."""
    environment = os.environ.copy()
    environment["TEST_DATABASE_URL"] = test_url
    environment["DATABASE_URL"] = database_url
    environment.pop("PYTEST_CURRENT_TEST", None)

    result = subprocess.run(
        [sys.executable, "-I", "-c", GUARD_CONNECTION_PROBE],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode not in (0, 97)
    assert "UsageError" in output
    assert expected_error in output
    assert "FORBIDDEN_DATABASE_ACCESS" not in output
