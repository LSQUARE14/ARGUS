"""Guarded real-app fixture adapter. No replacement routers, DI stubs or scanners.

Container only. Uvicorn uses --factory tests.browser.reporting_real_app:create_reporting_app.
The existing conftest validates separate URLs before binding runtime to recon_test.
"""

import argparse
import asyncio
import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from hashlib import sha256
from typing import Any
from uuid import UUID

from starlette.routing import Mount


def guarded_environment() -> Any:
    # Import executes the existing URL guard and pins DATABASE_URL to TEST_DATABASE_URL.
    # Import BEFORE application modules/settings, never rerun the guard after pinning.
    from tests import conftest

    return conftest


async def database_identity() -> str:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import create_async_engine

    guard = guarded_environment()
    engine = create_async_engine(guard._TEST_DATABASE_URL)
    try:
        await guard._wait_for_test_database(engine)
        async with engine.connect() as connection:
            identity = (await connection.execute(text("SELECT current_database()"))).scalar_one()
        if identity != "recon_test":
            raise RuntimeError("Refusing fixture database other than recon_test")
        return str(identity)
    finally:
        await engine.dispose()


def create_reporting_app() -> Any:
    """Bind the actual factory to the guarded disposable DB; preserve its lifespan/routes."""
    guarded_environment()
    from app.config import get_settings

    get_settings.cache_clear()
    from app.main import create_app

    application = create_app()
    original_lifespan = application.router.lifespan_context

    @asynccontextmanager
    async def guarded_lifespan(app: Any) -> AsyncIterator[Any]:
        await database_identity()
        async with original_lifespan(app) as state:
            yield state

    application.router.lifespan_context = guarded_lifespan
    return application


REQUIRED_PATHS = (
    "/",
    "/projects",
    "/projects/{}",
    "/tasks/{}",
    "/templates",
    "/partials/tasks/{}/stream",
    "/partials/tasks/{}/status",
    "/partials/tasks/{}/findings",
    "/partials/tasks/{}/charts",
    "/api/dashboard/analytics",
    "/api/dashboard/charts/{}",
    "/api/tasks/{}/analytics",
    "/api/projects/{}/analytics",
    "/api/tasks/{}/charts/{}",
    "/api/projects/{}/charts/{}",
    "/api/tasks/{}/export",
    "/api/projects/{}/export",
)
REQUIRED_PROJECT_WRITES = {
    ("POST", "/api/projects"): "201",
    ("PATCH", "/api/projects/{project_id}"): "200",
}


def inspect_contract() -> list[str]:
    import re

    application = create_reporting_app()
    from app.project_record_access import ProjectRecordWriteAccessMiddleware
    from app.schemas import analytics, ui

    paths = application.openapi()["paths"]
    registered = {
        re.sub(r"\{[^}]+\}", "{}", path)
        for path, operations in paths.items()
        if "get" in operations
    }
    missing = ["GET " + path for path in REQUIRED_PATHS if path not in registered]
    for (method, path), status in REQUIRED_PROJECT_WRITES.items():
        operation = paths.get(path, {}).get(method.lower())
        if operation is None:
            missing.append(f"{method} {path}")
        elif (
            operation.get("responses", {})
            .get(status, {})
            .get("content", {})
            .get("application/json", {})
            .get("schema", {})
            .get("$ref")
            != "#/components/schemas/ProjectRead"
        ):
            missing.append(f"{method} {path}: HTTP {status} ProjectRead")
    if not any(
        middleware.cls is ProjectRecordWriteAccessMiddleware
        for middleware in application.user_middleware
    ):
        missing.append("ProjectRecordWriteAccessMiddleware registration")
    if not any(
        isinstance(route, Mount) and route.path == "/static" for route in application.routes
    ):
        missing.append("/static mount")
    chart_fields = {"current_data_revision", "artifact_input_revision", "chart_urls"}
    models = {
        "DashboardViewModel": chart_fields | {"findings_page", "analytics"},
        "ProjectDetailViewModel": chart_fields | {"can_export"},
        "TaskDetailViewModel": chart_fields | {"can_export"},
        "TaskControlsViewModel": {"can_export"},
        "ChartsPanelViewModel": chart_fields | {"cache_version"},
    }
    for name, fields in models.items():
        model = getattr(ui, name, None)
        missing.extend(
            name + "." + field for field in sorted(fields - set(getattr(model, "model_fields", {})))
        )
    model = getattr(ui, "DashboardViewModel", None)
    if (
        model
        and model.model_fields["analytics"].annotation is not analytics.DashboardAnalyticsSummary
    ):
        missing.append("DashboardViewModel.analytics: DashboardAnalyticsSummary (UUID-free global)")
    common = {"event", "task_id", "cursor", "timestamp", "current_data_revision"}
    event_fields = {
        "TaskSnapshotEvent": {
            "event",
            "task_id",
            "snapshot_cursor",
            "timestamp",
            "task",
            "steps",
            "findings",
            "analytics",
            "allowed_actions",
            "can_export",
            "chart_urls",
            "cache_version",
            "current_data_revision",
            "artifact_input_revision",
            "chart_artifacts",
        },
        "TaskStatusEvent": common | {"can_export", "status", "allowed_actions"},
        "StepStatusEvent": common | {"step_id", "tool_name", "status", "allowed_actions"},
        "NewFindingEvent": common | {"finding"},
        "ChartsUpdatedEvent": common
        | {
            "scope_type",
            "scope_id",
            "chart_urls",
            "cache_version",
            "artifact_input_revision",
            "chart_artifacts",
        },
    }
    for name, fields in event_fields.items():
        model = getattr(analytics, name, None)
        missing.extend(
            name + "." + field for field in sorted(fields - set(getattr(model, "model_fields", {})))
        )
    return missing


def migrate() -> None:
    guard = guarded_environment()
    asyncio.run(database_identity())
    from alembic import command

    command.upgrade(guard._alembic_config(), "head")


def _filtered_rows(
    rows: list[Any],
    *,
    tool: str | None = None,
    severity: str | None = None,
    q: str | None = None,
) -> list[Any]:
    matched = []
    for row in rows:
        if tool is not None and row.tool_name.value != tool:
            continue
        if severity is not None and row.severity.value != severity:
            continue
        if q is not None:
            needle = q.casefold()
            if needle not in row.title.casefold() and needle not in row.target.casefold():
                continue
        matched.append(row)
    matched.sort(key=lambda row: (row.discovered_at, row.id.int), reverse=True)
    return matched


def _seed_manifest(rows: list[Any], fixtures: Any) -> dict[str, Any]:
    project_ids = (fixtures.PROJECT_A, fixtures.PROJECT_B, fixtures.PROJECT_EMPTY)
    task_ids = (fixtures.TASK_A, fixtures.TASK_SIBLING, fixtures.TASK_B)
    by_project = {str(identity): 0 for identity in project_ids}
    by_task = {str(identity): 0 for identity in task_ids}
    for row in rows:
        by_project[str(row.project_id)] += 1
        by_task[str(row.task_id)] += 1
    base = fixtures.all_findings()
    markup = next(row for row in rows if row.id.int == fixtures.MARKUP_FINDING_ID)
    ordered = sorted(rows, key=lambda row: (row.discovered_at, row.id.int), reverse=True)
    finding_order_by_task: dict[str, list[str]] = {}
    for task_id in task_ids:
        task_rows = sorted(
            (row for row in rows if row.task_id == task_id),
            key=lambda row: (row.discovered_at, row.id.int),
            reverse=True,
        )
        finding_order_by_task[str(task_id)] = [str(row.id) for row in task_rows]
    combo_rows = _filtered_rows(rows, tool="dirsearch", severity="medium", q="Seed finding")
    single_rows = _filtered_rows(rows, tool="dirsearch", severity="medium", q="Seed finding 1001")
    empty_rows = _filtered_rows(rows, tool="dirsearch", severity="low", q="Seed finding 1001")
    markup_rows = _filtered_rows(rows, tool="nuclei", severity="info", q="Markup")
    return {
        "projects": 3,
        "tasks": 3,
        "findings": len(rows),
        "base_findings": len(base),
        "extra_findings": len(rows) - len(base),
        "project_ids": [
            str(fixtures.PROJECT_A),
            str(fixtures.PROJECT_B),
            str(fixtures.PROJECT_EMPTY),
        ],
        "task_ids": [str(fixtures.TASK_A), str(fixtures.TASK_SIBLING), str(fixtures.TASK_B)],
        "base_finding_ids": [str(row.id) for row in base],
        "extra_finding_ids": [str(row.id) for row in rows if row not in base],
        "project_finding_counts": by_project,
        "task_finding_counts": by_task,
        "finding_order_global": [str(row.id) for row in ordered],
        "finding_order_by_task": finding_order_by_task,
        "filters": {
            "combo": {
                "task_id": str(fixtures.TASK_A),
                "query": {"tool": "dirsearch", "severity": "medium", "q": "Seed finding"},
                "total": len(combo_rows),
                "ids": [str(row.id) for row in combo_rows],
            },
            "single": {
                "task_id": str(fixtures.TASK_A),
                "query": {"tool": "dirsearch", "severity": "medium", "q": "Seed finding 1001"},
                "total": len(single_rows),
                "ids": [str(row.id) for row in single_rows],
            },
            "empty": {
                "task_id": str(fixtures.TASK_A),
                "query": {"tool": "dirsearch", "severity": "low", "q": "Seed finding 1001"},
                "total": len(empty_rows),
                "ids": [str(row.id) for row in empty_rows],
            },
            "markup": {
                "task_id": str(fixtures.TASK_A),
                "query": {"tool": "nuclei", "severity": "info", "q": "Markup"},
                "total": len(markup_rows),
                "ids": [str(row.id) for row in markup_rows],
                "title": markup.title,
                "target": markup.target,
                "id": str(markup.id),
            },
        },
    }


async def seed() -> dict[str, Any]:
    """Insert read-only stored records after actual app startup, never launch scan APIs."""
    await database_identity()
    from sqlalchemy import func, select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.models import Finding, Project, ScanTask, ScanTemplate, TaskStep
    from tests.browser import reporting_fixtures as fixtures

    guard = guarded_environment()
    engine = create_async_engine(guard._TEST_DATABASE_URL)
    seeded_rows = fixtures.seeded_findings()
    manifest = _seed_manifest(seeded_rows, fixtures)
    try:
        async with async_sessionmaker(engine)() as session, session.begin():
            for model in (Project, ScanTask, TaskStep, Finding):
                count = await session.scalar(select(func.count()).select_from(model))
                if count:
                    raise RuntimeError("Refusing to seed a nonempty fixture domain")
            for identity, name, tasks, project_key in (
                (fixtures.PROJECT_A, "Project Alpha", 2, str(fixtures.PROJECT_A)),
                (fixtures.PROJECT_B, "Project Beta", 1, str(fixtures.PROJECT_B)),
                (fixtures.PROJECT_EMPTY, "Empty project", 0, str(fixtures.PROJECT_EMPTY)),
            ):
                summary = fixtures.project(
                    identity, name, manifest["project_finding_counts"][project_key], tasks
                )
                session.add(Project(**summary.model_dump(exclude={"task_count", "findings_count"})))
            for template in [*fixtures.templates().presets, *fixtures.templates().custom_templates]:
                existing = await session.scalar(
                    select(ScanTemplate).where(ScanTemplate.name == template.name)
                )
                if existing:
                    if not existing.is_preset or not template.is_preset:
                        raise RuntimeError("Unexpected existing fixture template name")
                    continue
                values = template.model_dump()
                values["tool_configs"] = template.tool_configs.model_dump(mode="json")
                session.add(ScanTemplate(**values))
            await session.flush()
            for identity in (fixtures.TASK_A, fixtures.TASK_SIBLING, fixtures.TASK_B):
                detail = fixtures.task_detail(identity)
                values = detail.task.model_dump(exclude={"findings_count"})
                values["resolved_config"] = detail.task.resolved_config.model_dump(mode="json")
                session.add(ScanTask(**values))
                await session.flush()
                for step in detail.steps:
                    session.add(TaskStep(**step.model_dump(exclude={"allowed_actions"})))
            await session.flush()
            for finding in seeded_rows:
                session.add(Finding(**finding.model_dump()))
        return manifest
    finally:
        await engine.dispose()


async def project_fixture_state(
    remove_empty: UUID | None = None, *, seed_target_endings: bool = False
) -> dict[str, Any]:
    """Snapshot the guarded database, optionally removing one known childless fixture."""
    await database_identity()
    from sqlalchemy import delete, exists, select, text, update
    from sqlalchemy.ext.asyncio import create_async_engine

    from app.models import Finding, Project, ScanTask
    from tests.browser.reporting_fixtures import PROJECT_A

    engine = create_async_engine(guarded_environment()._TEST_DATABASE_URL)
    try:
        async with engine.begin() as connection:
            if seed_target_endings:
                changed = await connection.scalar(
                    update(Project)
                    .where(Project.id == PROJECT_A)
                    .values(targets=[" a\r\nb\rc ", "unchanged.invalid"])
                    .returning(Project.id)
                )
                if changed != PROJECT_A:
                    raise RuntimeError("Expected the known project edit fixture")
            if remove_empty is not None:
                removed = await connection.scalar(
                    delete(Project)
                    .where(
                        Project.id == remove_empty,
                        ~exists(select(ScanTask.id).where(ScanTask.project_id == Project.id)),
                        ~exists(select(Finding.id).where(Finding.project_id == Project.id)),
                    )
                    .returning(Project.id)
                )
                if removed != remove_empty:
                    raise RuntimeError("Expected exactly one known project with no child rows")
            projects = (
                await connection.scalars(
                    text("SELECT to_jsonb(projects)::text FROM projects ORDER BY id")
                )
            ).all()
            collateral = {}
            for table in ("scan_tasks", "task_steps", "findings"):
                rows = (
                    await connection.scalars(
                        text(f"SELECT to_jsonb(row_data)::text FROM {table} row_data ORDER BY id")
                    )
                ).all()
                collateral[table] = {
                    "count": len(rows),
                    "sha256": sha256(json.dumps(rows).encode()).hexdigest(),
                }
            return {
                "projects": {row["id"]: row for row in map(json.loads, projects)},
                "collateral": collateral,
            }
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "identity",
            "inspect-contract",
            "migrate",
            "seed",
            "project-state",
            "project-endings",
        ),
    )
    parser.add_argument("remove_empty", type=UUID, nargs="?")
    options = parser.parse_args()
    action = options.action
    if options.remove_empty is not None and action != "project-state":
        parser.error("remove_empty is only valid for project-state")
    if action == "identity":
        sys.stdout.write(json.dumps({"database": asyncio.run(database_identity())}) + "\n")
    elif action == "inspect-contract":
        # Guard/bind before importing application modules and their cached settings.
        asyncio.run(database_identity())
        missing = inspect_contract()
        sys.stdout.write(
            json.dumps(
                {
                    "missing": missing,
                    "required_project_writes": [
                        {"method": method, "path": path, "status": int(status)}
                        for (method, path), status in REQUIRED_PROJECT_WRITES.items()
                    ],
                }
            )
            + "\n"
        )
        return 20 if missing else 0
    elif action == "migrate":
        migrate()
    elif action == "seed":
        sys.stdout.write(json.dumps(asyncio.run(seed())) + "\n")
    else:
        state = asyncio.run(
            project_fixture_state(
                options.remove_empty, seed_target_endings=action == "project-endings"
            )
        )
        sys.stdout.write(json.dumps(state) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
