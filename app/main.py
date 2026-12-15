"""FastAPI application factory, runtime wiring and lifespan management."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.staticfiles import StaticFiles

from app.analytics.exporter import ExportService
from app.api.tasks import controls_router as task_controls_router
from app.api.tasks import router as tasks_router
from app.api.templates import router as templates_router
from app.config import get_settings
from app.db import session as db_session
from app.logging_config import configure_logging
from app.pending_review import router as pending_review_router
from app.project_record_access import ProjectRecordWriteAccessMiddleware
from app.project_records import router as project_records_router
from app.reporting_analytics import router as reporting_analytics_router
from app.reporting_catalog_pages import router as reporting_catalog_pages_router
from app.reporting_chart_partial import router as reporting_chart_partial_router
from app.reporting_charts import StoredChartService, get_stored_chart_service
from app.reporting_charts import router as reporting_charts_router
from app.reporting_exports import get_export_service
from app.reporting_exports import router as reporting_exports_router
from app.reporting_partials import router as reporting_partials_router
from app.reporting_status import router as reporting_status_router
from app.reporting_summary_pages import get_session_factory as summary_get_session_factory
from app.reporting_summary_pages import router as reporting_summary_pages_router
from app.reporting_task_pages import router as reporting_task_pages_router
from app.reporting_task_stream import create_task_stream_router
from app.runtime import AppRuntime, RuntimeFactory, build_runtime

_APPLICATION_LOGGER_NAME = "app"
_STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Configure logging and run runtime startup/shutdown around the app lifetime."""
    logger = logging.getLogger(_APPLICATION_LOGGER_NAME)
    runtime: AppRuntime = application.state.runtime
    previous_handlers = list(logger.handlers)
    previous_level = logger.level
    previous_propagate = logger.propagate
    previous_disabled = logger.disabled
    added_handlers: list[logging.Handler] = []
    try:
        configure_logging(get_settings().LOG_LEVEL, logger_name=_APPLICATION_LOGGER_NAME)
        added_handlers = [
            handler for handler in logger.handlers if handler not in previous_handlers
        ]
        await runtime.startup()
        yield
    finally:
        try:
            await runtime.shutdown()
        finally:
            late_handlers = [
                handler
                for handler in logger.handlers
                if handler not in previous_handlers and handler not in added_handlers
            ]
            logger.handlers[:] = [*previous_handlers, *late_handlers]
            for handler in added_handlers:
                handler.close()
            logger.setLevel(previous_level)
            logger.propagate = previous_propagate
            logger.disabled = previous_disabled


def create_app(runtime_factory: RuntimeFactory | None = None) -> FastAPI:
    """Build the FastAPI application and register its health, API, page, and partial routes.

    Construction is side-effect free with respect to the database and UI
    trees: tests may inject a ``runtime_factory`` supplying an isolated
    session factory, temporary ``CHARTS_DIR`` or scanner resolver.
    """
    runtime = runtime_factory() if runtime_factory is not None else build_runtime()
    application = FastAPI(
        title="Target Recon & Attack Surface Management",
        lifespan=_lifespan,
    )
    application.state.runtime = runtime
    application.state.session_factory = runtime.session_factory
    application.state.runner = runtime.runner
    application.state.event_bus = runtime.event_bus
    application.state.task_feed = runtime.task_feed
    application.state.chart_coordinator = runtime.chart_coordinator
    application.state.chart_renderer = runtime.chart_renderer
    application.state.stored_chart_service = runtime.stored_chart_service
    application.add_middleware(ProjectRecordWriteAccessMiddleware)

    @application.get("/health")
    async def health() -> dict[str, str]:
        """Report container liveness for the Docker healthcheck."""
        return {"status": "ok"}

    application.mount(
        "/static",
        StaticFiles(directory=_STATIC_DIR, check_dir=False),
        name="static",
    )

    application.include_router(pending_review_router)
    application.include_router(project_records_router)
    application.include_router(templates_router)
    application.include_router(tasks_router)
    application.include_router(task_controls_router)
    application.include_router(reporting_analytics_router)
    application.include_router(reporting_charts_router)
    application.include_router(reporting_exports_router)
    application.include_router(reporting_summary_pages_router)
    application.include_router(reporting_catalog_pages_router)
    application.include_router(reporting_task_pages_router)
    application.include_router(reporting_partials_router)
    application.include_router(reporting_status_router)
    application.include_router(reporting_chart_partial_router)

    application.include_router(create_task_stream_router(runtime.task_feed))

    async def _runtime_get_db() -> AsyncIterator[AsyncSession]:
        async with runtime.session_factory() as session:
            yield session

    def _runtime_session_factory() -> async_sessionmaker[AsyncSession]:
        return runtime.session_factory

    def _runtime_chart_service() -> StoredChartService:
        return runtime.stored_chart_service

    def _runtime_export_service() -> ExportService:
        return ExportService(runtime.session_factory)

    # Bind existing route providers to the app-scoped runtime. Tests continue
    # to override these same dependency callables after create_app().
    application.dependency_overrides[db_session.get_db] = _runtime_get_db
    application.dependency_overrides[summary_get_session_factory] = _runtime_session_factory
    application.dependency_overrides[get_stored_chart_service] = _runtime_chart_service
    application.dependency_overrides[get_export_service] = _runtime_export_service

    return application


app = create_app()
