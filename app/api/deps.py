"""FastAPI dependency providers backed by the application-scoped runtime.

All providers read the runtime stored at ``app.state.runtime`` so upcoming
REST and lifecycle routers share the configured database session factory,
``TaskRunner``, ``EventBus``, ``PassiveTaskFeed`` and chart coordinator.
Existing route modules keep their original dependency callables; tests can
continue to override those callables or these providers directly.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Annotated, cast

from fastapi import Depends, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analytics.charts import ChartRenderer, ThrottledChartCoordinator
from app.orchestrator.events import EventBus
from app.orchestrator.runner import TaskRunner
from app.reporting_charts import StoredChartService
from app.reporting_task_feed import PassiveTaskFeed
from app.runtime import AppRuntime

__all__ = [
    "get_chart_coordinator",
    "get_chart_renderer",
    "get_chart_service",
    "get_db",
    "get_event_bus",
    "get_runner",
    "get_runtime",
    "get_session_factory",
    "get_task_feed",
    "get_templates",
]

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


def _runtime_for(request: Request) -> AppRuntime:
    runtime = getattr(request.app.state, "runtime", None)
    if runtime is None:
        raise RuntimeError("application runtime is not attached to app.state.runtime")
    return cast("AppRuntime", runtime)


def get_runtime(request: Request) -> AppRuntime:
    """Return the application-scoped runtime attached during ``create_app``."""
    return _runtime_for(request)


_Runtime = Annotated[AppRuntime, Depends(get_runtime)]


def get_runner(runtime: _Runtime) -> TaskRunner:
    """Return the application's single ``TaskRunner`` lifecycle coordinator."""
    return runtime.runner


def get_event_bus(runtime: _Runtime) -> EventBus:
    """Return the application-scoped in-process event bus."""
    return runtime.event_bus


def get_chart_coordinator(runtime: _Runtime) -> ThrottledChartCoordinator:
    """Return the application's throttled live chart coordinator."""
    return runtime.chart_coordinator


def get_task_feed(runtime: _Runtime) -> PassiveTaskFeed:
    """Return the application's passive task stream feed."""
    return runtime.task_feed


def get_session_factory(runtime: _Runtime) -> async_sessionmaker[AsyncSession]:
    """Return the runtime's async session factory for short-lived sessions."""
    return runtime.session_factory


_Sessions = Annotated[async_sessionmaker[AsyncSession], Depends(get_session_factory)]


async def get_db(sessions: _Sessions) -> AsyncIterator[AsyncSession]:
    """Yield one short-lived async session from the runtime session factory."""
    async with sessions() as session:
        yield session


def get_chart_service(runtime: _Runtime) -> StoredChartService:
    """Return the shared stored-chart service used by HTTP chart routes."""
    return runtime.stored_chart_service


def get_chart_renderer(runtime: _Runtime) -> ChartRenderer:
    """Return the shared chart renderer used by HTTP and live chart work."""
    return runtime.chart_renderer


def get_templates() -> Jinja2Templates:
    """Return the default Jinja2 template environment without creating files."""
    return Jinja2Templates(directory=_TEMPLATES_DIR)
