"""Theme-aware chart rendering and throttled live chart coordination.

The renderer keeps all ``matplotlib`` work off the event loop: it receives plain
projected findings, builds isolated ``Figure``/``Agg`` canvases in
``asyncio.to_thread`` and publishes a complete ``4 charts x 2 themes`` PNG set per
scope with temporary-file replacement.  Render guards are owned by the executor
worker for the full draw/replace/publication lifetime, so cancelling a caller
cannot release a guard while its worker keeps writing; ``ChartRenderer.drain``
awaits such detached workers.  The coordinator coalesces committed data dirty
marks, bounds live rendering, and drains terminal/final renders on close.

Chart files are derived cache data and always live outside ``app/templates`` and
``app/static``::

    CHARTS_DIR/task/{task_id}/{dark,light}/{chart}.png
    CHARTS_DIR/project/{project_id}/{dark,light}/{chart}.png
    CHARTS_DIR/dashboard/{dark,light}/{chart}.png
"""

import asyncio
import contextlib
import logging
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, NamedTuple, cast
from uuid import UUID

import numpy as np
import pandas as pd
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.enums import ChartName, FindingType, Severity, ToolName
from app.models.finding import Finding

logger = logging.getLogger(__name__)

ScopeType = Literal["task", "project", "global"]
Theme = Literal["dark", "light"]

SCOPE_TYPES: tuple[ScopeType, ...] = ("task", "project", "global")
THEMES: tuple[Theme, Theme] = ("dark", "light")
CHARTS: tuple[ChartName, ...] = (
    ChartName.PORT_DISTRIBUTION,
    ChartName.SEVERITY_BREAKDOWN,
    ChartName.DISCOVERIES_BY_TOOL,
    ChartName.DISCOVERY_TIMELINE,
)
GLOBAL_SCOPE_NAME = "dashboard"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

_ScopeKey = tuple[ScopeType, UUID | None]


class ChartFinding(NamedTuple):
    """The plain scalar projection required to build every chart."""

    severity: Severity | str
    tool_name: ToolName | str
    finding_type: FindingType | str
    port: int | None
    discovered_at: datetime


@dataclass(frozen=True, slots=True)
class ChartSource:
    """Committed data and its source-data revision for one render attempt."""

    revision: int
    findings: tuple[ChartFinding, ...]


class ChartSourceStaleError(RuntimeError):
    """Retryable final-render failure: the loaded source snapshot is too old.

    ``input_revision`` always describes the snapshot that was actually loaded.  A
    final render may require a minimum revision, but it never relabels an older
    snapshot with that revision.  Nothing is published; the coordinator leaves the
    scope pending so a later ``finalize_scope`` or ``close`` retries once the
    committed source is visible.
    """

    retryable = True

    def __init__(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        source_revision: int,
        required_revision: int,
    ) -> None:
        self.scope_type = scope_type
        self.scope_id = scope_id
        self.source_revision = source_revision
        self.required_revision = required_revision
        super().__init__(
            f"{scope_type} chart source revision {source_revision} is older than "
            f"required final revision {required_revision}"
        )


@dataclass(frozen=True, slots=True)
class ChartArtifact:
    """One published PNG with data, publication and file freshness identity."""

    chart: ChartName
    theme: Theme
    path: Path
    input_revision: int
    publication_cursor: int
    file_version: int


ChartSourceLoader = Callable[[ScopeType, UUID | None], Awaitable[ChartSource]]


@dataclass(frozen=True, slots=True)
class ChartPublication:
    """One scope's chart set and the revisions used to publish it."""

    scope_type: ScopeType
    scope_id: UUID | None
    generation: int
    input_revision: int
    publication_cursor: int
    published: bool
    final: bool
    artifacts: tuple[ChartArtifact, ...]

    @property
    def cache_version(self) -> int:
        """Return the newest PNG ``st_mtime_ns`` in this artifact set."""
        return max((artifact.file_version for artifact in self.artifacts), default=0)

    def artifact(self, chart: ChartName, theme: Theme) -> ChartArtifact:
        """Return one artifact by chart and theme."""
        for artifact in self.artifacts:
            if artifact.chart == chart and artifact.theme == theme:
                return artifact
        raise KeyError(f"{chart.value}/{theme} is not part of this publication")


ChartSink = Callable[[ChartPublication], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class _ChartData:
    total_findings: int
    ports: tuple[int, ...]
    port_counts: tuple[int, ...]
    severities: tuple[str, ...]
    severity_counts: tuple[int, ...]
    tools: tuple[str, ...]
    tool_counts: tuple[int, ...]
    days: tuple[str, ...]
    day_counts: tuple[int, ...]


class _ThemeColors(NamedTuple):
    background: str
    panel: str
    foreground: str
    muted: str
    grid: str
    accent: str


_THEME_COLORS: dict[Theme, _ThemeColors] = {
    "dark": _ThemeColors(
        background="#0b1220",
        panel="#111a2e",
        foreground="#e2e8f0",
        muted="#94a3b8",
        grid="#334155",
        accent="#38bdf8",
    ),
    "light": _ThemeColors(
        background="#f8fafc",
        panel="#ffffff",
        foreground="#0f172a",
        muted="#475569",
        grid="#cbd5e1",
        accent="#0284c7",
    ),
}

_CHART_TITLES: dict[ChartName, str] = {
    ChartName.PORT_DISTRIBUTION: "Open port distribution",
    ChartName.SEVERITY_BREAKDOWN: "Severity breakdown",
    ChartName.DISCOVERIES_BY_TOOL: "Discoveries by tool",
    ChartName.DISCOVERY_TIMELINE: "Discovery timeline",
}

_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.INFO: "#38bdf8",
    Severity.LOW: "#22c55e",
    Severity.MEDIUM: "#f59e0b",
    Severity.HIGH: "#f97316",
    Severity.CRITICAL: "#ef4444",
}

_TOOL_COLORS: dict[ToolName, str] = {
    ToolName.SUBFINDER: "#a855f7",
    ToolName.NMAP: "#0ea5e9",
    ToolName.DIRSEARCH: "#14b8a6",
    ToolName.NUCLEI: "#f43f5e",
}


def _validate_scope(scope_type: ScopeType, scope_id: UUID | None) -> None:
    """Reject scope combinations that could escape the documented cache layout."""
    raw_scope = cast(str, scope_type)
    if raw_scope == "global":
        if scope_id is not None:
            raise ValueError("global chart scopes never carry a scope_id")
        return
    if raw_scope in ("task", "project"):
        if scope_id is None:
            raise ValueError(f"{raw_scope} chart scopes require a scope_id")
        return
    raise ValueError(f"unsupported chart scope_type: {scope_type!r}")


def _scope_log_id(scope_type: ScopeType, scope_id: UUID | None) -> str:
    return GLOBAL_SCOPE_NAME if scope_type == "global" else str(scope_id)


def _utc_day(timestamp: datetime) -> str:
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0).isoformat()


def _enum_value(value: Severity | ToolName | FindingType | str) -> str:
    if isinstance(value, Severity | ToolName | FindingType):
        return value.value
    return value


def _summarize_chart_findings(findings: Sequence[ChartFinding]) -> _ChartData:
    """Aggregate the plain projection once for both themes."""
    frame = pd.DataFrame.from_records(
        (
            (
                _enum_value(finding.severity),
                _enum_value(finding.tool_name),
                _enum_value(finding.finding_type),
                finding.port,
                _utc_day(finding.discovered_at),
            )
            for finding in findings
        ),
        columns=["severity", "tool", "type", "port", "day"],
    )
    open_ports = frame.loc[frame["type"].eq(FindingType.PORT.value), "port"].dropna()
    port_values, port_counts = np.unique(open_ports.to_numpy(dtype=np.int64), return_counts=True)
    severity_series = frame["severity"].value_counts()
    tool_series = frame["tool"].value_counts()
    day_series = frame["day"].value_counts().sort_index()
    severity_order = tuple(severity.value for severity in Severity)
    tool_order = tuple(tool.value for tool in ToolName)
    return _ChartData(
        total_findings=len(frame),
        ports=tuple(int(port) for port in port_values),
        port_counts=tuple(int(count) for count in port_counts),
        severities=severity_order,
        severity_counts=tuple(int(severity_series.get(value, 0)) for value in severity_order),
        tools=tool_order,
        tool_counts=tuple(int(tool_series.get(value, 0)) for value in tool_order),
        days=tuple(str(day) for day in day_series.index),
        day_counts=tuple(int(count) for count in day_series.to_numpy()),
    )


def _style_axes(axes: Any, colors: _ThemeColors) -> None:
    axes.tick_params(colors=colors.muted, labelsize=8)
    for spine in axes.spines.values():
        spine.set_color(colors.grid)
    axes.yaxis.grid(True, color=colors.grid, linewidth=0.6, alpha=0.6)
    axes.set_axisbelow(True)


def _draw_empty(axes: Any, colors: _ThemeColors) -> None:
    axes.text(
        0.5,
        0.5,
        "No findings yet",
        transform=axes.transAxes,
        ha="center",
        va="center",
        color=colors.muted,
        fontsize=11,
    )
    axes.set_xticks([])
    axes.set_yticks([])


def _draw_severity(axes: Any, data: _ChartData, colors: _ThemeColors) -> None:
    palette = [_SEVERITY_COLORS[Severity(value)] for value in data.severities]
    axes.bar(data.severities, data.severity_counts, color=palette)
    axes.set_ylabel("Findings", color=colors.muted, fontsize=9)


def _draw_tools(axes: Any, data: _ChartData, colors: _ThemeColors) -> None:
    palette = [_TOOL_COLORS[ToolName(value)] for value in data.tools]
    axes.bar(data.tools, data.tool_counts, color=palette)
    axes.set_ylabel("Findings", color=colors.muted, fontsize=9)


def _draw_ports(axes: Any, data: _ChartData, colors: _ThemeColors) -> None:
    labels = [str(port) for port in data.ports]
    axes.bar(labels, data.port_counts, color=colors.accent)
    axes.set_xlabel("Port", color=colors.muted, fontsize=9)
    axes.set_ylabel("Findings", color=colors.muted, fontsize=9)


def _draw_timeline(axes: Any, data: _ChartData, colors: _ThemeColors) -> None:
    labels = [day[:10] for day in data.days]
    positions = list(range(len(labels)))
    axes.plot(positions, data.day_counts, color=colors.accent, marker="o", linewidth=2)
    axes.fill_between(positions, data.day_counts, color=colors.accent, alpha=0.18)
    shown = min(len(labels), 8)
    tick_positions = (
        [int(position) for position in np.linspace(0, len(labels) - 1, shown)] if labels else []
    )
    axes.set_xticks(tick_positions)
    axes.set_xticklabels([labels[position] for position in tick_positions], rotation=30, ha="right")
    axes.set_xlabel("UTC day", color=colors.muted, fontsize=9)
    axes.set_ylabel("Findings", color=colors.muted, fontsize=9)


def _render_chart_png(chart: ChartName, data: _ChartData, theme: Theme, destination: Path) -> None:
    """Draw one PNG with a private ``Figure`` canvas and no global interactive state."""
    colors = _THEME_COLORS[theme]
    figure = Figure(figsize=(5.2, 3.2), dpi=100)
    figure.patch.set_facecolor(colors.background)
    axes = figure.add_subplot(1, 1, 1)
    axes.set_facecolor(colors.panel)
    FigureCanvasAgg(figure)
    axes.set_title(_CHART_TITLES[chart], loc="left", color=colors.foreground, fontsize=12, pad=10)
    _style_axes(axes, colors)
    if data.total_findings == 0:
        _draw_empty(axes, colors)
    elif chart is ChartName.PORT_DISTRIBUTION:
        _draw_ports(axes, data, colors)
    elif chart is ChartName.SEVERITY_BREAKDOWN:
        _draw_severity(axes, data, colors)
    elif chart is ChartName.DISCOVERIES_BY_TOOL:
        _draw_tools(axes, data, colors)
    else:
        _draw_timeline(axes, data, colors)
    axes.tick_params(colors=colors.muted, labelsize=8)
    figure.tight_layout()
    figure.savefig(destination, format="png", facecolor=figure.get_facecolor())
    figure.clear()


class ChartRenderer:
    """Render atomic themed PNG sets with single-flight and freshness guards."""

    def __init__(self, charts_dir: Path | None = None) -> None:
        self._charts_dir = Path(charts_dir) if charts_dir is not None else get_settings().CHARTS_DIR
        self._scope_locks: dict[_ScopeKey, threading.Lock] = {}
        self._generations: dict[_ScopeKey, int] = {}
        self._publication_cursors: dict[_ScopeKey, int] = {}
        self._publications: dict[_ScopeKey, ChartPublication] = {}
        self._render_lock = threading.Lock()
        self._in_flight: set[asyncio.Future[ChartPublication]] = set()

    @property
    def charts_dir(self) -> Path:
        """Return the injected (or configured) chart cache root."""
        return self._charts_dir

    def scope_directory(self, scope_type: ScopeType, scope_id: UUID | None, theme: Theme) -> Path:
        """Return the documented per-scope theme directory."""
        _validate_scope(scope_type, scope_id)
        if theme not in THEMES:
            raise ValueError(f"unsupported chart theme: {theme!r}")
        if scope_type == "global":
            return self._charts_dir / GLOBAL_SCOPE_NAME / theme
        return self._charts_dir / scope_type / str(scope_id) / theme

    def chart_path(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        theme: Theme,
        chart: ChartName,
    ) -> Path:
        """Return the documented PNG path for one chart."""
        if chart not in CHARTS:
            raise ValueError(f"unsupported chart name: {chart!r}")
        return self.scope_directory(scope_type, scope_id, theme) / f"{chart.value}.png"

    def current(self, scope_type: ScopeType, scope_id: UUID | None) -> ChartPublication | None:
        """Return the newest successfully published artifact set for a scope."""
        return self._publications.get((scope_type, scope_id))

    def _lock_for(self, key: _ScopeKey) -> threading.Lock:
        return self._scope_locks.setdefault(key, threading.Lock())

    async def drain(self) -> None:
        """Await every submitted render worker, including detached ones.

        ``asyncio`` cancels an awaited ``to_thread`` future but cannot stop the
        executor thread behind it.  Workers are therefore tracked independently
        of their caller and remain guarded until publication finishes.  Call this
        during shutdown so files and in-memory metadata are consistent even after
        a caller coroutine was cancelled.
        """
        while self._in_flight:
            pending = tuple(self._in_flight)
            await asyncio.gather(
                *(asyncio.shield(worker) for worker in pending),
                return_exceptions=True,
            )
            self._in_flight.difference_update(pending)

    def _render_done(self, key: _ScopeKey, finished: asyncio.Future[ChartPublication]) -> None:
        """Retire a worker future and surface failures detached by cancellation."""
        self._in_flight.discard(finished)
        if finished.cancelled():
            return
        error = finished.exception()
        if error is not None:
            logger.error(
                "chart render worker failed",
                exc_info=error,
                extra={
                    "event": "chart_render_failed",
                    "scope_type": key[0],
                    "scope_id": _scope_log_id(*key),
                    "duration_ms": 0,
                },
            )

    def _reserve_generation(self, key: _ScopeKey, generation: int | None) -> int:
        if generation is None:
            generation = self._generations.get(key, 0) + 1
        if generation < 1:
            raise ValueError("chart render generation must be positive")
        self._generations[key] = max(self._generations.get(key, 0), generation)
        return generation

    @staticmethod
    def _is_stale(revision: int, generation: int, published: ChartPublication) -> bool:
        if revision != published.input_revision:
            return revision < published.input_revision
        return generation <= published.generation

    def _ignored_publication(
        self,
        revision: int,
        generation: int,
        final: bool,
        published: ChartPublication,
    ) -> ChartPublication:
        """Describe older work that finished after a newer artifact set won."""
        return ChartPublication(
            scope_type=published.scope_type,
            scope_id=published.scope_id,
            generation=generation,
            input_revision=revision,
            publication_cursor=published.publication_cursor,
            published=False,
            final=final,
            artifacts=tuple(
                ChartArtifact(
                    chart=artifact.chart,
                    theme=artifact.theme,
                    path=artifact.path,
                    input_revision=revision,
                    publication_cursor=published.publication_cursor,
                    file_version=artifact.file_version,
                )
                for artifact in published.artifacts
            ),
        )

    async def render_scope(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
        *,
        revision: int,
        generation: int | None = None,
        final: bool = False,
    ) -> ChartPublication:
        """Render and atomically publish one scope's complete 4x2 PNG set.

        ``generation`` is an optional caller-supplied monotonic work counter.  When
        omitted the renderer allocates the next one.  Older revisions never replace
        newer files; equal revisions only republish for a newer generation.
        """
        _validate_scope(scope_type, scope_id)
        if revision < 0:
            raise ValueError("chart input revision must be non-negative")
        key: _ScopeKey = (scope_type, scope_id)
        resolved_generation = self._reserve_generation(key, generation)
        snapshot = tuple(findings)
        scope_lock = self._lock_for(key)
        loop = asyncio.get_running_loop()
        worker = loop.run_in_executor(
            None,
            self._render_owned,
            scope_lock,
            scope_type,
            scope_id,
            snapshot,
            revision,
            resolved_generation,
            final,
        )
        self._in_flight.add(worker)
        worker.add_done_callback(lambda finished: self._render_done(key, finished))
        # A cancelled caller only cancels this shield wrapper.  The worker keeps
        # the scope lock and global render lock until files and metadata publish.
        return await asyncio.shield(worker)

    def _render_owned(
        self,
        scope_lock: threading.Lock,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
        revision: int,
        generation: int,
        final: bool,
    ) -> ChartPublication:
        """Render and publish while the executor worker itself owns both guards."""
        key: _ScopeKey = (scope_type, scope_id)
        with scope_lock, self._render_lock:
            published = self._publications.get(key)
            if published is not None and self._is_stale(revision, generation, published):
                return self._ignored_publication(revision, generation, final, published)
            started = time.perf_counter()
            rendered = self._render_scope_files(scope_type, scope_id, findings)
            duration_ms = int((time.perf_counter() - started) * 1000)
            cursor = self._publication_cursors.get(key, 0) + 1
            self._publication_cursors[key] = cursor
            artifacts = tuple(
                ChartArtifact(
                    chart=chart,
                    theme=theme,
                    path=path,
                    input_revision=revision,
                    publication_cursor=cursor,
                    file_version=path.stat().st_mtime_ns,
                )
                for chart, theme, path in rendered
            )
            publication = ChartPublication(
                scope_type=scope_type,
                scope_id=scope_id,
                generation=generation,
                input_revision=revision,
                publication_cursor=cursor,
                published=True,
                final=final,
                artifacts=artifacts,
            )
            self._publications[key] = publication
            logger.info(
                "rendered chart set",
                extra={
                    "event": "chart_render",
                    "scope_type": scope_type,
                    "scope_id": _scope_log_id(scope_type, scope_id),
                    "duration_ms": duration_ms,
                },
            )
            return publication

    async def render_global(
        self,
        findings: Sequence[ChartFinding],
        *,
        revision: int,
        generation: int | None = None,
        final: bool = False,
    ) -> ChartPublication:
        """Render the dedicated ``dashboard`` namespace."""
        return await self.render_scope(
            "global",
            None,
            findings,
            revision=revision,
            generation=generation,
            final=final,
        )

    def _render_scope_files(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        findings: Sequence[ChartFinding],
    ) -> tuple[tuple[ChartName, Theme, Path], ...]:
        """Synchronous render worker; every call runs inside ``asyncio.to_thread``."""
        data = _summarize_chart_findings(findings)
        temporary: list[tuple[Path, Path, ChartName, Theme]] = []
        try:
            for theme in THEMES:
                directory = self.scope_directory(scope_type, scope_id, theme)
                directory.mkdir(parents=True, exist_ok=True)
                for chart in CHARTS:
                    destination = directory / f"{chart.value}.png"
                    temp_path = destination.with_name(f"{destination.name}.tmp")
                    temporary.append((temp_path, destination, chart, theme))
                    _render_chart_png(chart, data, theme, temp_path)
            for temp_path, destination, _chart, _theme in temporary:
                temp_path.replace(destination)
        finally:
            for temp_path, _destination, _chart, _theme in temporary:
                with contextlib.suppress(FileNotFoundError):
                    temp_path.unlink()
        return tuple((chart, theme, destination) for _, destination, chart, theme in temporary)


async def read_chart_findings(
    session: AsyncSession,
    scope_type: ScopeType,
    scope_id: UUID | None,
    *,
    predicate: ColumnElement[bool] | None = None,
) -> tuple[ChartFinding, ...]:
    """Read chart columns from the caller's session with an optional additional filter."""
    _validate_scope(scope_type, scope_id)
    statement = select(
        Finding.severity,
        Finding.tool_name,
        Finding.finding_type,
        Finding.port,
        Finding.discovered_at,
    ).execution_options(autoflush=False)
    if scope_type == "task":
        statement = statement.where(Finding.task_id == scope_id)
    elif scope_type == "project":
        statement = statement.where(Finding.project_id == scope_id)
    if predicate is not None:
        statement = statement.where(predicate)
    rows = (await session.execute(statement)).all()
    return tuple(ChartFinding(*row) for row in rows)


@dataclass(slots=True)
class _ScopeState:
    dirty: bool = False
    pending_findings: int = 0
    latest_mark_revision: int = 0
    pending_since: float = 0.0
    terminal: bool = False
    finalized: bool = False
    final_revision: int | None = None
    epoch: int = 0
    timer: asyncio.TimerHandle | None = None
    worker: asyncio.Task[None] | None = None
    last_render_started: float | None = None


def _should_stop_worker(state: _ScopeState) -> bool:
    return state.terminal or not state.dirty


class ThrottledChartCoordinator:
    """Coalesce committed dirty marks into bounded, single-flight chart renders."""

    def __init__(
        self,
        renderer: ChartRenderer,
        source_loader: ChartSourceLoader,
        *,
        sink: ChartSink | None = None,
        throttle_seconds: float | None = None,
        finding_threshold: int | None = None,
        source_reload_attempts: int = 5,
        source_reload_delay: float = 0.1,
    ) -> None:
        """Create a coordinator.

        ``source_reload_attempts`` and ``source_reload_delay`` bound the final
        freshness policy: a final render reloads the source while its revision is
        below the required final revision, then raises
        :class:`ChartSourceStaleError`.  Five attempts with a short delay cover
        normal commit visibility latency without unbounded spinning.
        """
        settings = get_settings()
        self._renderer = renderer
        self._source_loader = source_loader
        self._sink = sink
        self._throttle_seconds = (
            settings.CHART_THROTTLE_SECONDS if throttle_seconds is None else float(throttle_seconds)
        )
        self._finding_threshold = (
            settings.CHART_THROTTLE_FINDINGS
            if finding_threshold is None
            else int(finding_threshold)
        )
        self._source_reload_attempts = int(source_reload_attempts)
        self._source_reload_delay = float(source_reload_delay)
        if self._throttle_seconds < 0:
            raise ValueError("throttle_seconds must be non-negative")
        if self._finding_threshold < 1:
            raise ValueError("finding_threshold must be at least 1")
        if self._source_reload_attempts < 1:
            raise ValueError("source_reload_attempts must be at least 1")
        if self._source_reload_delay < 0:
            raise ValueError("source_reload_delay must be non-negative")
        self._states: dict[_ScopeKey, _ScopeState] = {}
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def throttle_seconds(self) -> float:
        return self._throttle_seconds

    @property
    def finding_threshold(self) -> int:
        return self._finding_threshold

    @property
    def source_reload_attempts(self) -> int:
        """Return the bounded number of final-source load attempts."""
        return self._source_reload_attempts

    @property
    def source_reload_delay(self) -> float:
        """Return the delay in seconds between final-source reload attempts."""
        return self._source_reload_delay

    def _state(self, scope_type: ScopeType, scope_id: UUID | None) -> _ScopeState:
        return self._states.setdefault((scope_type, scope_id), _ScopeState())

    @staticmethod
    def _cancel_timer(state: _ScopeState) -> None:
        if state.timer is not None:
            state.timer.cancel()
            state.timer = None

    def _arm_timer(self, key: _ScopeKey) -> None:
        state = self._states[key]
        if self._closed or state.terminal or not state.dirty:
            return
        if state.worker is not None and not state.worker.done():
            return
        self._cancel_timer(state)
        loop = asyncio.get_running_loop()
        now = loop.time()
        if state.pending_findings >= self._finding_threshold:
            delay = 0.0
        else:
            delay = max(0.0, state.pending_since + self._throttle_seconds - now)
        if state.last_render_started is not None:
            delay = max(delay, state.last_render_started + self._throttle_seconds - now)
        state.timer = loop.call_later(max(0.0, delay), self._start_worker, key)

    def reopen_scope(self, scope_type: ScopeType, scope_id: UUID | None) -> None:
        """Reopen a finalized scope for new committed work.

        Projects stay active while child tasks can write and a Stopped task can
        be resumed.  Reopening clears the terminal/finalize latch and advances
        the scope epoch so an in-flight ``finalize_scope`` cannot re-latch the
        scope after newer work was marked dirty.
        """
        if self._closed:
            return
        _validate_scope(scope_type, scope_id)
        key: _ScopeKey = (scope_type, scope_id)
        state = self._states.get(key)
        if state is None:
            return
        if not (state.terminal or state.finalized or state.final_revision is not None):
            return
        state.terminal = False
        state.finalized = False
        state.final_revision = None
        state.epoch += 1
        if state.dirty:
            self._arm_timer(key)

    def mark_dirty(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        *,
        revision: int,
        finding_count: int = 1,
    ) -> None:
        """Record a committed data change for eventual coalesced rendering.

        ``finding_count`` is the number of newly committed findings; zero is valid
        for invalidations such as a project cascade delete that changes global
        data without adding findings.
        """
        if self._closed:
            raise RuntimeError("chart coordinator is closed")
        _validate_scope(scope_type, scope_id)
        if revision < 0:
            raise ValueError("chart revision must be non-negative")
        if finding_count < 0:
            raise ValueError("finding_count must be non-negative")
        key: _ScopeKey = (scope_type, scope_id)
        state = self._state(scope_type, scope_id)
        if state.terminal:
            return
        now = asyncio.get_running_loop().time()
        if not state.dirty:
            state.pending_since = now
        state.dirty = True
        state.pending_findings += finding_count
        state.latest_mark_revision = max(state.latest_mark_revision, revision)
        self._arm_timer(key)

    def _start_worker(self, key: _ScopeKey) -> None:
        state = self._states[key]
        state.timer = None
        if self._closed:
            return
        if state.worker is not None and not state.worker.done():
            return
        state.worker = asyncio.create_task(
            self._worker_loop(key), name=f"chart-render-{key[0]}-{key[1]}"
        )
        state.worker.add_done_callback(lambda finished: self._worker_done(key, finished))

    def _worker_done(self, key: _ScopeKey, finished: asyncio.Task[None]) -> None:
        state = self._states[key]
        if state.worker is finished:
            state.worker = None
        if not finished.cancelled():
            error = finished.exception()
            if error is not None:
                logger.error(
                    "chart render worker failed",
                    exc_info=error,
                    extra={
                        "event": "chart_render_failed",
                        "scope_type": key[0],
                        "scope_id": _scope_log_id(*key),
                        "duration_ms": 0,
                    },
                )
        if not self._closed and state.worker is None and state.dirty and not state.terminal:
            self._arm_timer(key)

    async def _load_publication(
        self, key: _ScopeKey, final_revision: int | None, *, final: bool
    ) -> ChartPublication:
        """Load and publish one snapshot; never relabel an older final snapshot.

        Live renders publish the loader's actual revision.  When ``final_revision``
        is set it is a minimum freshness precondition: the loader is reloaded a
        bounded number of times, and a still-stale snapshot raises
        :class:`ChartSourceStaleError` without publishing anything.
        """
        scope_type, scope_id = key
        source = await self._source_loader(scope_type, scope_id)
        if final_revision is not None:
            attempt = 1
            while source.revision < final_revision:
                if attempt >= self._source_reload_attempts:
                    raise ChartSourceStaleError(
                        scope_type, scope_id, source.revision, final_revision
                    )
                if self._source_reload_delay > 0:
                    await asyncio.sleep(self._source_reload_delay)
                source = await self._source_loader(scope_type, scope_id)
                attempt += 1
        return await self._renderer.render_scope(
            scope_type,
            scope_id,
            source.findings,
            revision=source.revision,
            final=final,
        )

    async def _render_once(
        self, key: _ScopeKey, final_revision: int | None = None, *, final: bool = False
    ) -> ChartPublication:
        state = self._states[key]
        self._cancel_timer(state)
        state.dirty = False
        state.pending_findings = 0
        state.last_render_started = asyncio.get_running_loop().time()
        try:
            publication = await self._load_publication(key, final_revision, final=final)
        except ChartSourceStaleError:
            if final_revision is not None:
                # Keep the scope pending so finalize_scope or close can retry.
                state.dirty = True
            raise
        if publication.published and self._sink is not None:
            await self._sink(publication)
        return publication

    async def _worker_loop(self, key: _ScopeKey) -> None:
        state = self._states[key]
        while not self._closed:
            if _should_stop_worker(state):
                return
            try:
                await self._render_once(key)
            except Exception:
                state.dirty = False
                state.pending_findings = 0
                raise
            if _should_stop_worker(state):
                return
            now = asyncio.get_running_loop().time()
            throttle_ready = state.last_render_started is None or (
                now >= state.last_render_started + self._throttle_seconds
            )
            if state.pending_findings >= self._finding_threshold and throttle_ready:
                continue
            return

    async def finalize_scope(
        self,
        scope_type: ScopeType,
        scope_id: UUID | None,
        *,
        revision: int,
    ) -> ChartPublication:
        """Drain earlier work, then render final committed inputs and publish.

        The caller must invoke this only after the scope's final finding and state
        commits.  Any earlier live render for the same scope is awaited first, and
        the renderer's per-scope lock serializes the final replacement.  ``revision``
        is a minimum source freshness requirement, not a label: the loader may
        return a newer snapshot, and a persistently older one raises
        :class:`ChartSourceStaleError` while leaving the scope pending.
        """
        if self._closed:
            raise RuntimeError("chart coordinator is closed")
        _validate_scope(scope_type, scope_id)
        key: _ScopeKey = (scope_type, scope_id)
        state = self._state(scope_type, scope_id)
        state.terminal = True
        state.final_revision = revision
        epoch = state.epoch
        self._cancel_timer(state)
        worker = state.worker
        if worker is not None:
            with contextlib.suppress(Exception):
                await worker
        if state.epoch != epoch:
            # A newer committed write reopened the scope while earlier work was
            # drained.  Render through the live path so the pending dirty mark
            # publishes a live chart update instead of being consumed as final.
            return await self._render_once(key, None, final=False)
        if state.finalized:
            current = self._renderer.current(scope_type, scope_id)
            if current is not None and current.input_revision >= revision:
                return current
        publication = await self._render_once(key, revision, final=True)
        if state.epoch == epoch:
            state.finalized = True
        return publication

    async def close(self) -> None:
        """Stop timers, await live work and drain every pending final render."""
        if self._closed:
            return
        self._closed = True
        for state in self._states.values():
            self._cancel_timer(state)
        workers = [state.worker for state in self._states.values() if state.worker is not None]
        if workers:
            await asyncio.gather(*workers, return_exceptions=True)
        # Detached executor workers from cancelled render callers may still be
        # writing PNGs; wait for the real work before any final drain.
        await self._renderer.drain()
        pending = [
            key
            for key, state in self._states.items()
            if state.dirty or state.pending_findings > 0 or (state.terminal and not state.finalized)
        ]
        results = await asyncio.gather(
            *(self._drain_scope(key) for key in pending), return_exceptions=True
        )
        for key, result in zip(pending, results, strict=True):
            if isinstance(result, BaseException):
                logger.error(
                    "chart close drain failed",
                    exc_info=result,
                    extra={
                        "event": "chart_close_failed",
                        "scope_type": key[0],
                        "scope_id": _scope_log_id(*key),
                        "duration_ms": 0,
                    },
                )

    async def _drain_scope(self, key: _ScopeKey) -> ChartPublication:
        state = self._states[key]
        state.last_render_started = asyncio.get_running_loop().time()
        return await self._render_once(
            key,
            state.final_revision if state.terminal else None,
            final=state.terminal,
        )
