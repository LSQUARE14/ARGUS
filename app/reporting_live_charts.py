"""Pure mapping from verified task chart publications to live stream metadata.

Expected input contract
-----------------------
The caller passes the task UUID, the selected display theme, the current data
revision observed for the snapshot or update, and either ``None`` or a
:class:`~app.analytics.charts.ChartPublication` that it has already verified:

* the publication is a successful (``published=True``) task-scope publication
  for ``task_id`` whose artifacts belong to that task's published 4x2 PNG set;
* ``current_data_revision`` comes from the same observation stream as the
  publication, not from a separate report or chart request;
* file existence, file identity and artifact path safety have already been
  verified by the caller. This adapter never reads, stats or renders paths.

This module performs no disk, database, network, renderer or clock I/O. It
validates the structural publication contract (scope, published flag, numeric
axes, canonical chart/theme identities, duplicate pairs, and publication/
artifact revision and cursor consistency) and raises ``ValueError`` for
malformed input. Valid artifacts whose input-data revision is newer than
``current_data_revision`` are unsafe for this snapshot and are skipped.

Output policy
-------------
``chart_urls`` contains canonical same-origin URLs only for the selected
theme, using each artifact's exact decimal ``file_version`` as ``v``.
``cache_version`` is the maximum ``file_version`` among selected-theme
artifacts (0 when none are available). ``chart_artifacts`` carries metadata
for every accepted artifact in canonical chart-then-theme order, including
both themes, without filesystem paths and with each artifact's honest
``input_revision``, ``publication_cursor`` and ``file_version`` preserved.
Aggregate ``artifact_input_revision`` is ``current_data_revision`` only when
the publication is complete (every chart in both themes) and its input
revision matches the snapshot's; otherwise it is ``None``. Older artifacts
remain visible with their honest older versions, while newer-than-snapshot
artifacts are never exposed or labeled ready.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast
from uuid import UUID

from app.analytics.charts import CHARTS, THEMES, ChartArtifact, ChartPublication, Theme
from app.models.enums import ChartName
from app.schemas.reporting_live import ChartArtifactMetadata

__all__ = ["LiveChartMetadata", "build_live_chart_metadata"]

_CANONICAL_CHARTS: frozenset[ChartName] = frozenset(CHARTS)
_CANONICAL_THEMES: frozenset[str] = frozenset(THEMES)
_CANONICAL_PAIRS: tuple[tuple[ChartName, Theme], ...] = tuple(
    (chart, theme) for chart in CHARTS for theme in THEMES
)


@dataclass(frozen=True, slots=True)
class LiveChartMetadata:
    """Stream-ready chart fields for snapshot and charts-updated events."""

    chart_urls: dict[ChartName, str]
    cache_version: int
    artifact_input_revision: int | None
    chart_artifacts: list[ChartArtifactMetadata]


@dataclass(frozen=True, slots=True)
class _AcceptedArtifact:
    chart: ChartName
    theme: Theme
    input_revision: int
    publication_cursor: int
    file_version: int


def _validate_task_id(value: object) -> UUID:
    if not isinstance(value, UUID):
        raise ValueError("task_id must be a UUID")
    return value


def _validate_theme(value: object) -> Theme:
    if not isinstance(value, str) or value not in _CANONICAL_THEMES:
        raise ValueError(f"unsupported chart theme: {value!r}")
    return cast(Theme, value)


def _validate_chart(value: object) -> ChartName:
    if not isinstance(value, ChartName) or value not in _CANONICAL_CHARTS:
        raise ValueError(f"unsupported chart name in publication artifacts: {value!r}")
    return value


def _validate_nonnegative_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _validate_publication(value: object) -> ChartPublication:
    if not isinstance(value, ChartPublication):
        raise ValueError("publication must be a ChartPublication or None")
    return value


def _validate_artifacts(value: object) -> tuple[object, ...]:
    if not isinstance(value, tuple):
        raise ValueError("publication.artifacts must be a tuple of ChartArtifact entries")
    return value


def _validate_artifact_entry(value: object) -> ChartArtifact:
    if not isinstance(value, ChartArtifact):
        raise ValueError("publication artifacts must contain ChartArtifact entries")
    return value


def _chart_url(task_id: UUID, chart: ChartName, theme: Theme, file_version: int) -> str:
    return f"/api/tasks/{task_id}/charts/{chart.value}.png?theme={theme}&v={file_version}"


def _empty_metadata() -> LiveChartMetadata:
    return LiveChartMetadata(
        chart_urls={},
        cache_version=0,
        artifact_input_revision=None,
        chart_artifacts=[],
    )


def build_live_chart_metadata(
    *,
    task_id: UUID,
    theme: Theme,
    current_data_revision: int,
    publication: ChartPublication | None,
) -> LiveChartMetadata:
    """Map one verified task publication into live stream chart metadata."""
    task_uuid = _validate_task_id(task_id)
    selected_theme = _validate_theme(theme)
    snapshot_revision = _validate_nonnegative_int(current_data_revision, "current_data_revision")
    if publication is None:
        return _empty_metadata()

    verified = _validate_publication(publication)
    if verified.published is not True:
        raise ValueError("publication must be a successful published artifact set")
    if verified.scope_type != "task" or verified.scope_id != task_uuid:
        raise ValueError("publication must belong to the requested task scope")
    _validate_nonnegative_int(verified.generation, "publication.generation")
    publication_revision = _validate_nonnegative_int(
        verified.input_revision, "publication.input_revision"
    )
    publication_cursor = _validate_nonnegative_int(
        verified.publication_cursor, "publication.publication_cursor"
    )

    accepted: dict[tuple[ChartName, Theme], _AcceptedArtifact] = {}
    seen: set[tuple[ChartName, Theme]] = set()
    for entry in _validate_artifacts(verified.artifacts):
        artifact = _validate_artifact_entry(entry)
        chart = _validate_chart(artifact.chart)
        artifact_theme = _validate_theme(artifact.theme)
        input_revision = _validate_nonnegative_int(
            artifact.input_revision, "artifact.input_revision"
        )
        artifact_cursor = _validate_nonnegative_int(
            artifact.publication_cursor, "artifact.publication_cursor"
        )
        file_version = _validate_nonnegative_int(artifact.file_version, "artifact.file_version")
        if input_revision != publication_revision:
            raise ValueError(
                "publication artifact input_revision must match publication input_revision"
            )
        if artifact_cursor != publication_cursor:
            raise ValueError(
                "publication artifact publication_cursor must match publication publication_cursor"
            )
        key = (chart, artifact_theme)
        if key in seen:
            raise ValueError(
                f"publication contains duplicate {chart.value}/{artifact_theme} artifact"
            )
        seen.add(key)
        if input_revision > snapshot_revision:
            # Newer-than-snapshot artifacts are unsafe to advertise for this snapshot.
            continue
        accepted[key] = _AcceptedArtifact(
            chart=chart,
            theme=artifact_theme,
            input_revision=input_revision,
            publication_cursor=artifact_cursor,
            file_version=file_version,
        )

    complete = len(accepted) == len(_CANONICAL_PAIRS) and all(
        pair in accepted for pair in _CANONICAL_PAIRS
    )
    fresh = (
        complete
        and publication_revision == snapshot_revision
        and all(item.input_revision == snapshot_revision for item in accepted.values())
    )

    chart_urls: dict[ChartName, str] = {}
    selected_versions: list[int] = []
    for chart in CHARTS:
        selected = accepted.get((chart, selected_theme))
        if selected is not None:
            chart_urls[chart] = _chart_url(task_uuid, chart, selected_theme, selected.file_version)

    chart_artifacts: list[ChartArtifactMetadata] = []
    for chart, artifact_theme in _CANONICAL_PAIRS:
        item = accepted.get((chart, artifact_theme))
        if item is None:
            continue
        chart_artifacts.append(
            ChartArtifactMetadata(
                chart=chart,
                theme=artifact_theme,
                input_revision=item.input_revision,
                publication_cursor=item.publication_cursor,
                file_version=item.file_version,
                url=_chart_url(task_uuid, chart, artifact_theme, item.file_version),
            )
        )
        if artifact_theme == selected_theme:
            selected_versions.append(item.file_version)

    return LiveChartMetadata(
        chart_urls=chart_urls,
        cache_version=max(selected_versions, default=0),
        artifact_input_revision=snapshot_revision if fresh else None,
        chart_artifacts=chart_artifacts,
    )
