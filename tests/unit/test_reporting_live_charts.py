"""Unit tests for the passive live chart metadata adapter."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import pytest

from app.analytics.charts import (
    CHARTS,
    THEMES,
    ChartArtifact,
    ChartPublication,
    ScopeType,
    Theme,
)
from app.models.enums import ChartName, ExecutionMode, TaskStatus
from app.reporting_live_charts import LiveChartMetadata, build_live_chart_metadata
from app.schemas.analytics import AnalyticsSummary
from app.schemas.reporting_live import ChartsUpdatedEvent, TaskSnapshotEvent
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import TaskRead

TASK_ID = UUID("20000000-0000-0000-0000-000000000002")
OTHER_TASK_ID = UUID("20000000-0000-0000-0000-000000000099")
PROJECT_ID = UUID("10000000-0000-0000-0000-000000000001")
TEMPLATE_ID = UUID("50000000-0000-0000-0000-000000000005")
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
REAL_VERSION_BASE = 1_767_000_000_123_456_789
CANONICAL_PAIRS: tuple[tuple[ChartName, Theme], ...] = tuple(
    (chart, theme) for chart in CHARTS for theme in THEMES
)
ARTIFACT_FIELDS = {
    "chart",
    "theme",
    "input_revision",
    "publication_cursor",
    "file_version",
    "url",
}


def _url(
    chart: ChartName,
    theme: Theme,
    file_version: int,
    *,
    task_id: UUID = TASK_ID,
) -> str:
    return f"/api/tasks/{task_id}/charts/{chart.value}.png?theme={theme}&v={file_version}"


def _artifact(
    chart: ChartName,
    theme: Theme,
    *,
    file_version: int,
    input_revision: int = 7,
    publication_cursor: int = 4,
    task_id: UUID = TASK_ID,
) -> ChartArtifact:
    return ChartArtifact(
        chart=chart,
        theme=theme,
        path=Path(f"/var/lib/recon/charts/task/{task_id}/{theme}/{chart.value}.png"),
        input_revision=input_revision,
        publication_cursor=publication_cursor,
        file_version=file_version,
    )


def _artifacts(
    *,
    input_revision: int = 7,
    publication_cursor: int = 4,
    base_version: int = REAL_VERSION_BASE,
    exclude: frozenset[tuple[ChartName, Theme]] | None = None,
) -> tuple[ChartArtifact, ...]:
    excluded = frozenset() if exclude is None else exclude
    return tuple(
        _artifact(
            chart,
            theme,
            file_version=base_version + index,
            input_revision=input_revision,
            publication_cursor=publication_cursor,
        )
        for index, (chart, theme) in enumerate(CANONICAL_PAIRS)
        if (chart, theme) not in excluded
    )


def _publication(
    artifacts: tuple[ChartArtifact, ...] | None = None,
    *,
    scope_type: ScopeType = "task",
    scope_id: UUID | None = TASK_ID,
    generation: int = 2,
    input_revision: int = 7,
    publication_cursor: int = 4,
    published: bool = True,
    final: bool = False,
) -> ChartPublication:
    resolved_artifacts = (
        _artifacts(
            input_revision=input_revision,
            publication_cursor=publication_cursor,
        )
        if artifacts is None
        else artifacts
    )
    return ChartPublication(
        scope_type=scope_type,
        scope_id=scope_id,
        generation=generation,
        input_revision=input_revision,
        publication_cursor=publication_cursor,
        published=published,
        final=final,
        artifacts=resolved_artifacts,
    )


def _raw_artifact(**overrides: object) -> ChartArtifact:
    values: dict[str, object] = {
        "chart": CHARTS[0],
        "theme": THEMES[0],
        "path": Path("/var/lib/recon/charts/task/unused/dark/port_distribution.png"),
        "input_revision": 7,
        "publication_cursor": 4,
        "file_version": REAL_VERSION_BASE,
    }
    values.update(overrides)
    return ChartArtifact(**cast(Any, values))


def _raw_publication(**overrides: object) -> ChartPublication:
    values: dict[str, object] = {
        "scope_type": "task",
        "scope_id": TASK_ID,
        "generation": 2,
        "input_revision": 7,
        "publication_cursor": 4,
        "published": True,
        "final": False,
        "artifacts": _artifacts(),
    }
    values.update(overrides)
    return ChartPublication(**cast(Any, values))


def _snapshot_event(
    metadata: LiveChartMetadata,
    *,
    current_data_revision: int = 7,
) -> TaskSnapshotEvent:
    task = TaskRead(
        id=TASK_ID,
        project_id=PROJECT_ID,
        template_id=TEMPLATE_ID,
        name="Live chart metadata task",
        targets=["192.0.2.10"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=True,
        resolved_config=PRESET_CONFIGS["Quick"],
        status=TaskStatus.COMPLETED,
        started_at=NOW,
        paused_at=None,
        completed_at=NOW,
        error_message=None,
        created_at=NOW,
        updated_at=NOW,
        findings_count=0,
    )
    analytics = AnalyticsSummary(
        scope_type="task",
        scope_id=TASK_ID,
        total_findings=0,
        unique_findings=0,
        counts_by_severity={},
        counts_by_tool={},
        counts_by_type={},
        port_distribution=[],
        timeline_buckets=[],
    )
    return TaskSnapshotEvent(
        event="snapshot",
        task_id=TASK_ID,
        snapshot_cursor=12,
        timestamp=NOW,
        task=task,
        steps=[],
        findings=[],
        analytics=analytics,
        allowed_actions=["restart"],
        can_export=True,
        chart_urls=metadata.chart_urls,
        cache_version=metadata.cache_version,
        current_data_revision=current_data_revision,
        artifact_input_revision=metadata.artifact_input_revision,
        chart_artifacts=metadata.chart_artifacts,
    )


def _charts_updated_event(
    metadata: LiveChartMetadata,
    *,
    current_data_revision: int = 7,
) -> ChartsUpdatedEvent:
    return ChartsUpdatedEvent(
        event="charts-updated",
        task_id=TASK_ID,
        cursor=13,
        timestamp=NOW,
        current_data_revision=current_data_revision,
        scope_type="task",
        scope_id=TASK_ID,
        chart_urls=metadata.chart_urls,
        cache_version=metadata.cache_version,
        artifact_input_revision=metadata.artifact_input_revision,
        chart_artifacts=metadata.chart_artifacts,
    )


def test_none_publication_returns_empty_metadata() -> None:
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=None,
    )
    assert result == LiveChartMetadata(
        chart_urls={},
        cache_version=0,
        artifact_input_revision=None,
        chart_artifacts=[],
    )


def test_published_publication_with_no_artifacts_is_incomplete() -> None:
    publication = _publication((), input_revision=7, publication_cursor=4)
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.chart_urls == {}
    assert result.cache_version == 0
    assert result.artifact_input_revision is None
    assert result.chart_artifacts == []


@pytest.mark.parametrize(
    ("selected_theme", "expected_versions", "expected_cache"),
    [
        (
            "dark",
            {chart: REAL_VERSION_BASE + index * 2 for index, chart in enumerate(CHARTS)},
            REAL_VERSION_BASE + 6,
        ),
        (
            "light",
            {chart: REAL_VERSION_BASE + index * 2 + 1 for index, chart in enumerate(CHARTS)},
            REAL_VERSION_BASE + 7,
        ),
    ],
)
def test_full_fresh_publication_maps_canonical_urls_and_both_themes(
    selected_theme: Theme,
    expected_versions: dict[ChartName, int],
    expected_cache: int,
) -> None:
    publication = _publication()
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme=selected_theme,
        current_data_revision=7,
        publication=publication,
    )
    assert result.artifact_input_revision == 7
    assert list(result.chart_urls) == list(CHARTS)
    assert result.chart_urls == {
        chart: _url(chart, selected_theme, expected_versions[chart]) for chart in CHARTS
    }
    assert result.cache_version == expected_cache
    assert result.cache_version == max(expected_versions.values())
    assert len(result.chart_artifacts) == len(CANONICAL_PAIRS) == 8
    assert [(item.chart, item.theme) for item in result.chart_artifacts] == list(CANONICAL_PAIRS)
    for index, (item, (chart, artifact_theme)) in enumerate(
        zip(result.chart_artifacts, CANONICAL_PAIRS, strict=True)
    ):
        assert item.chart == chart
        assert item.theme == artifact_theme
        assert item.input_revision == 7
        assert item.publication_cursor == 4
        assert item.file_version == REAL_VERSION_BASE + index
        assert item.url == _url(chart, artifact_theme, REAL_VERSION_BASE + index)
        assert set(item.model_dump()) == ARTIFACT_FIELDS
        assert "path" not in item.model_dump()
        assert str(publication.artifacts[index].path) not in item.model_dump_json()


def test_selected_theme_urls_and_cache_version_ignore_other_theme_versions() -> None:
    publication = _publication()
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.cache_version == REAL_VERSION_BASE + 6
    assert publication.cache_version == REAL_VERSION_BASE + 7
    assert all("theme=dark&" in url for url in result.chart_urls.values())
    assert all("theme=light" not in url for url in result.chart_urls.values())
    assert {item.theme for item in result.chart_artifacts} == {"dark", "light"}


def test_real_sized_adjacent_file_versions_are_exact_decimals() -> None:
    first = 1_767_000_000_123_456_789
    second = first + 1
    assert first > 2**53
    artifacts = tuple(
        _artifact(
            chart,
            theme,
            file_version=(
                first
                if theme == "dark" and chart is CHARTS[0]
                else second
                if theme == "dark" and chart is CHARTS[1]
                else REAL_VERSION_BASE + index
            ),
        )
        for index, (chart, theme) in enumerate(CANONICAL_PAIRS)
    )
    publication = _publication(artifacts)
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.chart_urls[CHARTS[0]] == _url(CHARTS[0], "dark", first)
    assert result.chart_urls[CHARTS[1]] == _url(CHARTS[1], "dark", second)
    assert f"&v={first}" in result.chart_urls[CHARTS[0]]
    assert f"&v={second}" in result.chart_urls[CHARTS[1]]
    assert result.chart_urls[CHARTS[0]] != result.chart_urls[CHARTS[1]]
    assert result.chart_artifacts[0].file_version == first
    assert result.chart_artifacts[2].file_version == second
    assert result.chart_artifacts[0].model_dump_json().find(f'"file_version":{first}') != -1
    assert result.chart_artifacts[2].model_dump_json().find(f'"file_version":{second}') != -1


def test_stale_publication_preserves_honest_older_versions_and_nulls_aggregate() -> None:
    base = REAL_VERSION_BASE - 100
    publication = _publication(
        _artifacts(input_revision=5, publication_cursor=3, base_version=base),
        input_revision=5,
        publication_cursor=3,
    )
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=9,
        publication=publication,
    )
    assert result.artifact_input_revision is None
    assert result.cache_version == base + 6
    assert result.chart_urls == {
        chart: _url(chart, "dark", base + index * 2) for index, chart in enumerate(CHARTS)
    }
    assert len(result.chart_artifacts) == 8
    for index, item in enumerate(result.chart_artifacts):
        assert item.input_revision == 5
        assert item.publication_cursor == 3
        assert item.file_version == base + index
        assert item.url == _url(item.chart, item.theme, base + index)


def test_newer_than_snapshot_publication_never_exposes_artifacts_as_ready() -> None:
    publication = _publication(input_revision=9, publication_cursor=5)
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.artifact_input_revision is None
    assert result.chart_urls == {}
    assert result.chart_artifacts == []
    assert result.cache_version == 0


def test_partial_publication_nulls_aggregate_and_keeps_available_selected_urls() -> None:
    excluded: tuple[ChartName, Theme] = (ChartName.DISCOVERY_TIMELINE, "dark")
    publication = _publication(_artifacts(exclude=frozenset({excluded})))
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.artifact_input_revision is None
    assert list(result.chart_urls) == [chart for chart in CHARTS if (chart, "dark") != excluded]
    assert result.cache_version == REAL_VERSION_BASE + 4
    assert len(result.chart_artifacts) == 7
    assert all(item.input_revision == 7 for item in result.chart_artifacts)
    assert (ChartName.DISCOVERY_TIMELINE, "dark") not in {
        (item.chart, item.theme) for item in result.chart_artifacts
    }


def test_partial_other_theme_still_nulls_aggregate_while_selected_theme_complete() -> None:
    excluded: tuple[ChartName, Theme] = (ChartName.PORT_DISTRIBUTION, "light")
    publication = _publication(_artifacts(exclude=frozenset({excluded})))
    dark = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert dark.artifact_input_revision is None
    assert len(dark.chart_urls) == 4
    assert dark.cache_version == REAL_VERSION_BASE + 6
    assert len(dark.chart_artifacts) == 7

    light = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="light",
        current_data_revision=7,
        publication=publication,
    )
    assert light.artifact_input_revision is None
    assert list(light.chart_urls) == [
        chart for chart in CHARTS if chart is not ChartName.PORT_DISTRIBUTION
    ]
    assert light.cache_version == REAL_VERSION_BASE + 7
    assert len(light.chart_artifacts) == 7


def test_selected_theme_absent_yields_empty_urls_and_zero_cache_version() -> None:
    artifacts = tuple(artifact for artifact in _artifacts() if artifact.theme == "light")
    publication = _publication(artifacts)
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.artifact_input_revision is None
    assert result.chart_urls == {}
    assert result.cache_version == 0
    assert len(result.chart_artifacts) == 4
    assert all(item.theme == "light" for item in result.chart_artifacts)


def test_zero_revision_fresh_publication_sets_zero_aggregate_not_null() -> None:
    publication = _publication(
        _artifacts(input_revision=0, publication_cursor=0),
        generation=1,
        input_revision=0,
        publication_cursor=0,
    )
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="light",
        current_data_revision=0,
        publication=publication,
    )
    assert result.artifact_input_revision == 0
    assert result.artifact_input_revision is not None
    assert result.cache_version == REAL_VERSION_BASE + 7
    assert len(result.chart_artifacts) == 8


def test_mapping_is_deterministic_and_returns_fresh_containers() -> None:
    publication = _publication()
    first = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    second = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert first == second
    assert first.chart_urls is not second.chart_urls
    assert first.chart_artifacts is not second.chart_artifacts

    first_empty = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=None,
    )
    second_empty = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=None,
    )
    assert first_empty == second_empty
    assert first_empty.chart_urls is not second_empty.chart_urls
    assert first_empty.chart_artifacts is not second_empty.chart_artifacts


def test_final_publication_with_shuffled_artifacts_keeps_canonical_order() -> None:
    publication = _publication(tuple(reversed(_artifacts())), final=True)
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.artifact_input_revision == 7
    assert list(result.chart_urls) == list(CHARTS)
    assert [(item.chart, item.theme) for item in result.chart_artifacts] == list(CANONICAL_PAIRS)
    assert result.cache_version == REAL_VERSION_BASE + 6
    for item in result.chart_artifacts:
        index = CANONICAL_PAIRS.index((item.chart, item.theme))
        assert item.file_version == REAL_VERSION_BASE + index
        assert item.url == _url(item.chart, item.theme, item.file_version)


def test_adapter_never_touches_artifact_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    publication = _publication()

    def forbidden(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("adapter must not perform filesystem I/O")

    monkeypatch.setattr(Path, "stat", forbidden)
    monkeypatch.setattr(Path, "lstat", forbidden)
    monkeypatch.setattr(Path, "read_bytes", forbidden)
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=publication,
    )
    assert result.artifact_input_revision == 7
    serialized = "".join(item.model_dump_json() for item in result.chart_artifacts)
    assert "/var/lib/recon" not in serialized
    assert all(
        str(artifact.path) not in item.model_dump_json()
        for artifact, item in zip(publication.artifacts, result.chart_artifacts, strict=True)
    )


def test_urls_are_scoped_to_requested_task_not_artifact_paths() -> None:
    artifacts = tuple(
        ChartArtifact(
            chart=chart,
            theme=theme,
            path=Path("/etc/passwd"),
            input_revision=7,
            publication_cursor=4,
            file_version=REAL_VERSION_BASE + index,
        )
        for index, (chart, theme) in enumerate(CANONICAL_PAIRS)
    )
    result = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=_publication(artifacts),
    )
    assert all(
        url.startswith(f"/api/tasks/{TASK_ID}/charts/") for url in result.chart_urls.values()
    )
    assert all(str(OTHER_TASK_ID) not in url for url in result.chart_urls.values())
    assert all(
        item.url.startswith(f"/api/tasks/{TASK_ID}/charts/") for item in result.chart_artifacts
    )


@pytest.mark.parametrize(
    ("scope_type", "scope_id"),
    [
        ("project", TASK_ID),
        ("project", PROJECT_ID),
        ("global", None),
        ("task", OTHER_TASK_ID),
        ("task", None),
    ],
)
def test_rejects_publications_outside_requested_task_scope(
    scope_type: ScopeType,
    scope_id: UUID | None,
) -> None:
    publication = _raw_publication(scope_type=scope_type, scope_id=scope_id)
    with pytest.raises(ValueError, match="task scope"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


@pytest.mark.parametrize("bad", ["not-a-uuid", None, 7])
def test_rejects_invalid_task_id(bad: object) -> None:
    with pytest.raises(ValueError, match="task_id"):
        build_live_chart_metadata(
            task_id=cast(UUID, bad),
            theme="dark",
            current_data_revision=7,
            publication=None,
        )


@pytest.mark.parametrize("bad", ["sepia", "", None, "DARK"])
def test_rejects_invalid_selected_theme(bad: object) -> None:
    with pytest.raises(ValueError, match="theme"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme=cast(Theme, bad),
            current_data_revision=7,
            publication=None,
        )


@pytest.mark.parametrize("bad", [-1, True, 1.5, "7", None])
def test_rejects_invalid_current_data_revision(bad: object) -> None:
    with pytest.raises(ValueError, match="current_data_revision"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=cast(int, bad),
            publication=None,
        )


@pytest.mark.parametrize("published", [False, None, 0])
def test_rejects_unpublished_or_malformed_publication_flag(published: object) -> None:
    publication = _raw_publication(published=published)
    with pytest.raises(ValueError, match="published"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_rejects_non_chart_publication_object() -> None:
    with pytest.raises(ValueError, match="ChartPublication"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=cast(ChartPublication, object()),
        )


@pytest.mark.parametrize("field", ["generation", "input_revision", "publication_cursor"])
@pytest.mark.parametrize("bad", [-1, True, 1.5, "7", None])
def test_rejects_malformed_publication_numeric_axes(field: str, bad: object) -> None:
    publication = _raw_publication(**{field: bad})
    with pytest.raises(ValueError, match=field):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


@pytest.mark.parametrize("artifacts", [[], None, "artifacts"])
def test_rejects_non_tuple_publication_artifacts(artifacts: object) -> None:
    publication = _raw_publication(artifacts=artifacts)
    with pytest.raises(ValueError, match="artifacts"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_rejects_non_chart_artifact_entries() -> None:
    publication = _raw_publication(artifacts=(object(),))
    with pytest.raises(ValueError, match="ChartArtifact"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_rejects_invalid_artifact_chart_identity() -> None:
    for bad_chart in ("port_distribution", cast(ChartName, "not_a_chart")):
        artifact = _raw_artifact(chart=bad_chart)
        with pytest.raises(ValueError, match="chart"):
            build_live_chart_metadata(
                task_id=TASK_ID,
                theme="dark",
                current_data_revision=7,
                publication=_raw_publication(artifacts=(artifact,)),
            )


def test_rejects_invalid_artifact_theme_identity() -> None:
    artifact = _raw_artifact(theme=cast(Theme, "sepia"))
    with pytest.raises(ValueError, match="theme"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=_raw_publication(artifacts=(artifact,)),
        )


@pytest.mark.parametrize("field", ["input_revision", "publication_cursor", "file_version"])
@pytest.mark.parametrize("bad", [-1, True, 1.5, "7", None])
def test_rejects_malformed_artifact_numeric_axes(field: str, bad: object) -> None:
    artifact = _raw_artifact(**{field: bad})
    publication = _raw_publication(artifacts=(artifact,))
    with pytest.raises(ValueError, match=field):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_rejects_artifact_input_revision_mismatch() -> None:
    publication = _publication(
        _artifacts(input_revision=6, publication_cursor=4),
        input_revision=7,
        publication_cursor=4,
    )
    with pytest.raises(ValueError, match="input_revision"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_rejects_artifact_publication_cursor_mismatch() -> None:
    publication = _publication(
        _artifacts(input_revision=7, publication_cursor=3),
        input_revision=7,
        publication_cursor=4,
    )
    with pytest.raises(ValueError, match="publication_cursor"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_rejects_duplicate_chart_theme_artifacts() -> None:
    duplicate = _artifact(CHARTS[0], THEMES[0], file_version=REAL_VERSION_BASE)
    publication = _raw_publication(artifacts=(*_artifacts(), duplicate))
    with pytest.raises(ValueError, match="duplicate"):
        build_live_chart_metadata(
            task_id=TASK_ID,
            theme="dark",
            current_data_revision=7,
            publication=publication,
        )


def test_full_mapping_is_accepted_by_snapshot_and_charts_updated_events() -> None:
    metadata = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="dark",
        current_data_revision=7,
        publication=_publication(),
    )
    snapshot = _snapshot_event(metadata)
    updated = _charts_updated_event(metadata)
    assert snapshot.artifact_input_revision == 7
    assert updated.artifact_input_revision == 7
    assert snapshot.chart_urls == updated.chart_urls == metadata.chart_urls
    assert snapshot.cache_version == updated.cache_version == metadata.cache_version
    assert len(snapshot.chart_artifacts) == len(updated.chart_artifacts) == 8
    assert TaskSnapshotEvent.model_validate_json(snapshot.model_dump_json()) == snapshot
    assert ChartsUpdatedEvent.model_validate_json(updated.model_dump_json()) == updated
    assert "/var/lib/recon" not in snapshot.model_dump_json()
    assert "/var/lib/recon" not in updated.model_dump_json()


def test_stale_mapping_is_accepted_as_pending_event_metadata() -> None:
    publication = _publication(
        _artifacts(input_revision=5, publication_cursor=3),
        input_revision=5,
        publication_cursor=3,
    )
    metadata = build_live_chart_metadata(
        task_id=TASK_ID,
        theme="light",
        current_data_revision=9,
        publication=publication,
    )
    assert metadata.artifact_input_revision is None
    updated = _charts_updated_event(metadata, current_data_revision=9)
    dumped = updated.model_dump(mode="json")
    assert dumped["current_data_revision"] == 9
    assert dumped["artifact_input_revision"] is None
    assert {item["input_revision"] for item in dumped["chart_artifacts"]} == {5}
    assert {item["publication_cursor"] for item in dumped["chart_artifacts"]} == {3}
