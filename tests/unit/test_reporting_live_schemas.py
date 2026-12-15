"""Read-only live reporting wire DTO contract tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

import pytest
from pydantic import BaseModel, ValidationError

from app.models.enums import (
    ChartName,
    ExecutionMode,
    FindingType,
    Severity,
    TaskStatus,
    ToolName,
)
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingRead
from app.schemas.reporting_live import (
    ChartArtifactMetadata,
    ChartsUpdatedEvent,
    NewFindingEvent,
    StepStatusEvent,
    TaskSnapshotEvent,
    TaskStatusEvent,
)
from app.schemas.scanner import PRESET_CONFIGS
from app.schemas.task import StepRead, TaskRead

Theme = Literal["dark", "light"]
THEMES: tuple[Theme, ...] = ("dark", "light")

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
PROJECT_ID = UUID("10000000-0000-0000-0000-000000000001")
OTHER_PROJECT_ID = UUID("10000000-0000-0000-0000-000000000099")
TASK_ID = UUID("20000000-0000-0000-0000-000000000002")
OTHER_TASK_ID = UUID("20000000-0000-0000-0000-000000000099")
STEP_ID = UUID("30000000-0000-0000-0000-000000000003")
FINDING_ID = UUID("40000000-0000-0000-0000-000000000004")
TEMPLATE_ID = UUID("50000000-0000-0000-0000-000000000005")

CHART = ChartName.PORT_DISTRIBUTION
OTHER_CHART = ChartName.SEVERITY_BREAKDOWN
ARTIFACT_BASE_VERSION = 123450
ARTIFACT_MAX_VERSION = ARTIFACT_BASE_VERSION + len(ChartName) * len(THEMES) - 1
CHART_DELTA_BASE_VERSION = 223450
CHART_DELTA_MAX_VERSION = CHART_DELTA_BASE_VERSION + len(ChartName) * len(THEMES) - 1


def _chart_url(
    task_id: UUID,
    chart: ChartName,
    theme: Theme,
    version: int,
    *,
    suffix: str = ".png",
) -> str:
    return f"/api/tasks/{task_id}/charts/{chart.value}{suffix}?theme={theme}&v={version}"


def _chart_urls(
    task_id: UUID = TASK_ID,
    *,
    theme: Theme = "dark",
    version: int = ARTIFACT_MAX_VERSION,
) -> dict[ChartName, str]:
    return {chart: _chart_url(task_id, chart, theme, version) for chart in ChartName}


def _artifact(
    *,
    task_id: UUID = TASK_ID,
    chart: ChartName = CHART,
    theme: Theme = "dark",
    input_revision: int = 7,
    publication_cursor: int = 4,
    file_version: int = 123456,
) -> ChartArtifactMetadata:
    return ChartArtifactMetadata(
        chart=chart,
        theme=theme,
        input_revision=input_revision,
        publication_cursor=publication_cursor,
        file_version=file_version,
        url=_chart_url(task_id, chart, theme, file_version),
    )


def _artifacts(
    *,
    task_id: UUID = TASK_ID,
    input_revision: int = 7,
    publication_cursor: int = 4,
    base_version: int = ARTIFACT_BASE_VERSION,
) -> list[ChartArtifactMetadata]:
    artifacts: list[ChartArtifactMetadata] = []
    index = 0
    for chart in ChartName:
        for theme in THEMES:
            artifacts.append(
                _artifact(
                    task_id=task_id,
                    chart=chart,
                    theme=theme,
                    input_revision=input_revision,
                    publication_cursor=publication_cursor,
                    file_version=base_version + index,
                )
            )
            index += 1
    return artifacts


def _finding(
    *,
    task_id: UUID = TASK_ID,
    project_id: UUID = PROJECT_ID,
    step_id: UUID = STEP_ID,
    finding_id: UUID = FINDING_ID,
) -> FindingRead:
    return FindingRead(
        id=finding_id,
        task_id=task_id,
        project_id=project_id,
        step_id=step_id,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="192.0.2.10",
        title="Port 443/tcp (https)",
        severity=Severity.HIGH,
        port=443,
        protocol="tcp",
        url="https://192.0.2.10/",
        status_code=200,
        details={"source": "nmap_grepable", "service": "https"},
        raw_line="Host: 192.0.2.10 () Ports: 443/open/tcp//https///",
        dedup_key="a" * 64,
        discovered_at=NOW,
    )


def _step(*, task_id: UUID = TASK_ID, step_id: UUID = STEP_ID) -> StepRead:
    return StepRead(
        id=step_id,
        task_id=task_id,
        tool_name=ToolName.NMAP,
        step_order=2,
        input_targets=["192.0.2.10"],
        status=TaskStatus.COMPLETED,
        pid=None,
        pgid=None,
        checkpoint_data={"completed_targets": ["192.0.2.10"], "lines_processed": 1},
        started_at=NOW,
        finished_at=NOW,
        exit_code=0,
        error_message=None,
        allowed_actions=[],
    )


def _task(*, task_id: UUID = TASK_ID, project_id: UUID = PROJECT_ID) -> TaskRead:
    return TaskRead(
        id=task_id,
        project_id=project_id,
        template_id=TEMPLATE_ID,
        name="Stored reporting task",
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
        findings_count=1,
    )


def _analytics(*, scope_id: UUID = TASK_ID) -> AnalyticsSummary:
    return AnalyticsSummary(
        scope_type="task",
        scope_id=scope_id,
        total_findings=1,
        unique_findings=1,
        counts_by_severity={Severity.HIGH: 1},
        counts_by_tool={ToolName.NMAP: 1},
        counts_by_type={FindingType.PORT: 1},
        port_distribution=[{"port": 443, "count": 1}],
        timeline_buckets=[{"bucket": NOW.isoformat(), "count": 1}],
    )


def _empty_analytics(*, scope_id: UUID = TASK_ID) -> AnalyticsSummary:
    return AnalyticsSummary(
        scope_type="task",
        scope_id=scope_id,
        total_findings=0,
        unique_findings=0,
        counts_by_severity={},
        counts_by_tool={},
        counts_by_type={},
        port_distribution=[],
        timeline_buckets=[],
    )


def _snapshot_event() -> TaskSnapshotEvent:
    return TaskSnapshotEvent(
        event="snapshot",
        task_id=TASK_ID,
        snapshot_cursor=12,
        timestamp=NOW,
        task=_task(),
        steps=[_step()],
        findings=[_finding()],
        analytics=_analytics(),
        allowed_actions=["restart"],
        can_export=True,
        chart_urls=_chart_urls(),
        cache_version=ARTIFACT_MAX_VERSION,
        current_data_revision=7,
        artifact_input_revision=7,
        chart_artifacts=_artifacts(),
    )


def _charts_updated_event() -> ChartsUpdatedEvent:
    return ChartsUpdatedEvent(
        event="charts-updated",
        task_id=TASK_ID,
        cursor=16,
        timestamp=NOW,
        current_data_revision=9,
        scope_type="task",
        scope_id=TASK_ID,
        chart_urls=_chart_urls(version=CHART_DELTA_MAX_VERSION),
        cache_version=CHART_DELTA_MAX_VERSION,
        artifact_input_revision=9,
        chart_artifacts=_artifacts(
            input_revision=9,
            publication_cursor=5,
            base_version=CHART_DELTA_BASE_VERSION,
        ),
    )


def _build_samples() -> dict[str, BaseModel]:
    return {
        "snapshot": _snapshot_event(),
        "task-status": TaskStatusEvent(
            event="task-status",
            task_id=TASK_ID,
            cursor=13,
            timestamp=NOW,
            current_data_revision=8,
            status=TaskStatus.COMPLETED,
            allowed_actions=[],
            can_export=True,
        ),
        "step-status": StepStatusEvent(
            event="step-status",
            task_id=TASK_ID,
            cursor=14,
            timestamp=NOW,
            current_data_revision=8,
            step_id=STEP_ID,
            tool_name=ToolName.NMAP,
            status=TaskStatus.COMPLETED,
            allowed_actions=[],
        ),
        "new-finding": NewFindingEvent(
            event="new-finding",
            task_id=TASK_ID,
            cursor=15,
            timestamp=NOW,
            current_data_revision=9,
            finding=_finding(),
        ),
        "charts-updated": _charts_updated_event(),
    }


_SAMPLES = _build_samples()
_ALL_SAMPLES: dict[str, BaseModel] = {**_SAMPLES, "artifact": _artifact()}
_MODEL_TYPES: dict[str, type[BaseModel]] = {
    name: type(sample) for name, sample in _ALL_SAMPLES.items()
}

COMMON_DELTA_FIELDS = {"event", "task_id", "cursor", "timestamp", "current_data_revision"}
EXPECTED_FIELDS: dict[str, set[str]] = {
    "artifact": {
        "chart",
        "theme",
        "input_revision",
        "publication_cursor",
        "file_version",
        "url",
    },
    "snapshot": {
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
    "task-status": COMMON_DELTA_FIELDS | {"status", "allowed_actions", "can_export"},
    "step-status": COMMON_DELTA_FIELDS | {"step_id", "tool_name", "status", "allowed_actions"},
    "new-finding": COMMON_DELTA_FIELDS | {"finding"},
    "charts-updated": COMMON_DELTA_FIELDS
    | {
        "scope_type",
        "scope_id",
        "chart_urls",
        "cache_version",
        "artifact_input_revision",
        "chart_artifacts",
    },
}

NONNEGATIVE_FIELDS: dict[str, tuple[str, ...]] = {
    "artifact": ("input_revision", "publication_cursor", "file_version"),
    "snapshot": (
        "snapshot_cursor",
        "cache_version",
        "current_data_revision",
        "artifact_input_revision",
    ),
    "task-status": ("cursor", "current_data_revision"),
    "step-status": ("cursor", "current_data_revision"),
    "new-finding": ("cursor", "current_data_revision"),
    "charts-updated": (
        "cursor",
        "current_data_revision",
        "cache_version",
        "artifact_input_revision",
    ),
}
NUMERIC_PARAMS = [(name, field) for name, fields in NONNEGATIVE_FIELDS.items() for field in fields]


def _wire_payload(name: str) -> dict[str, Any]:
    payload: dict[str, Any] = _ALL_SAMPLES[name].model_dump(mode="json")
    return payload


def test_five_direct_payloads_round_trip_with_exact_fields() -> None:
    assert set(_SAMPLES) == {
        "snapshot",
        "task-status",
        "step-status",
        "new-finding",
        "charts-updated",
    }
    for name, sample in _SAMPLES.items():
        model_type = type(sample)
        assert set(model_type.model_fields) == EXPECTED_FIELDS[name]
        wire = sample.model_dump(mode="json")
        assert set(wire) == EXPECTED_FIELDS[name]
        assert wire["event"] == name
        assert "data" not in wire
        assert "payload" not in wire
        serialized = sample.model_dump_json()
        parsed = json.loads(serialized)
        assert set(parsed) == EXPECTED_FIELDS[name]
        assert parsed["event"] == name
        for artifact in parsed.get("chart_artifacts", []):
            assert set(artifact) == EXPECTED_FIELDS["artifact"]
        restored = model_type.model_validate_json(serialized)
        assert restored == sample
        assert restored.model_dump(mode="json") == wire
        assert model_type.model_validate(wire).model_dump(mode="json") == wire


def test_chart_artifact_metadata_round_trip_without_filesystem_paths() -> None:
    artifact = _ALL_SAMPLES["artifact"]
    assert isinstance(artifact, ChartArtifactMetadata)
    assert set(ChartArtifactMetadata.model_fields) == EXPECTED_FIELDS["artifact"]
    wire = artifact.model_dump(mode="json")
    assert set(wire) == EXPECTED_FIELDS["artifact"]
    assert wire["url"].startswith(f"/api/tasks/{TASK_ID}/charts/{CHART.value}")
    assert "path" not in wire
    assert artifact.input_revision == 7
    assert artifact.publication_cursor == 4
    assert artifact.file_version == 123456
    restored = ChartArtifactMetadata.model_validate_json(artifact.model_dump_json())
    assert restored == artifact
    assert restored.model_dump(mode="json") == wire


@pytest.mark.parametrize("name", list(_ALL_SAMPLES), ids=list(_ALL_SAMPLES))
def test_missing_required_fields_are_rejected(name: str) -> None:
    sample = _ALL_SAMPLES[name]
    model_type = type(sample)
    payload = _wire_payload(name)
    for field in model_type.model_fields:
        incomplete = {key: value for key, value in payload.items() if key != field}
        with pytest.raises(ValidationError, match=field):
            model_type.model_validate_json(json.dumps(incomplete))


@pytest.mark.parametrize("name", list(_ALL_SAMPLES), ids=list(_ALL_SAMPLES))
def test_unknown_extra_fields_are_rejected(name: str) -> None:
    payload = _wire_payload(name)
    payload["data"] = {}
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        _MODEL_TYPES[name].model_validate_json(json.dumps(payload))


@pytest.mark.parametrize("name", list(_SAMPLES), ids=list(_SAMPLES))
def test_event_literal_tags_are_required_and_fixed(name: str) -> None:
    payload = _wire_payload(name)
    del payload["event"]
    with pytest.raises(ValidationError, match="event"):
        _MODEL_TYPES[name].model_validate_json(json.dumps(payload))
    payload["event"] = "invalid-event"
    with pytest.raises(ValidationError, match="event"):
        _MODEL_TYPES[name].model_validate_json(json.dumps(payload))


@pytest.mark.parametrize(
    ("name", "field"),
    NUMERIC_PARAMS,
    ids=[f"{name}.{field}" for name, field in NUMERIC_PARAMS],
)
def test_revision_and_cursor_fields_reject_negative_and_noninteger_values(
    name: str,
    field: str,
) -> None:
    model_type = _MODEL_TYPES[name]
    base = _wire_payload(name)
    for invalid in (-1, "1", True, 1.5):
        payload = {**base, field: invalid}
        with pytest.raises(ValidationError, match=field):
            model_type.model_validate_json(json.dumps(payload))


def test_zero_values_are_accepted_on_every_numeric_axis() -> None:
    artifact_payload = _artifact(
        input_revision=0,
        publication_cursor=0,
        file_version=0,
    ).model_dump(mode="json")
    artifact = ChartArtifactMetadata.model_validate_json(json.dumps(artifact_payload))
    assert (artifact.input_revision, artifact.publication_cursor, artifact.file_version) == (
        0,
        0,
        0,
    )

    snapshot_payload = _wire_payload("snapshot")
    snapshot_payload.update(
        snapshot_cursor=0,
        cache_version=0,
        current_data_revision=0,
        artifact_input_revision=0,
        chart_urls={},
        chart_artifacts=[],
    )
    snapshot = TaskSnapshotEvent.model_validate_json(json.dumps(snapshot_payload))
    assert (
        snapshot.snapshot_cursor,
        snapshot.current_data_revision,
        snapshot.artifact_input_revision,
        snapshot.cache_version,
    ) == (0, 0, 0, 0)
    snapshot_payload["artifact_input_revision"] = None
    assert (
        TaskSnapshotEvent.model_validate_json(json.dumps(snapshot_payload)).artifact_input_revision
        is None
    )

    for name in ("task-status", "step-status", "new-finding", "charts-updated"):
        payload = _wire_payload(name)
        payload["cursor"] = 0
        payload["current_data_revision"] = 0
        if name == "charts-updated":
            payload["cache_version"] = 0
            payload["artifact_input_revision"] = 0
            payload["chart_urls"] = {}
            payload["chart_artifacts"] = []
        model = _MODEL_TYPES[name].model_validate_json(json.dumps(payload))
        wire = model.model_dump(mode="json")
        assert wire["cursor"] == 0
        assert wire["current_data_revision"] == 0


@pytest.mark.parametrize("name", ["snapshot", "task-status"])
@pytest.mark.parametrize("invalid", ["true", 1, None])
def test_authoritative_can_export_is_strict_boolean(name: str, invalid: object) -> None:
    payload = _wire_payload(name)
    payload["can_export"] = invalid
    with pytest.raises(ValidationError, match="can_export"):
        _MODEL_TYPES[name].model_validate_json(json.dumps(payload))


@pytest.mark.parametrize("name", ["snapshot", "task-status"])
@pytest.mark.parametrize("value", [True, False])
def test_authoritative_can_export_accepts_explicit_boolean(name: str, value: bool) -> None:
    payload = _wire_payload(name)
    payload["can_export"] = value
    model = _MODEL_TYPES[name].model_validate_json(json.dumps(payload))
    assert model.model_dump()["can_export"] is value


def test_snapshot_rejects_mismatched_task_identity() -> None:
    payload = _wire_payload("snapshot")
    payload["task"]["id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match=r"task\.id"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("snapshot")
    payload["task_id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match=r"task\.id"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


def test_snapshot_rejects_step_from_other_task() -> None:
    payload = _wire_payload("snapshot")
    payload["steps"][0]["task_id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match=r"step\.task_id"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


def test_snapshot_rejects_findings_from_other_task_or_project() -> None:
    payload = _wire_payload("snapshot")
    payload["findings"][0]["task_id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match=r"finding\.task_id"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("snapshot")
    payload["findings"][0]["project_id"] = str(OTHER_PROJECT_ID)
    with pytest.raises(ValidationError, match="project_id"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


def test_snapshot_requires_matching_task_analytics_scope() -> None:
    payload = _wire_payload("snapshot")
    payload["analytics"]["scope_type"] = "project"
    with pytest.raises(ValidationError, match="task scope"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("snapshot")
    payload["analytics"]["scope_id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match="task scope"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


@pytest.mark.parametrize("field", ["total_findings", "unique_findings"])
def test_snapshot_rejects_inconsistent_analytics_counts(field: str) -> None:
    payload = _wire_payload("snapshot")
    payload["analytics"][field] = 2
    with pytest.raises(ValidationError, match="analytics counts"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


@pytest.mark.parametrize("field", ["steps", "findings"])
def test_snapshot_rejects_duplicate_row_ids(field: str) -> None:
    payload = _wire_payload("snapshot")
    payload[field].append(payload[field][0])
    payload["analytics"]["total_findings"] = len(payload["findings"])
    with pytest.raises(ValidationError, match="unique IDs"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


def test_snapshot_rejects_chart_data_from_other_task_scope() -> None:
    payload = _wire_payload("snapshot")
    payload["chart_urls"][CHART.value] = _chart_url(
        OTHER_TASK_ID,
        CHART,
        "dark",
        ARTIFACT_MAX_VERSION,
    )
    with pytest.raises(ValidationError, match="chart_urls"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("snapshot")
    artifact = payload["chart_artifacts"][0]
    artifact["url"] = artifact["url"].replace(str(TASK_ID), str(OTHER_TASK_ID))
    with pytest.raises(ValidationError, match="chart_artifacts"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))


def test_task_scoped_chart_urls_must_match_their_chart_keys() -> None:
    payload = _wire_payload("snapshot")
    payload["chart_urls"][CHART.value] = _chart_url(TASK_ID, OTHER_CHART, "dark", 1)
    with pytest.raises(ValidationError, match="chart key"):
        TaskSnapshotEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("charts-updated")
    payload["chart_urls"][CHART.value] = _chart_url(TASK_ID, OTHER_CHART, "dark", 1)
    with pytest.raises(ValidationError, match="chart key"):
        ChartsUpdatedEvent.model_validate_json(json.dumps(payload))


def test_new_finding_rejects_finding_from_other_task() -> None:
    payload = _wire_payload("new-finding")
    payload["finding"]["task_id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match=r"finding\.task_id"):
        NewFindingEvent.model_validate_json(json.dumps(payload))


def test_charts_updated_requires_task_scope_identifiers() -> None:
    payload = _wire_payload("charts-updated")
    payload["scope_type"] = "project"
    with pytest.raises(ValidationError, match="scope_type"):
        ChartsUpdatedEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("charts-updated")
    payload["scope_id"] = str(OTHER_TASK_ID)
    with pytest.raises(ValidationError, match="task scope"):
        ChartsUpdatedEvent.model_validate_json(json.dumps(payload))


def test_charts_updated_rejects_chart_data_from_other_task_scope() -> None:
    payload = _wire_payload("charts-updated")
    payload["chart_urls"][CHART.value] = _chart_url(
        OTHER_TASK_ID,
        CHART,
        "dark",
        CHART_DELTA_MAX_VERSION,
    )
    with pytest.raises(ValidationError, match="chart_urls"):
        ChartsUpdatedEvent.model_validate_json(json.dumps(payload))

    payload = _wire_payload("charts-updated")
    artifact = payload["chart_artifacts"][0]
    artifact["url"] = artifact["url"].replace(str(TASK_ID), str(OTHER_TASK_ID))
    with pytest.raises(ValidationError, match="chart_artifacts"):
        ChartsUpdatedEvent.model_validate_json(json.dumps(payload))


def test_snapshot_accepts_unknown_freshness_and_empty_projection() -> None:
    payload = _wire_payload("snapshot")
    payload["current_data_revision"] = 4
    payload["artifact_input_revision"] = None
    payload["chart_urls"] = {}
    payload["chart_artifacts"] = []
    payload["task"]["findings_count"] = 0
    payload["steps"] = []
    payload["findings"] = []
    payload["analytics"] = _empty_analytics().model_dump(mode="json")
    snapshot = TaskSnapshotEvent.model_validate_json(json.dumps(payload))
    assert snapshot.artifact_input_revision is None
    assert snapshot.chart_artifacts == []
    assert snapshot.steps == []
    assert snapshot.findings == []
    dumped = snapshot.model_dump(mode="json")
    assert "artifact_input_revision" in dumped
    assert dumped["artifact_input_revision"] is None


def test_snapshot_accepts_stale_and_unknown_artifact_revisions() -> None:
    stale = _artifact(
        chart=OTHER_CHART,
        theme="light",
        input_revision=2,
        publication_cursor=9,
        file_version=111,
    )
    payload = _wire_payload("snapshot")
    payload["current_data_revision"] = 8
    payload["artifact_input_revision"] = 2
    payload["cache_version"] = 111
    payload["chart_urls"] = {OTHER_CHART.value: _chart_url(TASK_ID, OTHER_CHART, "light", 111)}
    payload["chart_artifacts"] = [stale.model_dump(mode="json")]
    snapshot = TaskSnapshotEvent.model_validate_json(json.dumps(payload))
    assert snapshot.current_data_revision == 8
    assert snapshot.artifact_input_revision == 2
    assert snapshot.chart_artifacts[0].input_revision == 2
    assert snapshot.chart_artifacts[0].publication_cursor == 9
    assert snapshot.chart_artifacts[0].file_version == 111

    payload["artifact_input_revision"] = None
    unknown = TaskSnapshotEvent.model_validate_json(json.dumps(payload))
    assert unknown.artifact_input_revision is None
    assert unknown.chart_artifacts[0].input_revision == 2


def test_charts_updated_accepts_stale_and_unknown_artifact_revisions() -> None:
    stale = _artifact(
        chart=ChartName.DISCOVERY_TIMELINE,
        theme="dark",
        input_revision=1,
        publication_cursor=3,
        file_version=42,
    )
    payload = _wire_payload("charts-updated")
    payload["current_data_revision"] = 6
    payload["cache_version"] = 42
    payload["artifact_input_revision"] = 1
    payload["chart_urls"] = {
        ChartName.DISCOVERY_TIMELINE.value: _chart_url(
            TASK_ID,
            ChartName.DISCOVERY_TIMELINE,
            "dark",
            42,
        )
    }
    payload["chart_artifacts"] = [stale.model_dump(mode="json")]
    event = ChartsUpdatedEvent.model_validate_json(json.dumps(payload))
    assert event.current_data_revision == 6
    assert event.artifact_input_revision == 1
    assert event.chart_artifacts[0].input_revision == 1
    assert event.chart_artifacts[0].publication_cursor == 3
    assert event.chart_artifacts[0].file_version == 42

    payload["artifact_input_revision"] = None
    payload["chart_artifacts"] = []
    payload["chart_urls"] = {}
    unknown = ChartsUpdatedEvent.model_validate_json(json.dumps(payload))
    assert unknown.artifact_input_revision is None
    assert unknown.chart_artifacts == []


def test_snapshot_numeric_axes_are_independent_and_round_trip() -> None:
    artifact = _artifact(
        chart=CHART,
        theme="dark",
        input_revision=6,
        publication_cursor=2,
        file_version=999,
    )
    payload = _wire_payload("snapshot")
    payload["snapshot_cursor"] = 4
    payload["current_data_revision"] = 11
    payload["artifact_input_revision"] = 6
    payload["cache_version"] = 999
    payload["chart_urls"] = {CHART.value: _chart_url(TASK_ID, CHART, "dark", 999)}
    payload["chart_artifacts"] = [artifact.model_dump(mode="json")]
    snapshot = TaskSnapshotEvent.model_validate_json(json.dumps(payload))
    assert snapshot.snapshot_cursor == 4
    assert snapshot.current_data_revision == 11
    assert snapshot.artifact_input_revision == 6
    assert snapshot.cache_version == 999
    assert snapshot.chart_artifacts[0].input_revision == 6
    assert snapshot.chart_artifacts[0].publication_cursor == 2
    assert snapshot.chart_artifacts[0].file_version == 999
    wire = snapshot.model_dump(mode="json")
    assert (
        wire["snapshot_cursor"],
        wire["current_data_revision"],
        wire["artifact_input_revision"],
        wire["cache_version"],
    ) == (4, 11, 6, 999)
    restored = TaskSnapshotEvent.model_validate_json(snapshot.model_dump_json())
    assert restored == snapshot
    assert {"cursor", "revision", "version"}.isdisjoint(TaskSnapshotEvent.model_fields)


def test_numeric_axes_allow_coincident_values_without_conflation() -> None:
    payload = _wire_payload("snapshot")
    payload["snapshot_cursor"] = 3
    payload["current_data_revision"] = 3
    payload["artifact_input_revision"] = 3
    payload["cache_version"] = 3
    payload["chart_urls"] = {}
    payload["chart_artifacts"] = []
    snapshot = TaskSnapshotEvent.model_validate_json(json.dumps(payload))
    assert (
        snapshot.snapshot_cursor,
        snapshot.current_data_revision,
        snapshot.artifact_input_revision,
        snapshot.cache_version,
    ) == (3, 3, 3, 3)


@pytest.mark.parametrize(
    "name",
    ["task-status", "step-status", "new-finding", "charts-updated"],
)
def test_delta_cursor_and_data_revision_are_independent(name: str) -> None:
    payload = _wire_payload(name)
    payload["cursor"] = 20
    payload["current_data_revision"] = 3
    if name == "charts-updated":
        payload["cache_version"] = 500
        payload["artifact_input_revision"] = 2
        payload["chart_urls"] = {}
        payload["chart_artifacts"] = []
    model = _MODEL_TYPES[name].model_validate_json(json.dumps(payload))
    wire = model.model_dump(mode="json")
    assert wire["cursor"] == 20
    assert wire["current_data_revision"] == 3
    if name == "charts-updated":
        assert wire["cache_version"] == 500
        assert wire["artifact_input_revision"] == 2
    changed = {**payload, "cursor": 21}
    changed_model = _MODEL_TYPES[name].model_validate_json(json.dumps(changed))
    assert changed_model.model_dump(mode="json")["current_data_revision"] == 3


@pytest.mark.parametrize(
    "url_template",
    [
        "/api/tasks/{task}/charts/port_distribution?theme=dark&v=1",
        "/api/tasks/{task}/charts/port_distribution.png?v=1&theme=dark",
        "/api/projects/{project}/charts/port_distribution.png?theme=dark&v=1",
        "/api/dashboard/charts/port_distribution.png?theme=dark&v=1",
    ],
)
def test_artifact_metadata_accepts_same_origin_api_chart_urls(url_template: str) -> None:
    payload = _artifact(file_version=1).model_dump(mode="json")
    payload["url"] = url_template.format(task=TASK_ID, project=PROJECT_ID)
    artifact = ChartArtifactMetadata.model_validate_json(json.dumps(payload))
    assert artifact.chart is CHART
    assert artifact.theme == "dark"


@pytest.mark.parametrize(
    "url_template",
    [
        "https://evil.example/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1",
        "//evil.example/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1",
        "///api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1",
        "./api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1",
        "prefix/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1",
        "/var/lib/recon/charts/tasks/{task}/dark/port_distribution.png",
        "/api/tasks/{task}/charts/port_distribution.png?theme=light&v=1",
        "/api/tasks/{task}/charts/port_distribution.png?v=1",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark&theme=dark&v=1",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=2",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1&v=1",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=invalid",
        "/api/tasks/{task}/charts/severity_breakdown.png?theme=dark&v=1",
        "/api/tasks/{task}/charts/port_distribution/extra?theme=dark&v=1",
        "/api/tasks/not-a-uuid/charts/port_distribution.png?theme=dark&v=1",
        "/api/tasks/../charts/port_distribution.png?theme=dark&v=1",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1#fragment",
        "/api/tasks/{task}/charts/port_distribution.png?theme=dark&v=1 extra",
        "/api\\tasks\\{task}\\charts\\port_distribution.png?theme=dark&v=1",
    ],
)
def test_artifact_metadata_rejects_invalid_or_external_urls(url_template: str) -> None:
    payload = _artifact(file_version=1).model_dump(mode="json")
    payload["url"] = url_template.format(task=TASK_ID, project=PROJECT_ID)
    with pytest.raises(ValidationError, match="url"):
        ChartArtifactMetadata.model_validate_json(json.dumps(payload))


def test_chart_map_and_artifact_require_canonical_task_urls() -> None:
    artifact = _artifact()
    url = artifact.url.replace(str(TASK_ID), TASK_ID.hex)
    with pytest.raises(ValidationError, match="canonical scope UUID"):
        ChartArtifactMetadata.model_validate({**artifact.model_dump(), "url": url})

    snapshot = _wire_payload("snapshot")
    snapshot["chart_urls"][CHART.value] = "//" + artifact.url
    with pytest.raises(ValidationError, match="same-origin API chart URL"):
        TaskSnapshotEvent.model_validate_json(json.dumps(snapshot))
