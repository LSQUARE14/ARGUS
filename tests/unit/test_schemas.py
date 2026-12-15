"""Exhaustive Pydantic DTO, preset, event, and ViewModel contracts for row 1.4."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

import pytest
from pydantic import BaseModel, ValidationError

from app.models.enums import ChartName as CanonicalChartName
from app.models.enums import ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.schemas.analytics import (
    AnalyticsSummary,
    ChartArtifactMetadata,
    ChartName,
    ChartsUpdatedEvent,
    DashboardAnalyticsSummary,
    NewFindingEvent,
    StepStatusEvent,
    TaskSnapshotEvent,
    TaskStatusEvent,
)
from app.schemas.finding import (
    FindingCreate,
    FindingFilterParams,
    FindingRead,
    PaginatedFindings,
)
from app.schemas.project import ProjectCreate, ProjectRead, ProjectSummary, ProjectUpdate
from app.schemas.scanner import PRESET_CONFIGS, ToolConfigItem, ToolExecutionConfig
from app.schemas.task import StepRead, TaskCreate, TaskRead, TaskSummary
from app.schemas.template import TemplateCreate, TemplateRead, TemplateUpdate
from app.schemas.ui import (
    ChartObservationViewModel,
    ChartsPanelViewModel,
    DashboardViewModel,
    FindingsTableViewModel,
    ProjectDetailViewModel,
    ProjectListViewModel,
    TaskControlsViewModel,
    TaskDetailViewModel,
    TemplateListViewModel,
)

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
PROJECT_ID = UUID("10000000-0000-0000-0000-000000000001")
TASK_ID = UUID("20000000-0000-0000-0000-000000000002")
STEP_ID = UUID("30000000-0000-0000-0000-000000000003")
FINDING_ID = UUID("40000000-0000-0000-0000-000000000004")
TEMPLATE_ID = UUID("50000000-0000-0000-0000-000000000005")
CHART_URLS = {chart_name: f"/charts/{chart_name.value}.png" for chart_name in ChartName}


def _finding_create() -> FindingCreate:
    return FindingCreate(
        step_id=STEP_ID,
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target="192.0.2.10",
        title="Port 443/tcp (https)",
        severity=Severity.LOW,
        port=443,
        protocol="tcp",
        url="https://192.0.2.10/",
        status_code=200,
        details={"source": "nmap_grepable", "service": "https"},
        raw_line="Host: 192.0.2.10 () Ports: 443/open/tcp//https///",
        dedup_key="a" * 64,
        discovered_at=NOW,
    )


def _finding_read() -> FindingRead:
    return FindingRead(
        **_finding_create().model_dump(),
        id=FINDING_ID,
        task_id=TASK_ID,
        project_id=PROJECT_ID,
    )


def _task_chart_url(
    chart_name: ChartName,
    *,
    theme: Literal["dark", "light"] = "dark",
    file_version: int = 1,
) -> str:
    return f"/api/tasks/{TASK_ID}/charts/{chart_name.value}.png?theme={theme}&v={file_version}"


def _task_chart_urls(
    *,
    theme: Literal["dark", "light"] = "dark",
    file_version: int = 1,
) -> dict[ChartName, str]:
    return {
        chart_name: _task_chart_url(chart_name, theme=theme, file_version=file_version)
        for chart_name in ChartName
    }


def _chart_artifacts(
    *,
    theme: Literal["dark", "light"] = "dark",
    input_revision: int = 1,
    publication_cursor: int = 1,
    file_version: int = 1,
) -> list[ChartArtifactMetadata]:
    return [
        ChartArtifactMetadata(
            chart=chart_name,
            theme=theme,
            input_revision=input_revision,
            publication_cursor=publication_cursor,
            file_version=file_version,
            url=_task_chart_url(chart_name, theme=theme, file_version=file_version),
        )
        for chart_name in ChartName
    ]


def _chart_artifact() -> ChartArtifactMetadata:
    return _chart_artifacts()[0]


def _findings_page() -> PaginatedFindings:
    return PaginatedFindings(
        items=[_finding_read()],
        total=1,
        page=1,
        page_size=50,
        pages=1,
    )


def _project_read() -> ProjectRead:
    return ProjectRead(
        id=PROJECT_ID,
        name="Authorized lab",
        description="Local targets only",
        targets=["192.0.2.0/24", "https://example.test"],
        authorized_confirmed=True,
        created_at=NOW,
        updated_at=NOW,
    )


def _project_summary() -> ProjectSummary:
    return ProjectSummary(**_project_read().model_dump(), task_count=2, findings_count=3)


def _template_read() -> TemplateRead:
    return TemplateRead(
        id=TEMPLATE_ID,
        name="Custom",
        is_preset=False,
        tool_configs=PRESET_CONFIGS["Standard"],
        created_at=NOW,
        updated_at=NOW,
    )


def _task_summary() -> TaskSummary:
    return TaskSummary(
        id=TASK_ID,
        project_id=PROJECT_ID,
        template_id=TEMPLATE_ID,
        name="Lab scan",
        targets=["192.0.2.10"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=True,
        resolved_config=PRESET_CONFIGS["Quick"],
        status=TaskStatus.RUNNING,
        started_at=NOW,
        paused_at=None,
        completed_at=None,
        error_message=None,
        created_at=NOW,
        updated_at=NOW,
        findings_count=1,
    )


def _task_read() -> TaskRead:
    return TaskRead(**_task_summary().model_dump())


def _step_read() -> StepRead:
    return StepRead(
        id=STEP_ID,
        task_id=TASK_ID,
        tool_name=ToolName.NMAP,
        step_order=2,
        input_targets=["192.0.2.10"],
        status=TaskStatus.RUNNING,
        pid=123,
        pgid=123,
        checkpoint_data={"completed_targets": [], "lines_processed": 4},
        started_at=NOW,
        finished_at=None,
        exit_code=None,
        error_message=None,
        allowed_actions=["pause", "stop"],
    )


def _analytics_summary() -> AnalyticsSummary:
    return AnalyticsSummary(
        scope_type="task",
        scope_id=TASK_ID,
        total_findings=1,
        unique_findings=1,
        counts_by_severity={Severity.LOW: 1},
        counts_by_tool={ToolName.NMAP: 1},
        counts_by_type={FindingType.PORT: 1},
        port_distribution=[{"port": 443, "count": 1}],
        timeline_buckets=[{"bucket": NOW.isoformat(), "count": 1}],
    )


def _project_analytics_summary() -> AnalyticsSummary:
    return AnalyticsSummary.model_validate(
        {
            **_analytics_summary().model_dump(),
            "scope_type": "project",
            "scope_id": PROJECT_ID,
        }
    )


def _dashboard_analytics_summary() -> DashboardAnalyticsSummary:
    return DashboardAnalyticsSummary.model_validate(
        _analytics_summary().model_dump(exclude={"scope_id", "scope_type"})
    )


def _chart_observation() -> ChartObservationViewModel:
    return ChartObservationViewModel(
        chart_urls=CHART_URLS,
        current_data_revision=3,
        artifact_input_revision=2,
    )


def _dashboard_view_model() -> DashboardViewModel:
    return DashboardViewModel(
        project_count=1,
        active_task_count=1,
        total_findings_count=1,
        active_tasks=[_task_summary()],
        analytics=_dashboard_analytics_summary(),
        findings_page=_findings_page(),
        chart_urls=CHART_URLS,
        current_data_revision=3,
        artifact_input_revision=2,
    )


def _project_detail_view_model() -> ProjectDetailViewModel:
    return ProjectDetailViewModel(
        project=_project_read(),
        tasks=[_task_summary()],
        templates=[_template_read()],
        analytics=_project_analytics_summary(),
        chart_urls=CHART_URLS,
        current_data_revision=3,
        artifact_input_revision=None,
        can_export=False,
    )


def _task_detail_view_model() -> TaskDetailViewModel:
    return TaskDetailViewModel(
        task=_task_read(),
        steps=[_step_read()],
        findings_page=_findings_page(),
        analytics=_analytics_summary(),
        allowed_actions=["pause", "stop"],
        can_export=True,
        chart_urls=CHART_URLS,
        current_data_revision=3,
        artifact_input_revision=2,
    )


def _view_model_sample(
    model_type: type[DashboardViewModel] | type[ProjectDetailViewModel],
) -> DashboardViewModel | ProjectDetailViewModel:
    if model_type is DashboardViewModel:
        return _dashboard_view_model()
    return _project_detail_view_model()


def _charts_panel_view_model() -> ChartsPanelViewModel:
    return ChartsPanelViewModel(
        scope_type="project",
        scope_id=PROJECT_ID,
        theme="dark",
        chart_urls=CHART_URLS,
        cache_version=123456,
        current_data_revision=3,
        artifact_input_revision=2,
    )


def _tool_defaults(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "enabled": True,
        "threads": 10,
        "rate_limit": 50,
        "nmap_timing": "T3",
        "nmap_scan_type": "sT",
        "nmap_scripts": True,
        "nmap_service_version": True,
        "nmap_top_ports": None,
        "port_range": None,
        "headers": {},
        "wordlist": "common.txt",
        "severity_filters": list(Severity),
        "nuclei_templates": [],
    }
    values.update(overrides)
    return values


EXPECTED_PRESETS = {
    "Quick": {
        "subfinder": _tool_defaults(threads=10, rate_limit=50),
        "nmap": _tool_defaults(
            threads=10,
            rate_limit=50,
            nmap_timing="T3",
            nmap_scan_type="sT",
            nmap_scripts=True,
            nmap_service_version=True,
            nmap_top_ports=1000,
        ),
        "dirsearch": _tool_defaults(threads=10, rate_limit=50, wordlist="common.txt"),
        "nuclei": _tool_defaults(
            threads=10,
            rate_limit=50,
            severity_filters=[Severity.HIGH, Severity.CRITICAL],
        ),
    },
    "Standard": {
        "subfinder": _tool_defaults(threads=25, rate_limit=100),
        "nmap": _tool_defaults(
            nmap_timing="T3",
            nmap_scan_type="sT",
            nmap_scripts=True,
            nmap_service_version=True,
            port_range="1-65535",
        ),
        "dirsearch": _tool_defaults(threads=20, rate_limit=60, wordlist="common.txt"),
        "nuclei": _tool_defaults(
            threads=25,
            rate_limit=100,
            severity_filters=[Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL],
        ),
    },
    "Deep": {
        "subfinder": _tool_defaults(threads=25, rate_limit=100),
        "nmap": _tool_defaults(
            nmap_timing="T4",
            nmap_scan_type="sS",
            nmap_scripts=True,
            nmap_service_version=True,
            port_range="1-65535",
        ),
        "dirsearch": _tool_defaults(threads=40, rate_limit=100, wordlist="common.txt"),
        "nuclei": _tool_defaults(
            threads=50,
            rate_limit=150,
            severity_filters=list(Severity),
        ),
    },
}

FINDING_CREATE_FIELDS = {
    "step_id",
    "tool_name",
    "finding_type",
    "target",
    "title",
    "severity",
    "port",
    "protocol",
    "url",
    "status_code",
    "details",
    "raw_line",
    "dedup_key",
    "discovered_at",
}
PROJECT_READ_FIELDS = {
    "id",
    "name",
    "description",
    "targets",
    "authorized_confirmed",
    "created_at",
    "updated_at",
}
TASK_READ_FIELDS = {
    "id",
    "project_id",
    "template_id",
    "name",
    "targets",
    "execution_mode",
    "chain_discovered_assets",
    "resolved_config",
    "status",
    "started_at",
    "paused_at",
    "completed_at",
    "error_message",
    "created_at",
    "updated_at",
    "findings_count",
}
STEP_READ_FIELDS = {
    "id",
    "task_id",
    "tool_name",
    "step_order",
    "input_targets",
    "status",
    "pid",
    "pgid",
    "checkpoint_data",
    "started_at",
    "finished_at",
    "exit_code",
    "error_message",
    "allowed_actions",
}
ANALYTICS_FIELDS = {
    "scope_type",
    "scope_id",
    "total_findings",
    "unique_findings",
    "counts_by_severity",
    "counts_by_tool",
    "counts_by_type",
    "port_distribution",
    "timeline_buckets",
}

EXPECTED_FIELDS: list[tuple[type[BaseModel], set[str]]] = [
    (ToolConfigItem, set(_tool_defaults())),
    (ToolExecutionConfig, {"subfinder", "nmap", "dirsearch", "nuclei"}),
    (FindingCreate, FINDING_CREATE_FIELDS),
    (FindingRead, FINDING_CREATE_FIELDS | {"id", "task_id", "project_id"}),
    (PaginatedFindings, {"items", "total", "page", "page_size", "pages"}),
    (FindingFilterParams, {"tool", "severity", "q", "page", "page_size"}),
    (ProjectCreate, {"name", "description", "targets", "authorized_confirmed"}),
    (ProjectUpdate, {"name", "description", "targets", "authorized_confirmed"}),
    (ProjectRead, PROJECT_READ_FIELDS),
    (ProjectSummary, PROJECT_READ_FIELDS | {"task_count", "findings_count"}),
    (TemplateCreate, {"name", "tool_configs"}),
    (TemplateUpdate, {"name", "tool_configs"}),
    (
        TemplateRead,
        {"id", "name", "is_preset", "tool_configs", "created_at", "updated_at"},
    ),
    (
        TaskCreate,
        {
            "name",
            "template_id",
            "targets",
            "execution_mode",
            "chain_discovered_assets",
            "tool_overrides",
        },
    ),
    (TaskSummary, TASK_READ_FIELDS),
    (TaskRead, TASK_READ_FIELDS),
    (StepRead, STEP_READ_FIELDS),
    (AnalyticsSummary, ANALYTICS_FIELDS),
    (DashboardAnalyticsSummary, ANALYTICS_FIELDS - {"scope_id"}),
    (
        ChartArtifactMetadata,
        {
            "chart",
            "theme",
            "input_revision",
            "publication_cursor",
            "file_version",
            "url",
        },
    ),
    (
        TaskSnapshotEvent,
        {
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
    ),
    (
        TaskStatusEvent,
        {
            "event",
            "task_id",
            "cursor",
            "timestamp",
            "current_data_revision",
            "status",
            "allowed_actions",
            "can_export",
        },
    ),
    (
        StepStatusEvent,
        {
            "event",
            "task_id",
            "cursor",
            "timestamp",
            "current_data_revision",
            "step_id",
            "tool_name",
            "status",
            "allowed_actions",
        },
    ),
    (
        NewFindingEvent,
        {"event", "task_id", "cursor", "timestamp", "current_data_revision", "finding"},
    ),
    (
        ChartsUpdatedEvent,
        {
            "event",
            "task_id",
            "cursor",
            "timestamp",
            "current_data_revision",
            "scope_type",
            "scope_id",
            "chart_urls",
            "cache_version",
            "artifact_input_revision",
            "chart_artifacts",
        },
    ),
    (
        ChartObservationViewModel,
        {"chart_urls", "current_data_revision", "artifact_input_revision"},
    ),
    (
        DashboardViewModel,
        {
            "project_count",
            "active_task_count",
            "total_findings_count",
            "active_tasks",
            "analytics",
            "findings_page",
            "chart_urls",
            "current_data_revision",
            "artifact_input_revision",
        },
    ),
    (ProjectListViewModel, {"projects"}),
    (
        ProjectDetailViewModel,
        {
            "project",
            "tasks",
            "templates",
            "analytics",
            "chart_urls",
            "current_data_revision",
            "artifact_input_revision",
            "can_export",
        },
    ),
    (
        TaskDetailViewModel,
        {
            "task",
            "steps",
            "findings_page",
            "analytics",
            "chart_urls",
            "current_data_revision",
            "artifact_input_revision",
            "allowed_actions",
            "can_export",
        },
    ),
    (TemplateListViewModel, {"presets", "custom_templates", "available_tools"}),
    (TaskControlsViewModel, {"task", "steps", "allowed_actions", "can_export"}),
    (FindingsTableViewModel, {"task_id", "findings_page", "filters"}),
    (
        ChartsPanelViewModel,
        {
            "scope_type",
            "scope_id",
            "theme",
            "chart_urls",
            "cache_version",
            "current_data_revision",
            "artifact_input_revision",
        },
    ),
]


def _dto_samples() -> dict[str, BaseModel]:
    finding = _finding_read()
    task = _task_read()
    steps = [_step_read()]
    analytics = _analytics_summary()
    page = _findings_page()
    template = _template_read()
    return {
        "ToolConfigItem": ToolConfigItem(),
        "ToolExecutionConfig": PRESET_CONFIGS["Standard"].model_copy(deep=True),
        "FindingCreate": _finding_create(),
        "FindingRead": finding,
        "PaginatedFindings": page,
        "FindingFilterParams": FindingFilterParams(
            tool=ToolName.NMAP,
            severity=Severity.HIGH,
            q="https",
            page=2,
            page_size=25,
        ),
        "ProjectCreate": ProjectCreate(
            name="Authorized lab",
            description="Local targets only",
            targets=["192.0.2.0/24"],
            authorized_confirmed=True,
        ),
        "ProjectUpdate": ProjectUpdate(name="Renamed", targets=["192.0.2.11"]),
        "ProjectRead": _project_read(),
        "ProjectSummary": _project_summary(),
        "TemplateCreate": TemplateCreate(
            name="Custom",
            tool_configs=PRESET_CONFIGS["Deep"],
        ),
        "TemplateUpdate": TemplateUpdate(name="Renamed", tool_configs=PRESET_CONFIGS["Quick"]),
        "TemplateRead": template,
        "TaskCreate": TaskCreate(
            name="Lab scan",
            template_id=TEMPLATE_ID,
            targets=["192.0.2.10"],
            execution_mode=ExecutionMode.PARALLEL,
            chain_discovered_assets=False,
            tool_overrides={ToolName.NMAP: PRESET_CONFIGS["Deep"].nmap},
        ),
        "TaskSummary": _task_summary(),
        "TaskRead": task,
        "StepRead": steps[0],
        "AnalyticsSummary": analytics,
        "DashboardAnalyticsSummary": _dashboard_analytics_summary(),
        "ChartArtifactMetadata": _chart_artifact(),
        "TaskSnapshotEvent": TaskSnapshotEvent(
            event="snapshot",
            task_id=TASK_ID,
            snapshot_cursor=12,
            timestamp=NOW,
            task=task,
            steps=steps,
            findings=[finding],
            analytics=analytics,
            allowed_actions=["pause", "stop"],
            can_export=False,
            chart_urls=_task_chart_urls(),
            cache_version=1,
            current_data_revision=1,
            artifact_input_revision=1,
            chart_artifacts=_chart_artifacts(),
        ),
        "TaskStatusEvent": TaskStatusEvent(
            event="task-status",
            task_id=TASK_ID,
            cursor=1,
            timestamp=NOW,
            current_data_revision=1,
            status=TaskStatus.RUNNING,
            allowed_actions=["pause", "stop"],
            can_export=False,
        ),
        "StepStatusEvent": StepStatusEvent(
            event="step-status",
            task_id=TASK_ID,
            cursor=2,
            timestamp=NOW,
            current_data_revision=1,
            step_id=STEP_ID,
            tool_name=ToolName.NMAP,
            status=TaskStatus.PAUSED,
            allowed_actions=["resume", "stop"],
        ),
        "NewFindingEvent": NewFindingEvent(
            event="new-finding",
            task_id=TASK_ID,
            cursor=3,
            timestamp=NOW,
            current_data_revision=2,
            finding=finding,
        ),
        "ChartsUpdatedEvent": ChartsUpdatedEvent(
            event="charts-updated",
            task_id=TASK_ID,
            cursor=4,
            timestamp=NOW,
            current_data_revision=2,
            scope_type="task",
            scope_id=TASK_ID,
            chart_urls=_task_chart_urls(theme="light", file_version=2),
            cache_version=2,
            artifact_input_revision=2,
            chart_artifacts=_chart_artifacts(
                theme="light",
                input_revision=2,
                publication_cursor=2,
                file_version=2,
            ),
        ),
        "ChartObservationViewModel": _chart_observation(),
        "DashboardViewModel": _dashboard_view_model(),
        "ProjectListViewModel": ProjectListViewModel(projects=[_project_summary()]),
        "ProjectDetailViewModel": _project_detail_view_model(),
        "TaskDetailViewModel": _task_detail_view_model(),
        "TemplateListViewModel": TemplateListViewModel(
            presets=[template],
            custom_templates=[template],
            available_tools=list(ToolName),
        ),
        "TaskControlsViewModel": TaskControlsViewModel(
            task=task,
            steps=steps,
            allowed_actions=["pause", "stop"],
            can_export=True,
        ),
        "FindingsTableViewModel": FindingsTableViewModel(
            task_id=TASK_ID,
            findings_page=page,
            filters=FindingFilterParams(tool=ToolName.NMAP, q="443"),
        ),
        "ChartsPanelViewModel": _charts_panel_view_model(),
    }


@pytest.mark.parametrize(
    ("model_type", "expected_fields"),
    EXPECTED_FIELDS,
    ids=[model.__name__ for model, _ in EXPECTED_FIELDS],
)
def test_exact_dto_fields(model_type: type[BaseModel], expected_fields: set[str]) -> None:
    assert set(model_type.model_fields) == expected_fields


@pytest.mark.parametrize("dto", _dto_samples().values(), ids=_dto_samples().keys())
def test_json_round_trip_for_every_dto_and_view_model(dto: BaseModel) -> None:
    restored = type(dto).model_validate_json(dto.model_dump_json())
    assert restored == dto
    assert restored.model_dump(mode="json") == dto.model_dump(mode="json")


def test_chart_name_is_only_canonical_enum_reexport() -> None:
    assert ChartName is CanonicalChartName


def test_tool_config_defaults_are_complete_and_independent() -> None:
    first = ToolConfigItem()
    second = ToolConfigItem()
    assert first.model_dump() == _tool_defaults()
    first.headers["Authorization"] = "Bearer local"
    first.severity_filters.clear()
    first.nuclei_templates.append("local/marker.yaml")
    assert second.headers == {}
    assert second.severity_filters == list(Severity)
    assert second.nuclei_templates == []


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("threads", 0),
        ("threads", 201),
        ("rate_limit", 0),
        ("rate_limit", 10001),
        ("nmap_top_ports", 0),
        ("nmap_top_ports", 65536),
    ],
)
def test_tool_config_rejects_out_of_range_values(field: str, invalid: int) -> None:
    with pytest.raises(ValidationError):
        ToolConfigItem.model_validate(_tool_defaults(**{field: invalid}))


@pytest.mark.parametrize(
    ("field", "valid"),
    [
        ("threads", 1),
        ("threads", 200),
        ("rate_limit", 1),
        ("rate_limit", 10000),
        ("nmap_top_ports", 1),
        ("nmap_top_ports", 65535),
    ],
)
def test_tool_config_accepts_range_boundaries(field: str, valid: int) -> None:
    assert getattr(ToolConfigItem.model_validate(_tool_defaults(**{field: valid})), field) == valid


@pytest.mark.parametrize("scan_type", ["T1", "sV"])
def test_tool_config_rejects_unsupported_nmap_literal_values(scan_type: str) -> None:
    field = "nmap_timing" if scan_type == "T1" else "nmap_scan_type"
    with pytest.raises(ValidationError):
        ToolConfigItem.model_validate(_tool_defaults(**{field: scan_type}))


@pytest.mark.parametrize("timing", ["T2", "T3", "T4"])
def test_tool_config_accepts_all_nmap_timing_values(timing: str) -> None:
    config = ToolConfigItem.model_validate(_tool_defaults(nmap_timing=timing))
    assert config.nmap_timing == timing


@pytest.mark.parametrize("scan_type", ["sS", "sT", "O"])
def test_tool_config_accepts_all_nmap_scan_types(scan_type: str) -> None:
    config = ToolConfigItem.model_validate(_tool_defaults(nmap_scan_type=scan_type))
    assert config.nmap_scan_type == scan_type


def test_nmap_top_ports_and_port_range_are_mutually_exclusive() -> None:
    with pytest.raises(ValidationError, match="mutually exclusive"):
        ToolConfigItem.model_validate(_tool_defaults(nmap_top_ports=100, port_range="1-100"))


@pytest.mark.parametrize(
    "selection",
    [{"nmap_top_ports": 100}, {"port_range": "1-100"}, {}],
)
def test_nmap_port_selection_allows_either_option_or_neither(selection: dict[str, Any]) -> None:
    config = ToolConfigItem.model_validate(_tool_defaults(**selection))
    assert config.nmap_top_ports == selection.get("nmap_top_ports")
    assert config.port_range == selection.get("port_range")


def test_all_presets_match_the_complete_approved_matrix() -> None:
    assert set(PRESET_CONFIGS) == {"Quick", "Standard", "Deep"}
    for preset_name, expected_tools in EXPECTED_PRESETS.items():
        actual = PRESET_CONFIGS[preset_name]
        assert isinstance(actual, ToolExecutionConfig)
        assert actual.model_dump() == expected_tools
        assert all(actual.for_tool(tool_name).enabled for tool_name in ToolName)


@pytest.mark.parametrize("preset_name", ["Quick", "Standard", "Deep"])
@pytest.mark.parametrize("tool_name", list(ToolName))
def test_for_tool_returns_the_exact_selected_configuration(
    preset_name: str,
    tool_name: ToolName,
) -> None:
    config = PRESET_CONFIGS[preset_name]
    assert config.for_tool(tool_name) == getattr(config, tool_name.value)


def test_finding_dedup_key_requires_exactly_64_lowercase_hex_characters() -> None:
    valid_key = "0123456789abcdef" * 4
    finding = FindingCreate.model_validate(
        {**_finding_create().model_dump(), "dedup_key": valid_key}
    )
    assert finding.dedup_key == valid_key
    for invalid in ("a" * 63, "a" * 65, "g" * 64, "A" * 64, "a" * 63 + " "):
        with pytest.raises(ValidationError):
            FindingCreate.model_validate({**_finding_create().model_dump(), "dedup_key": invalid})


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_finding_port_rejects_invalid_network_ports(port: int) -> None:
    with pytest.raises(ValidationError):
        FindingCreate.model_validate({**_finding_create().model_dump(), "port": port})


@pytest.mark.parametrize("port", [1, 65535, None])
def test_finding_port_accepts_network_boundaries_and_none(port: int | None) -> None:
    finding = FindingCreate.model_validate({**_finding_create().model_dump(), "port": port})
    assert finding.port == port


@pytest.mark.parametrize(
    ("field", "invalid"),
    [("total", -1), ("page", 0), ("page_size", 0), ("page_size", 201), ("pages", -1)],
)
def test_paginated_findings_enforces_pagination_bounds(field: str, invalid: int) -> None:
    with pytest.raises(ValidationError):
        PaginatedFindings.model_validate({**_findings_page().model_dump(), field: invalid})


def test_paginated_findings_allows_empty_result_at_first_page() -> None:
    page = PaginatedFindings(items=[], total=0, page=1, page_size=200, pages=0)
    assert page.items == []
    assert page.pages == 0


@pytest.mark.parametrize(
    ("field", "invalid"),
    [("page", 0), ("page_size", 0), ("page_size", 201)],
)
def test_finding_filters_enforce_pagination_bounds(field: str, invalid: int) -> None:
    with pytest.raises(ValidationError):
        FindingFilterParams.model_validate({field: invalid})


def test_finding_filter_defaults_and_boundary_page_size() -> None:
    filters = FindingFilterParams()
    assert (filters.tool, filters.severity, filters.q) == (None, None, None)
    assert (filters.page, filters.page_size) == (1, 50)
    assert FindingFilterParams(page_size=200).page_size == 200


def test_update_dtos_default_every_mutable_field_to_unset_none() -> None:
    assert ProjectUpdate().model_dump() == {
        "name": None,
        "description": None,
        "targets": None,
        "authorized_confirmed": None,
    }
    assert TemplateUpdate().model_dump() == {"name": None, "tool_configs": None}


def test_task_create_defaults_match_the_domain_contract() -> None:
    task = TaskCreate(name="Defaults", targets=["192.0.2.10"])
    assert task.template_id is None
    assert task.execution_mode is ExecutionMode.SEQUENTIAL
    assert task.chain_discovered_assets is True
    assert task.tool_overrides is None


@pytest.mark.parametrize("field", ["total_findings", "unique_findings"])
def test_analytics_counts_reject_negative_values(field: str) -> None:
    with pytest.raises(ValidationError):
        AnalyticsSummary.model_validate({**_analytics_summary().model_dump(), field: -1})
    with pytest.raises(ValidationError, match=field):
        DashboardAnalyticsSummary.model_validate(
            {**_analytics_summary().model_dump(exclude={"scope_id", "scope_type"}), field: -1}
        )


def test_analytics_scope_ids_are_required_only_for_tasks_and_projects() -> None:
    analytics = _analytics_summary()
    scoped_fields = analytics.model_dump(exclude={"scope_id"})
    for scope_type in ("task", "project"):
        with pytest.raises(ValidationError, match="scope_id"):
            AnalyticsSummary.model_validate({**scoped_fields, "scope_type": scope_type})

    dashboard_fields = analytics.model_dump(exclude={"scope_id", "scope_type"})
    dashboard = DashboardAnalyticsSummary.model_validate(dashboard_fields)
    assert dashboard.model_dump(mode="json") == {"scope_type": "global", **dashboard_fields}
    with pytest.raises(ValidationError, match="scope_id"):
        DashboardAnalyticsSummary.model_validate({**dashboard_fields, "scope_id": TASK_ID})
    with pytest.raises(ValidationError, match="scope_type"):
        DashboardAnalyticsSummary.model_validate({**dashboard_fields, "scope_type": "task"})


@pytest.mark.parametrize(
    ("event_type", "sample"),
    [
        (event_type, _dto_samples()[event_type.__name__])
        for event_type in (
            TaskStatusEvent,
            StepStatusEvent,
            NewFindingEvent,
            ChartsUpdatedEvent,
        )
    ],
)
def test_sse_event_literal_is_fixed_and_timestamp_is_explicit(
    event_type: type[BaseModel],
    sample: BaseModel,
) -> None:
    expected_event = {
        TaskStatusEvent: "task-status",
        StepStatusEvent: "step-status",
        NewFindingEvent: "new-finding",
        ChartsUpdatedEvent: "charts-updated",
    }[event_type]
    assert sample.model_dump()["event"] == expected_event
    assert sample.model_dump()["timestamp"].tzinfo is not None
    with pytest.raises(ValidationError):
        event_type.model_validate({**sample.model_dump(), "event": "invalid-event"})
    payload = sample.model_dump()
    del payload["timestamp"]
    with pytest.raises(ValidationError, match="timestamp"):
        event_type.model_validate(payload)


@pytest.mark.parametrize(
    ("model_type", "field"),
    [
        (ChartArtifactMetadata, "input_revision"),
        (ChartArtifactMetadata, "publication_cursor"),
        (ChartArtifactMetadata, "file_version"),
        (TaskSnapshotEvent, "snapshot_cursor"),
        (TaskSnapshotEvent, "current_data_revision"),
        (TaskSnapshotEvent, "artifact_input_revision"),
        (TaskSnapshotEvent, "chart_artifacts"),
        (TaskSnapshotEvent, "allowed_actions"),
        (TaskSnapshotEvent, "can_export"),
        (TaskStatusEvent, "cursor"),
        (TaskStatusEvent, "current_data_revision"),
        (TaskStatusEvent, "can_export"),
        (StepStatusEvent, "cursor"),
        (StepStatusEvent, "current_data_revision"),
        (NewFindingEvent, "cursor"),
        (NewFindingEvent, "current_data_revision"),
        (ChartsUpdatedEvent, "cursor"),
        (ChartsUpdatedEvent, "current_data_revision"),
        (ChartsUpdatedEvent, "artifact_input_revision"),
        (ChartsUpdatedEvent, "chart_artifacts"),
    ],
)
def test_strict_live_event_fields_are_required(
    model_type: type[BaseModel],
    field: str,
) -> None:
    payload = _dto_samples()[model_type.__name__].model_dump()
    del payload[field]
    with pytest.raises(ValidationError, match=field):
        model_type.model_validate(payload)


def test_strict_live_event_numeric_and_boolean_fields_are_strict() -> None:
    payload = _dto_samples()["TaskStatusEvent"].model_dump()
    for field, invalid in (
        ("cursor", True),
        ("cursor", "1"),
        ("current_data_revision", False),
        ("current_data_revision", 1.5),
        ("can_export", 1),
        ("can_export", "true"),
    ):
        with pytest.raises(ValidationError, match=field):
            TaskStatusEvent.model_validate({**payload, field: invalid})


def test_scope_and_theme_literals_are_enforced() -> None:
    with pytest.raises(ValidationError):
        AnalyticsSummary.model_validate(
            {**_analytics_summary().model_dump(), "scope_type": "global"}
        )
    with pytest.raises(ValidationError):
        ChartsPanelViewModel(
            scope_type="task",
            scope_id=TASK_ID,
            theme="blue",
            chart_urls=CHART_URLS,
            cache_version=1,
            current_data_revision=1,
            artifact_input_revision=None,
        )


@pytest.mark.parametrize(
    "model_type",
    [DashboardViewModel, ProjectDetailViewModel],
    ids=["dashboard", "project_detail"],
)
@pytest.mark.parametrize(
    "field",
    ["chart_urls", "current_data_revision", "artifact_input_revision"],
)
def test_summary_view_models_require_chart_fields(
    model_type: type[DashboardViewModel] | type[ProjectDetailViewModel],
    field: str,
) -> None:
    payload = _view_model_sample(model_type).model_dump()
    del payload[field]
    with pytest.raises(ValidationError, match=field):
        model_type.model_validate(payload)


@pytest.mark.parametrize(
    "model_type",
    [DashboardViewModel, ProjectDetailViewModel],
    ids=["dashboard", "project_detail"],
)
@pytest.mark.parametrize("field", ["current_data_revision", "artifact_input_revision"])
def test_summary_view_models_reject_negative_chart_revisions(
    model_type: type[DashboardViewModel] | type[ProjectDetailViewModel],
    field: str,
) -> None:
    payload = _view_model_sample(model_type).model_dump()
    payload[field] = -1
    with pytest.raises(ValidationError, match=field):
        model_type.model_validate(payload)


@pytest.mark.parametrize(
    "model_type",
    [DashboardViewModel, ProjectDetailViewModel],
    ids=["dashboard", "project_detail"],
)
def test_summary_view_models_accept_zero_revisions_and_null_artifact_revision(
    model_type: type[DashboardViewModel] | type[ProjectDetailViewModel],
) -> None:
    payload = _view_model_sample(model_type).model_dump()
    payload["current_data_revision"] = 0
    payload["artifact_input_revision"] = None
    absent_artifact = model_type.model_validate(payload)
    assert absent_artifact.current_data_revision == 0
    assert absent_artifact.artifact_input_revision is None

    payload["artifact_input_revision"] = 0
    current_artifact = model_type.model_validate(payload)
    assert current_artifact.artifact_input_revision == 0


def test_dashboard_view_model_requires_findings_page_not_recent_findings() -> None:
    payload = _dashboard_view_model().model_dump()
    del payload["findings_page"]
    payload["recent_findings"] = []
    with pytest.raises(ValidationError, match="findings_page"):
        DashboardViewModel.model_validate(payload)


@pytest.mark.parametrize("scope_type", ["task", "project"])
def test_dashboard_view_model_rejects_scoped_analytics(scope_type: str) -> None:
    payload = _dashboard_view_model().model_dump()
    scoped_analytics = {
        **_dashboard_analytics_summary().model_dump(),
        "scope_type": scope_type,
        "scope_id": TASK_ID,
    }
    with pytest.raises(ValidationError, match="analytics"):
        DashboardViewModel.model_validate({**payload, "analytics": scoped_analytics})


def test_dashboard_view_model_rejects_global_analytics_with_scope_id() -> None:
    payload = _dashboard_view_model().model_dump()
    with pytest.raises(ValidationError, match="scope_id"):
        DashboardViewModel.model_validate(
            {
                **payload,
                "analytics": {
                    **_dashboard_analytics_summary().model_dump(),
                    "scope_id": TASK_ID,
                },
            }
        )


def test_project_detail_view_model_requires_authoritative_can_export() -> None:
    payload = _project_detail_view_model().model_dump()
    del payload["can_export"]
    with pytest.raises(ValidationError, match="can_export"):
        ProjectDetailViewModel.model_validate(payload)

    payload["can_export"] = True
    assert ProjectDetailViewModel.model_validate(payload).can_export is True


@pytest.mark.parametrize(
    "analytics",
    [
        _analytics_summary().model_dump(),
        {**_project_analytics_summary().model_dump(), "scope_id": TASK_ID},
    ],
    ids=["task_scope", "other_project"],
)
def test_project_detail_view_model_requires_matching_project_analytics_scope(
    analytics: dict[str, Any],
) -> None:
    payload = _project_detail_view_model().model_dump()
    with pytest.raises(ValidationError, match="project scope"):
        ProjectDetailViewModel.model_validate({**payload, "analytics": analytics})


def test_project_detail_view_model_rejects_global_analytics() -> None:
    payload = _project_detail_view_model().model_dump()
    with pytest.raises(ValidationError, match="analytics"):
        ProjectDetailViewModel.model_validate(
            {**payload, "analytics": _dashboard_analytics_summary().model_dump()}
        )


def test_task_detail_view_model_inherits_chart_observation_contract() -> None:
    assert issubclass(TaskDetailViewModel, ChartObservationViewModel)
    payload = _task_detail_view_model().model_dump()
    payload["current_data_revision"] = 0
    payload["artifact_input_revision"] = None
    observed = TaskDetailViewModel.model_validate(payload)
    assert observed.current_data_revision == 0
    assert observed.artifact_input_revision is None

    payload["artifact_input_revision"] = 0
    assert TaskDetailViewModel.model_validate(payload).artifact_input_revision == 0


@pytest.mark.parametrize(
    "field", ["chart_urls", "current_data_revision", "artifact_input_revision"]
)
def test_task_detail_view_model_requires_chart_fields(field: str) -> None:
    payload = _task_detail_view_model().model_dump()
    del payload[field]
    with pytest.raises(ValidationError, match=field):
        TaskDetailViewModel.model_validate(payload)


@pytest.mark.parametrize("field", ["current_data_revision", "artifact_input_revision"])
def test_task_detail_view_model_rejects_negative_chart_revisions(field: str) -> None:
    payload = _task_detail_view_model().model_dump()
    payload[field] = -1
    with pytest.raises(ValidationError, match=field):
        TaskDetailViewModel.model_validate(payload)


def test_task_detail_view_model_requires_authoritative_can_export() -> None:
    payload = _task_detail_view_model().model_dump()
    del payload["can_export"]
    with pytest.raises(ValidationError, match="can_export"):
        TaskDetailViewModel.model_validate(payload)

    payload["can_export"] = False
    assert TaskDetailViewModel.model_validate(payload).can_export is False


@pytest.mark.parametrize(
    "analytics",
    [
        _project_analytics_summary().model_dump(),
        {**_project_analytics_summary().model_dump(), "scope_id": TASK_ID},
        {**_analytics_summary().model_dump(), "scope_id": PROJECT_ID},
    ],
    ids=["project_scope", "project_scope_matching_task_id", "other_task"],
)
def test_task_detail_view_model_requires_matching_task_analytics_scope(
    analytics: dict[str, Any],
) -> None:
    payload = _task_detail_view_model().model_dump()
    with pytest.raises(ValidationError, match="task scope"):
        TaskDetailViewModel.model_validate({**payload, "analytics": analytics})


def test_task_detail_view_model_rejects_global_analytics() -> None:
    payload = _task_detail_view_model().model_dump()
    with pytest.raises(ValidationError, match="analytics"):
        TaskDetailViewModel.model_validate(
            {**payload, "analytics": _dashboard_analytics_summary().model_dump()}
        )


def test_task_controls_view_model_requires_authoritative_can_export() -> None:
    payload: dict[str, Any] = {
        "task": _task_read(),
        "steps": [_step_read()],
        "allowed_actions": [],
    }
    with pytest.raises(ValidationError, match="can_export"):
        TaskControlsViewModel.model_validate(payload)

    for can_export in (False, True):
        view_model = TaskControlsViewModel.model_validate({**payload, "can_export": can_export})
        assert view_model.can_export is can_export


def test_charts_panel_view_model_inherits_chart_observation_contract() -> None:
    assert issubclass(ChartsPanelViewModel, ChartObservationViewModel)
    payload = _charts_panel_view_model().model_dump()
    payload["current_data_revision"] = 0
    payload["artifact_input_revision"] = None
    observed = ChartsPanelViewModel.model_validate(payload)
    assert observed.current_data_revision == 0
    assert observed.artifact_input_revision is None

    payload["artifact_input_revision"] = 0
    assert ChartsPanelViewModel.model_validate(payload).artifact_input_revision == 0


@pytest.mark.parametrize(
    "field", ["chart_urls", "current_data_revision", "artifact_input_revision"]
)
def test_charts_panel_view_model_requires_chart_fields(field: str) -> None:
    payload = _charts_panel_view_model().model_dump()
    del payload[field]
    with pytest.raises(ValidationError, match=field):
        ChartsPanelViewModel.model_validate(payload)


@pytest.mark.parametrize("field", ["current_data_revision", "artifact_input_revision"])
def test_charts_panel_view_model_rejects_negative_chart_revisions(field: str) -> None:
    payload = _charts_panel_view_model().model_dump()
    payload[field] = -1
    with pytest.raises(ValidationError, match=field):
        ChartsPanelViewModel.model_validate(payload)


def test_phase3_frontend_ui_files_are_present() -> None:
    root = Path(__file__).resolve().parents[2]
    for directory in (root / "app" / "templates", root / "app" / "static"):
        assert directory.is_dir()
        assert any(path.is_file() for path in directory.rglob("*"))
