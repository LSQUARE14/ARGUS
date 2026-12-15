"""Typed tests-only target contracts until the Phase 2 reporting handoff ships.

These fixtures do not claim that the pending route/view-model integration exists.
Keep operational simulation entirely outside app runtime.
"""

from datetime import UTC, datetime, timedelta
from typing import Literal, TypedDict, overload
from uuid import UUID

from pydantic import BaseModel, Field

from app.models.enums import ChartName, ExecutionMode, FindingType, Severity, TaskStatus, ToolName
from app.schemas.analytics import AnalyticsSummary, DashboardAnalyticsSummary
from app.schemas.finding import FindingRead, PaginatedFindings
from app.schemas.project import ProjectSummary
from app.schemas.scanner import PRESET_CONFIGS, ToolConfigItem
from app.schemas.task import StepRead, TaskRead, TaskSummary
from app.schemas.template import TemplateRead
from app.schemas.ui import (
    ChartsPanelViewModel,
    ProjectDetailViewModel,
    ProjectListViewModel,
    TaskControlsViewModel,
    TaskDetailViewModel,
    TemplateListViewModel,
)

STAMP = datetime(2026, 12, 14, 9, 30, tzinfo=UTC)
PROJECT_A = UUID(int=101)
PROJECT_B = UUID(int=102)
PROJECT_EMPTY = UUID(int=103)
TASK_A = UUID(int=201)
TASK_SIBLING = UUID(int=202)
TASK_B = UUID(int=203)
EXTRA_FINDINGS_COUNT = 50
EXTRA_FINDING_START = 1001
MARKUP_FINDING_ID = EXTRA_FINDING_START + EXTRA_FINDINGS_COUNT - 1
MARKUP_FINDING_TITLE = '<img src=x onerror="window.liveAttack=true"> Markup finding'
LONG_STEP_ERROR = "E" * 500
LONG_PORT_RANGE = ",".join(str(port) for port in range(1, 101))


class TargetDashboard(BaseModel):
    """Approved UUID-free global context; old DashboardViewModel is scoped."""

    project_count: int
    active_task_count: int
    total_findings_count: int
    active_tasks: list[TaskRead]
    analytics: DashboardAnalyticsSummary
    findings_page: PaginatedFindings
    chart_urls: dict[ChartName, str]
    current_data_revision: int = Field(ge=0)
    artifact_input_revision: int | None = Field(ge=0)


class TargetProjectDetail(ProjectDetailViewModel):
    """Existing shipped fields plus approved pending Phase 2 fields."""

    can_export: bool
    current_data_revision: int = Field(ge=0)
    artifact_input_revision: int | None = Field(ge=0)


class TargetTaskDetail(TaskDetailViewModel):
    """Task target contract; no production adapter or runtime fixture."""

    can_export: bool
    current_data_revision: int = Field(ge=0)
    artifact_input_revision: int | None = Field(ge=0)


class TargetTaskControls(TaskControlsViewModel):
    can_export: bool


class TargetChartsPanel(ChartsPanelViewModel):
    current_data_revision: int = Field(ge=0)
    artifact_input_revision: int | None = Field(ge=0)


def project(identity: UUID, name: str, findings: int, tasks: int) -> ProjectSummary:
    return ProjectSummary(
        id=identity,
        name=name,
        description=f"Stored reports for {name}.",
        targets=[f"{name.lower().replace(' ', '-')}.invalid"],
        authorized_confirmed=True,
        created_at=STAMP,
        updated_at=STAMP,
        task_count=tasks,
        findings_count=findings,
    )


def task(
    identity: UUID,
    project_id: UUID,
    name: str,
    count: int,
    status: TaskStatus = TaskStatus.COMPLETED,
) -> TaskRead:
    return TaskRead(
        id=identity,
        project_id=project_id,
        template_id=None,
        name=name,
        targets=[f"task-{identity.int}.invalid"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        chain_discovered_assets=False,
        resolved_config=PRESET_CONFIGS["Quick"],
        status=status,
        started_at=STAMP,
        paused_at=None,
        completed_at=STAMP
        if status in {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.STOPPED}
        else None,
        error_message=None,
        created_at=STAMP,
        updated_at=STAMP,
        findings_count=count,
    )


def finding(identity: int, task_id: UUID, project_id: UUID) -> FindingRead:
    return FindingRead(
        id=UUID(int=identity),
        task_id=task_id,
        project_id=project_id,
        step_id=UUID(int=task_id.int * 10 + 2),
        tool_name=ToolName.NMAP,
        finding_type=FindingType.PORT,
        target=f"host-{identity}.invalid",
        title=f"Finding {identity}",
        severity=Severity.HIGH,
        port=443,
        protocol="tcp",
        raw_line="fixture",
        dedup_key=f"{identity:064x}",
        discovered_at=STAMP - timedelta(minutes=identity - 401),
    )


def all_findings() -> list[FindingRead]:
    return [
        finding(401, TASK_A, PROJECT_A),
        finding(402, TASK_A, PROJECT_A),
        finding(403, TASK_SIBLING, PROJECT_A),
        finding(404, TASK_B, PROJECT_B),
        finding(405, TASK_B, PROJECT_B),
    ]


_EXTRA_TOOLS = (ToolName.DIRSEARCH, ToolName.NUCLEI, ToolName.SUBFINDER, ToolName.NMAP)
_EXTRA_SEVERITIES = (
    Severity.MEDIUM,
    Severity.CRITICAL,
    Severity.LOW,
    Severity.HIGH,
    Severity.INFO,
)
_EXTRA_FINDING_TYPES = {
    ToolName.DIRSEARCH: FindingType.ENDPOINT,
    ToolName.NUCLEI: FindingType.VULNERABILITY,
    ToolName.SUBFINDER: FindingType.SUBDOMAIN,
    ToolName.NMAP: FindingType.PORT,
}
_EXTRA_STEP_INDEX = {
    ToolName.SUBFINDER: 1,
    ToolName.NMAP: 2,
    ToolName.DIRSEARCH: 3,
    ToolName.NUCLEI: 4,
}


def _extra_finding(index: int) -> FindingRead:
    identity = EXTRA_FINDING_START + index
    tool = _EXTRA_TOOLS[index % len(_EXTRA_TOOLS)]
    severity = _EXTRA_SEVERITIES[index % len(_EXTRA_SEVERITIES)]
    finding_type = _EXTRA_FINDING_TYPES[tool]
    is_markup = identity == MARKUP_FINDING_ID
    title = MARKUP_FINDING_TITLE if is_markup else f"Seed finding {identity}"
    target = f"markup-{identity}.invalid" if is_markup else f"seed-{identity}.invalid"
    port = 8000 + index if tool is ToolName.NMAP else None
    url = (
        f"https://seed-{identity}.invalid/path-{identity}"
        if tool in {ToolName.DIRSEARCH, ToolName.NUCLEI}
        else None
    )
    return FindingRead(
        id=UUID(int=identity),
        task_id=TASK_A,
        project_id=PROJECT_A,
        step_id=UUID(int=TASK_A.int * 10 + _EXTRA_STEP_INDEX[tool]),
        tool_name=tool,
        finding_type=finding_type,
        target=target,
        title=title,
        severity=severity,
        port=port,
        protocol="tcp" if port is not None else None,
        url=url,
        status_code=None,
        details={},
        raw_line="stored fixture",
        dedup_key=f"{identity:064x}",
        discovered_at=STAMP - timedelta(hours=1, minutes=index),
    )


def extra_findings() -> list[FindingRead]:
    """Deterministic stored rows that add real paging, filters and markup coverage."""
    return [_extra_finding(index) for index in range(EXTRA_FINDINGS_COUNT)]


def seeded_findings() -> list[FindingRead]:
    """All rows persisted by the isolated real-app fixture seed."""
    return [*all_findings(), *extra_findings()]


class _AnalyticsCounts(TypedDict):
    total_findings: int
    unique_findings: int
    counts_by_severity: dict[Severity, int]
    counts_by_tool: dict[ToolName, int]
    counts_by_type: dict[FindingType, int]
    port_distribution: list[dict[str, object]]
    timeline_buckets: list[dict[str, object]]


@overload
def analytics(
    scope: Literal["global"], identity: None, count: int
) -> DashboardAnalyticsSummary: ...


@overload
def analytics(
    scope: Literal["project", "task"], identity: UUID, count: int
) -> AnalyticsSummary: ...


def analytics(
    scope: Literal["global", "project", "task"], identity: UUID | None, count: int
) -> AnalyticsSummary | DashboardAnalyticsSummary:
    common: _AnalyticsCounts = {
        "total_findings": count,
        "unique_findings": count,
        "counts_by_severity": {Severity.HIGH: count},
        "counts_by_tool": {ToolName.NMAP: count},
        "counts_by_type": {FindingType.PORT: count},
        "port_distribution": [],
        "timeline_buckets": [],
    }
    if scope == "global":
        return DashboardAnalyticsSummary(**common)
    assert identity is not None
    return AnalyticsSummary(scope_type=scope, scope_id=identity, **common)


def dashboard(empty: bool = False, page: int = 1) -> TargetDashboard:
    rows = [] if empty else all_findings()
    return TargetDashboard(
        project_count=0 if empty else 2,
        active_task_count=0 if empty else 1,
        total_findings_count=len(rows),
        active_tasks=[]
        if empty
        else [task(TASK_SIBLING, PROJECT_A, "Sibling A", 1, TaskStatus.RUNNING)],
        analytics=analytics("global", None, len(rows)),
        findings_page=PaginatedFindings(
            items=rows[(page - 1) * 2 : page * 2],
            total=len(rows),
            page=page,
            page_size=2,
            pages=0 if empty else 3,
        ),
        chart_urls={},
        current_data_revision=len(rows),
        artifact_input_revision=None,
    )


def projects(empty: bool = False) -> ProjectListViewModel:
    return ProjectListViewModel(
        projects=[]
        if empty
        else [project(PROJECT_A, "Project Alpha", 3, 2), project(PROJECT_B, "Project Beta", 2, 1)]
    )


def project_detail(identity: UUID = PROJECT_A, empty: bool = False) -> TargetProjectDetail:
    is_a = identity == PROJECT_A
    count = 0 if empty else (3 if is_a else 2)
    tasks: list[TaskSummary] = (
        []
        if empty
        else (
            [
                task(TASK_A, PROJECT_A, "Task A", 2),
                task(TASK_SIBLING, PROJECT_A, "Sibling A", 1, TaskStatus.RUNNING),
            ]
            if is_a
            else [task(TASK_B, PROJECT_B, "Task B", 2)]
        )
    )
    return TargetProjectDetail(
        project=project(
            identity,
            "Empty project"
            if identity == PROJECT_EMPTY
            else ("Project Alpha" if is_a else "Project Beta"),
            count,
            len(tasks),
        ),
        tasks=tasks,
        templates=[],
        analytics=analytics("project", identity, count),
        chart_urls={},
        can_export=empty or not is_a,
        current_data_revision=count,
        artifact_input_revision=None,
    )


def task_detail(
    identity: UUID = TASK_A,
    empty: bool = False,
    status: TaskStatus | None = None,
    long_step_error: bool = False,
) -> TargetTaskDetail:
    owner = PROJECT_B if identity == TASK_B else PROJECT_A
    actual_status = status or (
        TaskStatus.RUNNING if identity == TASK_SIBLING else TaskStatus.COMPLETED
    )
    rows = [] if empty else [row for row in all_findings() if row.task_id == identity]
    name = {TASK_A: "Task A", TASK_SIBLING: "Sibling A", TASK_B: "Task B"}[identity]
    steps = [
        StepRead(
            id=UUID(int=identity.int * 10 + index),
            task_id=identity,
            tool_name=tool,
            step_order=index,
            input_targets=[f"task-{identity.int}.invalid"],
            status=actual_status,
            pid=None,
            pgid=None,
            checkpoint_data={},
            started_at=STAMP,
            finished_at=STAMP if actual_status == TaskStatus.COMPLETED else None,
            exit_code=0 if actual_status == TaskStatus.COMPLETED else None,
            error_message=LONG_STEP_ERROR if long_step_error and index == 1 else None,
            allowed_actions=["pause", "stop"],
        )
        for index, tool in enumerate(ToolName, start=1)
    ]
    return TargetTaskDetail(
        task=task(identity, owner, name, len(rows), actual_status),
        steps=list(reversed(steps)),
        findings_page=PaginatedFindings(
            items=rows, total=len(rows), page=1, page_size=50, pages=1 if rows else 0
        ),
        analytics=analytics("task", identity, len(rows)),
        chart_urls={},
        allowed_actions=["pause", "stop", "resume", "restart"],
        can_export=actual_status in {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.STOPPED},
        current_data_revision=len(rows),
        artifact_input_revision=None,
    )


def templates(empty: bool = False, long_ports: bool = False) -> TemplateListViewModel:
    presets = [
        TemplateRead(
            id=UUID(int=500 + index),
            name=name,
            is_preset=True,
            tool_configs=config.model_copy(deep=True),
            created_at=STAMP,
            updated_at=STAMP,
        )
        for index, (name, config) in enumerate(PRESET_CONFIGS.items())
    ]
    custom = TemplateRead(
        id=UUID(int=600),
        name="Custom perimeter",
        is_preset=False,
        tool_configs=PRESET_CONFIGS["Quick"].model_copy(deep=True),
        created_at=STAMP,
        updated_at=STAMP,
    )
    custom.tool_configs.dirsearch.enabled = False
    custom.tool_configs.nuclei.threads = 17
    if long_ports:
        custom.tool_configs.nmap = ToolConfigItem.model_validate(
            {
                **custom.tool_configs.nmap.model_dump(),
                "nmap_top_ports": None,
                "port_range": LONG_PORT_RANGE,
            }
        )
    return TemplateListViewModel(
        presets=[] if empty else presets,
        custom_templates=[] if empty else [custom],
        available_tools=[] if empty else list(ToolName),
    )
