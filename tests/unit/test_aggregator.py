"""Read-side analytics over findings in the disposable PostgreSQL database."""

from datetime import UTC, datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import event
from sqlalchemy.engine import Connection, ExecutionContext
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.analytics.aggregator import AnalyticsService
from app.models import Finding, Project, ScanTask, TaskStep
from app.models.enums import ExecutionMode, FindingType, Severity, ToolName
from app.schemas.finding import FindingRead

NOW = datetime(2026, 12, 14, 12, tzinfo=UTC)
EARLIER = datetime(2026, 12, 13, 3, tzinfo=timezone(timedelta(hours=7)))
CURRENT_DAY = "2026-12-14T00:00:00+00:00"
EARLIER_DAY = "2026-12-12T00:00:00+00:00"
TARGET = "example.test"


async def _project(session: AsyncSession, name: str) -> Project:
    project = Project(name=name, targets=[TARGET], authorized_confirmed=True)
    session.add(project)
    await session.flush()
    return project


async def _task(session: AsyncSession, project: Project, name: str) -> ScanTask:
    task = ScanTask(
        project_id=project.id,
        name=name,
        targets=[TARGET],
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config={},
    )
    session.add(task)
    await session.flush()
    return task


async def _step(session: AsyncSession, task: ScanTask, tool: ToolName, order: int = 0) -> TaskStep:
    step = TaskStep(task_id=task.id, tool_name=tool, step_order=order, input_targets=[TARGET])
    session.add(step)
    await session.flush()
    return step


def _finding(
    step: TaskStep,
    task: ScanTask,
    finding_type: FindingType,
    key: str,
    *,
    severity: Severity = Severity.INFO,
    port: int | None = None,
    discovered_at: datetime = NOW,
) -> Finding:
    return Finding(
        task_id=task.id,
        project_id=task.project_id,
        step_id=step.id,
        tool_name=step.tool_name,
        finding_type=finding_type,
        dedup_key=key * 64,
        target=TARGET,
        title="Persisted example",
        severity=severity,
        port=port,
        discovered_at=discovered_at,
        raw_line="Example only",
        details={"source": "test"},
    )


async def test_empty_database_and_scopes(db_session: AsyncSession) -> None:
    service = AnalyticsService(db_session)
    task_id, project_id = uuid4(), uuid4()
    summaries = (
        await service.summarize_global(),
        await service.summarize_task(task_id),
        await service.summarize_project(project_id),
    )

    assert [summary.scope_type for summary in summaries] == ["global", "task", "project"]
    assert summaries[1].scope_id == task_id
    assert summaries[2].scope_id == project_id
    assert "scope_id" not in summaries[0].model_dump(mode="json")
    for summary in summaries:
        assert summary.model_dump(exclude={"scope_type", "scope_id"}) == {
            "total_findings": 0,
            "unique_findings": 0,
            "counts_by_severity": {},
            "counts_by_tool": {},
            "counts_by_type": {},
            "port_distribution": [],
            "timeline_buckets": [],
        }


async def test_single_tool_uses_one_scalar_read_and_preserves_session(
    db_session: AsyncSession,
) -> None:
    project = await _project(db_session, "One project")
    task = await _task(db_session, project, "One task")
    step = await _step(db_session, task, ToolName.NMAP)
    db_session.add(_finding(step, task, FindingType.PORT, "a", port=443))
    await db_session.commit()

    pending = Project(name="Unflushed project", targets=[TARGET])
    db_session.add(pending)
    engine = db_session.bind
    assert isinstance(engine, AsyncEngine)
    statements: list[str] = []

    def capture(
        _connection: Connection,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: ExecutionContext | None,
        _executemany: bool,
    ) -> None:
        statements.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", capture)
    try:
        summary = await AnalyticsService(db_session).summarize_task(task.id)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", capture)

    assert summary.model_dump(mode="json") == {
        "scope_type": "task",
        "scope_id": str(task.id),
        "total_findings": 1,
        "unique_findings": 1,
        "counts_by_severity": {"info": 1},
        "counts_by_tool": {"nmap": 1},
        "counts_by_type": {"port": 1},
        "port_distribution": [{"port": 443, "count": 1}],
        "timeline_buckets": [{"bucket": CURRENT_DAY, "count": 1}],
    }
    (statement,) = statements
    projection = statement.split("FROM findings", 1)[0].strip().removeprefix("SELECT ")
    assert set(projection.split(", ")) == {
        "findings.project_id",
        "findings.dedup_key",
        "findings.severity",
        "findings.tool_name",
        "findings.finding_type",
        "findings.port",
        "findings.discovered_at",
    }
    assert pending in db_session.new
    assert db_session.in_transaction()


async def test_mixed_task_project_and_global_analytics(db_session: AsyncSession) -> None:
    project = await _project(db_session, "Primary project")
    other_project = await _project(db_session, "Other project")
    first = await _task(db_session, project, "Initial observations")
    second = await _task(db_session, project, "Repeated observations")
    other = await _task(db_session, other_project, "Isolated observations")
    first_nmap = await _step(db_session, first, ToolName.NMAP)
    first_nuclei = await _step(db_session, first, ToolName.NUCLEI, order=1)
    second_nmap = await _step(db_session, second, ToolName.NMAP)
    other_nmap = await _step(db_session, other, ToolName.NMAP)
    other_subfinder = await _step(db_session, other, ToolName.SUBFINDER, order=1)

    project_findings = [
        _finding(first_nmap, first, FindingType.PORT, "a", port=443),
        _finding(
            first_nuclei, first, FindingType.VULNERABILITY, "b", severity=Severity.HIGH, port=8443
        ),
        _finding(second_nmap, second, FindingType.PORT, "a", port=443, discovered_at=EARLIER),
        _finding(second_nmap, second, FindingType.PORT, "c", severity=Severity.LOW, port=22),
    ]
    db_session.add_all(
        [
            *project_findings,
            _finding(other_nmap, other, FindingType.PORT, "a", port=443),
            _finding(other_subfinder, other, FindingType.SUBDOMAIN, "d"),
        ]
    )
    await db_session.commit()

    service = AnalyticsService(db_session)
    task_summary = await service.summarize_task(first.id)
    assert task_summary.scope_id == first.id
    assert (task_summary.total_findings, task_summary.unique_findings) == (2, 2)
    assert task_summary.counts_by_tool == {ToolName.NMAP: 1, ToolName.NUCLEI: 1}

    project_summary = await service.summarize_project(project.id)
    assert project_summary.model_dump(mode="json") == {
        "scope_type": "project",
        "scope_id": str(project.id),
        "total_findings": 4,
        "unique_findings": 3,
        "counts_by_severity": {"high": 1, "info": 2, "low": 1},
        "counts_by_tool": {"nmap": 3, "nuclei": 1},
        "counts_by_type": {"port": 3, "vulnerability": 1},
        "port_distribution": [{"port": 22, "count": 1}, {"port": 443, "count": 2}],
        "timeline_buckets": [
            {"bucket": EARLIER_DAY, "count": 1},
            {"bucket": CURRENT_DAY, "count": 3},
        ],
    }
    assert all(type(item["count"]) is int for item in project_summary.port_distribution)
    assert all(type(item["port"]) is int for item in project_summary.port_distribution)
    assert all(type(item["bucket"]) is str for item in project_summary.timeline_buckets)
    assert all(type(item["count"]) is int for item in project_summary.timeline_buckets)

    snapshot = await service.summarize_snapshot(
        "project",
        project.id,
        [FindingRead.model_validate(row) for row in reversed(project_findings)],
    )
    assert snapshot.model_dump_json() == project_summary.model_dump_json()

    other_summary = await service.summarize_project(other_project.id)
    assert (other_summary.total_findings, other_summary.unique_findings) == (2, 2)
    assert other_summary.counts_by_severity == {Severity.INFO: 2}

    dashboard = await service.summarize_global()
    assert dashboard.model_dump(mode="json") == {
        "scope_type": "global",
        "total_findings": 6,
        "unique_findings": 5,
        "counts_by_severity": {"high": 1, "info": 4, "low": 1},
        "counts_by_tool": {"nmap": 4, "nuclei": 1, "subfinder": 1},
        "counts_by_type": {"port": 4, "subdomain": 1, "vulnerability": 1},
        "port_distribution": [{"port": 22, "count": 1}, {"port": 443, "count": 3}],
        "timeline_buckets": [
            {"bucket": EARLIER_DAY, "count": 1},
            {"bucket": CURRENT_DAY, "count": 5},
        ],
    }
