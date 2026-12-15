"""Monotonic finding upsert and complete Phase 1 integration contracts."""

from pathlib import Path
from typing import NamedTuple
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.findings_upsert import upsert_findings
from app.models.enums import ExecutionMode, Severity, ToolName
from app.models.finding import Finding
from app.models.project import Project
from app.models.step import TaskStep
from app.models.task import ScanTask
from app.scanners.dirsearch import DirsearchScanner
from app.scanners.nmap import NmapScanner
from app.scanners.nuclei import NucleiScanner
from app.scanners.registry import ScannerRegistry
from app.scanners.subfinder import SubfinderScanner
from app.schemas.finding import FindingCreate

ROOT = Path(__file__).resolve().parents[2]
NMAP_FIXTURE = ROOT / "tests" / "fixtures" / "tool_outputs" / "nmap.grep"


class ScanIds(NamedTuple):
    project_id: UUID
    task_id: UUID
    first_step_id: UUID
    second_step_id: UUID


async def _new_scan(session: AsyncSession) -> ScanIds:
    project = Project(
        id=uuid4(),
        name="finding-upsert",
        targets=["127.0.0.1"],
        authorized_confirmed=True,
    )
    task = ScanTask(
        id=uuid4(),
        project_id=project.id,
        name="finding-upsert",
        targets=["127.0.0.1"],
        execution_mode=ExecutionMode.SEQUENTIAL,
        resolved_config={},
    )
    first_step = TaskStep(
        id=uuid4(),
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=1,
        input_targets=["127.0.0.1"],
    )
    second_step = TaskStep(
        id=uuid4(),
        task_id=task.id,
        tool_name=ToolName.NMAP,
        step_order=2,
        input_targets=["127.0.0.1"],
    )
    session.add(project)
    await session.flush()
    session.add(task)
    await session.flush()
    session.add_all([first_step, second_step])
    await session.commit()
    return ScanIds(project.id, task.id, first_step.id, second_step.id)


def _nmap_observations(step_id: UUID) -> tuple[FindingCreate, FindingCreate]:
    """Parse the same real captured port from Nmap's verbose and grepable channels."""
    lines = NMAP_FIXTURE.read_text(encoding="utf-8").splitlines()
    verbose_line = next(
        line
        for line in lines
        if line == "Discovered open port 42651/tcp on 127.0.0.1"
    )
    grepable_line = next(
        line for line in lines if line.startswith("Host: 127.0.0.1 ") and "\tPorts:" in line
    )
    scanner = NmapScanner()
    verbose = scanner.parse_line(verbose_line, str(step_id))
    grepable = scanner.parse_line(grepable_line, str(step_id))
    assert len(verbose) == 1
    assert verbose[0].raw_line == verbose_line
    grepable_port = next(item for item in grepable if item.port == 42651)
    assert grepable_port.raw_line == grepable_line
    assert verbose[0].dedup_key == grepable_port.dedup_key
    return verbose[0], grepable_port


async def _only_finding(session: AsyncSession, task_id: UUID) -> Finding:
    statement = (
        select(Finding)
        .where(Finding.task_id == task_id)
        .execution_options(populate_existing=True)
    )
    return (await session.execute(statement)).scalar_one()


@pytest.mark.parametrize("stored_source", ["nmap_verbose", "nmap_grepable"])
async def test_real_nmap_conflicts_are_monotonic_in_both_orders(
    db_session: AsyncSession,
    stored_source: str,
) -> None:
    ids = await _new_scan(db_session)
    stored_verbose, stored_grepable = _nmap_observations(ids.first_step_id)
    incoming_verbose, incoming_grepable = _nmap_observations(ids.second_step_id)
    stored_verbose = stored_verbose.model_copy(update={"severity": Severity.CRITICAL})
    incoming_verbose = incoming_verbose.model_copy(update={"severity": Severity.CRITICAL})
    stored_grepable = stored_grepable.model_copy(update={"severity": Severity.LOW})
    incoming_grepable = incoming_grepable.model_copy(update={"severity": Severity.LOW})
    stored_pair = (stored_verbose, stored_grepable)
    incoming_pair = (incoming_verbose, incoming_grepable)
    source_index = int(stored_source == "nmap_grepable")

    await upsert_findings(
        db_session,
        ids.task_id,
        ids.first_step_id,
        ids.project_id,
        [stored_pair[source_index]],
    )
    original = await _only_finding(db_session, ids.task_id)
    original_id = original.id
    original_discovered_at = original.discovered_at
    await upsert_findings(
        db_session,
        ids.task_id,
        ids.second_step_id,
        ids.project_id,
        [incoming_pair[1 - source_index]],
    )

    finding = await _only_finding(db_session, ids.task_id)
    expected_step = (
        ids.second_step_id if stored_source == "nmap_verbose" else ids.first_step_id
    )
    assert finding.id == original_id
    assert finding.discovered_at == original_discovered_at
    assert finding.title == incoming_grepable.title
    assert finding.raw_line == incoming_grepable.raw_line
    assert finding.details == incoming_grepable.details
    assert finding.details["source"] == "nmap_grepable"
    assert finding.step_id == expected_step
    assert finding.target == "127.0.0.1"
    assert finding.port == 42651
    assert finding.protocol == "tcp"
    assert finding.url is None
    assert finding.status_code is None
    assert finding.severity == Severity.CRITICAL


async def test_less_rich_retry_preserves_nested_stored_values(
    db_session: AsyncSession,
) -> None:
    ids = await _new_scan(db_session)
    _, stored = _nmap_observations(ids.first_step_id)
    incoming, _ = _nmap_observations(ids.second_step_id)
    stored = stored.model_copy(
        update={
            "url": "http://stored.invalid/",
            "status_code": 200,
            "details": {
                **stored.details,
                "nested": {
                    "keep": {"stored": True, "original": 1},
                    "shared": "stored",
                },
            },
        }
    )
    incoming = incoming.model_copy(
        update={
            "port": 44443,
            "protocol": "udp",
            "url": "http://retry.invalid/",
            "status_code": 503,
            "details": {
                "source": "nmap_verbose",
                "nested": {
                    "keep": {"stored": False, "retry": "new"},
                    "shared": "retry",
                    "retry_only": {"added": True},
                },
            },
        }
    )

    await upsert_findings(
        db_session, ids.task_id, ids.first_step_id, ids.project_id, [stored]
    )
    await upsert_findings(
        db_session, ids.task_id, ids.second_step_id, ids.project_id, [incoming]
    )

    finding = await _only_finding(db_session, ids.task_id)
    assert finding.title == stored.title
    assert finding.raw_line == stored.raw_line
    assert finding.step_id == ids.first_step_id
    assert finding.port == 42651
    assert finding.protocol == "tcp"
    assert finding.url == "http://stored.invalid/"
    assert finding.status_code == 200
    assert finding.details == {
        **stored.details,
        "nested": {
            "keep": {"stored": True, "original": 1, "retry": "new"},
            "shared": "stored",
            "retry_only": {"added": True},
        },
    }


async def test_equal_source_rank_and_score_retain_stored_observation(
    db_session: AsyncSession,
) -> None:
    ids = await _new_scan(db_session)
    stored, _ = _nmap_observations(ids.first_step_id)
    incoming, _ = _nmap_observations(ids.second_step_id)
    stored = stored.model_copy(
        update={
            "title": "stored",
            "raw_line": "stored raw",
            "details": {"source": "manual"},
        }
    )
    incoming = incoming.model_copy(update={"title": "a much longer incoming title" * 5})

    await upsert_findings(
        db_session, ids.task_id, ids.first_step_id, ids.project_id, [stored]
    )
    await upsert_findings(
        db_session, ids.task_id, ids.second_step_id, ids.project_id, [incoming]
    )

    finding = await _only_finding(db_session, ids.task_id)
    assert finding.title == "stored"
    assert finding.raw_line == "stored raw"
    assert finding.details == {"source": "manual"}
    assert finding.step_id == ids.first_step_id


async def test_top_level_detail_score_breaks_tie_and_switches_scalars(
    db_session: AsyncSession,
) -> None:
    ids = await _new_scan(db_session)
    stored, _ = _nmap_observations(ids.first_step_id)
    incoming, _ = _nmap_observations(ids.second_step_id)
    stored = stored.model_copy(
        update={
            "title": "stored observation",
            "raw_line": "stored raw",
            "url": "http://stored.invalid/",
            "status_code": 200,
            "details": {
                "source": "nmap_verbose",
                "nested": {f"key_{index}": index for index in range(20)},
            },
        }
    )
    incoming = incoming.model_copy(
        update={
            "title": "richer observation",
            "raw_line": "richer raw",
            "port": 44443,
            "protocol": "udp",
            "url": "https://richer.invalid/",
            "status_code": 201,
            "details": {"source": "nmap_verbose", "first": 1, "second": 2},
        }
    )

    await upsert_findings(
        db_session, ids.task_id, ids.first_step_id, ids.project_id, [stored]
    )
    await upsert_findings(
        db_session, ids.task_id, ids.second_step_id, ids.project_id, [incoming]
    )

    finding = await _only_finding(db_session, ids.task_id)
    assert finding.title == "richer observation"
    assert finding.raw_line == "richer raw"
    assert finding.step_id == ids.second_step_id
    assert finding.port == 44443
    assert finding.protocol == "udp"
    assert finding.url == "https://richer.invalid/"
    assert finding.status_code == 201
    assert finding.details == {
        "source": "nmap_verbose",
        "nested": {f"key_{index}": index for index in range(20)},
        "first": 1,
        "second": 2,
    }


async def test_richer_upsert_strips_empty_values_and_preserves_nonempty_scalars(
    db_session: AsyncSession,
) -> None:
    ids = await _new_scan(db_session)
    stored, _ = _nmap_observations(ids.first_step_id)
    _, incoming = _nmap_observations(ids.second_step_id)
    stored = stored.model_copy(
        update={
            "url": "http://stored.invalid/",
            "status_code": 200,
            "details": {
                "source": "nmap_verbose",
                "nested": {
                    "shared": "stored",
                    "stored": {"keep": True, "drop": []},
                },
                "drop": {},
            },
        }
    )
    incoming = incoming.model_copy(
        update={
            "port": None,
            "protocol": "",
            "url": "",
            "status_code": None,
            "details": {
                "source": "nmap_grepable",
                "nested": {
                    "shared": "incoming",
                    "incoming": {
                        "zero": 0,
                        "false": False,
                        "drop_none": None,
                        "drop_text": "",
                        "drop_object": {},
                        "drop_list": [],
                    },
                },
                "drop_none": None,
                "drop_text": "",
                "drop_object": {},
                "drop_list": [],
            },
        }
    )

    await upsert_findings(
        db_session, ids.task_id, ids.first_step_id, ids.project_id, [stored]
    )
    await upsert_findings(
        db_session, ids.task_id, ids.second_step_id, ids.project_id, [incoming]
    )

    finding = await _only_finding(db_session, ids.task_id)
    assert finding.title == incoming.title
    assert finding.raw_line == incoming.raw_line
    assert finding.step_id == ids.second_step_id
    assert finding.port == 42651
    assert finding.protocol == "tcp"
    assert finding.url == "http://stored.invalid/"
    assert finding.status_code == 200
    assert finding.details == {
        "source": "nmap_grepable",
        "nested": {
            "shared": "incoming",
            "stored": {"keep": True},
            "incoming": {"zero": 0, "false": False},
        },
    }


@pytest.mark.parametrize("reverse", [False, True], ids=["verbose-first", "grepable-first"])
async def test_same_batch_collapse_is_order_independent(
    db_session: AsyncSession,
    reverse: bool,
) -> None:
    ids = await _new_scan(db_session)
    verbose, grepable = _nmap_observations(ids.first_step_id)
    verbose = verbose.model_copy(
        update={
            "severity": Severity.CRITICAL,
            "details": {
                "source": "nmap_verbose",
                "nested": {
                    "verbose_only": 1,
                    "shared": {"keep": "verbose", "replace": "old"},
                },
            },
        }
    )
    grepable = grepable.model_copy(
        update={
            "severity": Severity.LOW,
            "details": {
                **grepable.details,
                "nested": {
                    "grepable_only": 2,
                    "shared": {"add": "grepable", "replace": "new"},
                },
            },
        }
    )
    items = [grepable, verbose] if reverse else [verbose, grepable]

    await upsert_findings(db_session, ids.task_id, ids.first_step_id, ids.project_id, items)

    finding = await _only_finding(db_session, ids.task_id)
    assert finding.title == grepable.title
    assert finding.raw_line == grepable.raw_line
    assert finding.step_id == ids.first_step_id
    assert finding.severity == Severity.CRITICAL
    assert finding.details == {
        **grepable.details,
        "nested": {
            "verbose_only": 1,
            "grepable_only": 2,
            "shared": {"keep": "verbose", "add": "grepable", "replace": "new"},
        },
    }


async def test_invalid_step_rolls_back_whole_batch_and_preserves_stored_row(
    db_session: AsyncSession,
) -> None:
    ids = await _new_scan(db_session)
    stored, _ = _nmap_observations(ids.first_step_id)
    await upsert_findings(
        db_session, ids.task_id, ids.first_step_id, ids.project_id, [stored]
    )
    original = await _only_finding(db_session, ids.task_id)
    invalid_step_id = uuid4()
    retry, _ = _nmap_observations(invalid_step_id)
    invalid_new, _ = _nmap_observations(invalid_step_id)
    retry = retry.model_copy(update={"severity": Severity.CRITICAL})
    invalid_new = invalid_new.model_copy(update={"dedup_key": "b" * 64})

    with pytest.raises(IntegrityError):
        await upsert_findings(
            db_session,
            ids.task_id,
            invalid_step_id,
            ids.project_id,
            [retry, invalid_new],
        )

    statement = select(Finding).execution_options(populate_existing=True)
    findings = (await db_session.execute(statement)).scalars().all()
    assert len(findings) == 1
    assert findings[0].id == original.id
    assert findings[0].title == stored.title
    assert findings[0].severity == Severity.INFO
    assert findings[0].step_id == ids.first_step_id


def test_scanner_registry_resolves_all_four_tools_with_phase3_ui_present() -> None:
    expected = {
        "subfinder": SubfinderScanner,
        "nmap": NmapScanner,
        "dirsearch": DirsearchScanner,
        "nuclei": NucleiScanner,
    }
    assert {name: ScannerRegistry.get(name) for name in expected} == expected
    for name, scanner_class in expected.items():
        assert isinstance(ScannerRegistry.get(name)(), scanner_class)

    for directory in (ROOT / "app" / "templates", ROOT / "app" / "static"):
        assert directory.is_dir()
        assert any(path.is_file() for path in directory.rglob("*"))
