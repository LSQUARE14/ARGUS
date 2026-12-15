"""Tests-only typed live transport/store controls. Never included by app runtime."""

import asyncio
import base64
import json
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from app.models.enums import ChartName
from app.schemas.analytics import AnalyticsSummary
from app.schemas.finding import FindingRead, PaginatedFindings
from app.schemas.task import StepRead, TaskRead
from tests.browser import reporting_fixtures as fixtures

router = APIRouter()


class Artifact(BaseModel):
    chart: ChartName
    theme: Literal["dark", "light"]
    input_revision: int = Field(ge=0)
    publication_cursor: int = Field(ge=0)
    file_version: int = Field(ge=0)
    url: str


class Snapshot(BaseModel):
    event: Literal["snapshot"] = "snapshot"
    task_id: UUID
    snapshot_cursor: int = Field(ge=0)
    timestamp: datetime
    task: TaskRead
    steps: list[StepRead]
    findings: list[FindingRead]
    analytics: AnalyticsSummary
    allowed_actions: list[str]
    can_export: bool
    chart_urls: dict[ChartName, str]
    cache_version: int = Field(ge=0)
    current_data_revision: int = Field(ge=0)
    artifact_input_revision: int | None = Field(ge=0)
    chart_artifacts: list[Artifact]


OVERRIDES: dict[UUID, Snapshot] = {}
QUEUES: dict[UUID, set[asyncio.Queue[dict | None]]] = {}
STARTED: Counter[UUID] = Counter()
CACHE: dict[tuple[UUID, str, ChartName], Artifact] = {}
VERSION = 1000


def scene_cookie(task_id: UUID, scene: dict) -> tuple[str, str]:
    return f"argus_fixture_{task_id}", base64.urlsafe_b64encode(json.dumps(scene).encode()).decode()


def view(request: Request, task_id: UUID) -> fixtures.TargetTaskDetail:
    if task_id not in {fixtures.TASK_A, fixtures.TASK_SIBLING, fixtures.TASK_B}:
        raise HTTPException(status_code=404)
    if task_id in OVERRIDES:
        value = OVERRIDES[task_id]
        return fixtures.TargetTaskDetail(
            task=value.task,
            steps=value.steps,
            findings_page=PaginatedFindings(
                items=value.findings,
                total=len(value.findings),
                page=1,
                page_size=50,
                pages=1 if value.findings else 0,
            ),
            analytics=value.analytics,
            chart_urls=value.chart_urls,
            allowed_actions=value.allowed_actions,
            can_export=value.can_export,
            current_data_revision=value.current_data_revision,
            artifact_input_revision=value.artifact_input_revision,
        )
    cookie = request.cookies.get(f"argus_fixture_{task_id}")
    scene = json.loads(base64.urlsafe_b64decode(cookie)) if cookie else {}
    model = fixtures.task_detail(
        task_id,
        empty=scene.get("empty", False),
        status=scene.get("status"),
        long_step_error=scene.get("long_step_error", False),
    )
    if scene.get("unsafe") and model.findings_page.items:
        model.findings_page.items[0].title = '<img src=x onerror="window.fixtureAttack=true">'
        model.task.error_message = "<script>window.fixtureAttack=true</script>"
    return model


def cache_metadata(task_id: UUID, theme: str, revision: int) -> list[Artifact]:
    return [
        CACHE[(task_id, theme, chart)]
        for chart in ChartName
        if (task_id, theme, chart) in CACHE
        and CACHE[(task_id, theme, chart)].input_revision == revision
    ]


def snapshot(request: Request, task_id: UUID) -> Snapshot:
    model = view(request, task_id)
    value = OVERRIDES.get(task_id)
    metadata = [
        *cache_metadata(task_id, "dark", model.current_data_revision),
        *cache_metadata(task_id, "light", model.current_data_revision),
    ]
    return Snapshot(
        task_id=task_id,
        snapshot_cursor=value.snapshot_cursor if value else 10,
        timestamp=datetime.now(UTC),
        task=model.task,
        steps=model.steps,
        findings=model.findings_page.items,
        analytics=model.analytics,
        allowed_actions=model.allowed_actions,
        can_export=model.can_export,
        chart_urls=model.chart_urls,
        cache_version=max((item.file_version for item in metadata), default=0),
        current_data_revision=model.current_data_revision,
        artifact_input_revision=model.current_data_revision
        if any(
            len(cache_metadata(task_id, theme, model.current_data_revision)) == len(ChartName)
            for theme in ("dark", "light")
        )
        else None,
        chart_artifacts=metadata,
    )


def record_chart(request: Request, task_id: UUID, theme: str, name: ChartName) -> None:
    global VERSION
    VERSION += 1
    revision = view(request, task_id).current_data_revision
    CACHE[(task_id, theme, name)] = Artifact(
        chart=name,
        theme=theme,
        input_revision=revision,
        publication_cursor=0,
        file_version=VERSION,
        url=f"/api/tasks/{task_id}/charts/{name}?theme={theme}&v={VERSION}",
    )


@router.get("/partials/tasks/{task_id}/stream")
async def stream(request: Request, task_id: UUID, once: bool = False) -> StreamingResponse:
    initial = snapshot(request, task_id)
    queue: asyncio.Queue[dict | None] = asyncio.Queue()
    QUEUES.setdefault(task_id, set()).add(queue)
    STARTED[task_id] += 1

    async def frames() -> AsyncIterator[str]:
        try:
            yield "event: snapshot\ndata: " + initial.model_dump_json() + "\n\n"
            if once:
                return
            while not await request.is_disconnected():
                try:
                    value = await asyncio.wait_for(queue.get(), timeout=1)
                except TimeoutError:
                    yield ": fixture heartbeat\n\n"
                    continue
                if value is None:
                    return
                yield f"event: {value['event']}\ndata: {json.dumps(value)}\n\n"
        finally:
            QUEUES[task_id].discard(queue)

    return StreamingResponse(frames(), media_type="text/event-stream")


@router.get("/__fixture/live/{task_id}")
def inspect(request: Request, task_id: UUID) -> dict:
    return {
        "snapshot": snapshot(request, task_id).model_dump(mode="json"),
        "active_streams": len(QUEUES.get(task_id, set())),
        "started_streams": STARTED[task_id],
    }


@router.post("/__fixture/live/{task_id}")
async def control(request: Request, task_id: UUID) -> dict:
    """Harness-only seeding/publication, never called by production JavaScript."""
    command = await request.json()
    if command.get("reset"):
        OVERRIDES.pop(task_id, None)
        for key in list(CACHE):
            if key[0] == task_id:
                del CACHE[key]
    if "snapshot" in command:
        value = Snapshot.model_validate(command["snapshot"])
        if value.task_id != task_id:
            raise HTTPException(status_code=422)
        OVERRIDES[task_id] = value
        if command.get("clear_cache"):
            for key in list(CACHE):
                if key[0] == task_id:
                    del CACHE[key]
    if "publish" in command:
        event = command["publish"]
        value = snapshot(request, task_id).model_dump(mode="python")
        value["snapshot_cursor"] = event["cursor"]
        value["current_data_revision"] = max(
            value["current_data_revision"], event["current_data_revision"]
        )
        if event["event"] == "new-finding":
            finding = FindingRead.model_validate(event["finding"])
            rows = {item["id"]: FindingRead.model_validate(item) for item in value["findings"]}
            rows[finding.id] = finding
            value["findings"] = list(rows.values())
            value["task"] = TaskRead.model_validate({**value["task"], "findings_count": len(rows)})
            severity = Counter(item.severity for item in rows.values())
            value["analytics"] = AnalyticsSummary.model_validate(
                {
                    **value["analytics"],
                    "total_findings": len(rows),
                    "unique_findings": len(
                        {(item.project_id, item.dedup_key) for item in rows.values()}
                    ),
                    "counts_by_severity": severity,
                }
            )
        elif event["event"] == "task-status":
            value["task"] = TaskRead.model_validate(
                {**value["task"], "status": event["status"], "updated_at": event["timestamp"]}
            )
            value["allowed_actions"] = event["allowed_actions"]
            value["can_export"] = event["can_export"]
        elif event["event"] == "step-status":
            value["steps"] = [
                StepRead.model_validate({**step, "status": event["status"]})
                if str(step["id"]) == event["step_id"]
                else step
                for step in value["steps"]
            ]
        elif event["event"] == "charts-updated":
            for field in (
                "chart_urls",
                "cache_version",
                "artifact_input_revision",
                "chart_artifacts",
            ):
                value[field] = event[field]
        OVERRIDES[task_id] = Snapshot.model_validate(value)
        for queue in QUEUES.get(task_id, set()):
            await queue.put(event)
    if command.get("disconnect"):
        for queue in QUEUES.get(task_id, set()):
            await queue.put(None)
    return {"ok": True}
