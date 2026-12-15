import pytest
from fastapi import APIRouter, FastAPI
from starlette.staticfiles import StaticFiles

from tests.browser import reporting_real_app


def test_inspect_contract_uses_get_operations_from_child_router(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    application = FastAPI()
    child = APIRouter(prefix="/api")

    @child.get("/tasks/{task_key}/charts/{chart_name}")
    def get_chart(task_key: str, chart_name: str) -> dict[str, str]:
        return {"task": task_key, "chart": chart_name}

    @child.post("/projects/{project_key}/export")
    def post_export(project_key: str) -> dict[str, str]:
        return {"project": project_key}

    @child.get("/projects")
    def projects() -> list[str]:
        return []

    @child.post("/projects")
    def wrong_create_response() -> dict[str, str]:
        return {}

    @child.get("/projects/{project_id}")
    def project(project_id: str) -> dict[str, str]:
        return {"id": project_id}

    application.include_router(child)
    application.mount("/static", StaticFiles())
    monkeypatch.setattr(reporting_real_app, "create_reporting_app", lambda: application)

    missing = reporting_real_app.inspect_contract()

    assert "/static mount" not in missing
    assert [entry for entry in missing if entry.startswith("GET ")] == [
        f"GET {path}"
        for path in reporting_real_app.REQUIRED_PATHS
        if path != "/api/tasks/{}/charts/{}"
    ]
    assert "POST /api/projects: HTTP 201 ProjectRead" in missing
    assert "PATCH /api/projects/{project_id}" in missing
    assert "ProjectRecordWriteAccessMiddleware registration" in missing
