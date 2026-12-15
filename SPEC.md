# Spec: Target Recon & Attack Surface Management Platform — V1

Status: approved

## Objective

Build a Dockerized, web-based **Target Reconnaissance (Recon) and Attack Surface Management** platform in Python (**FastAPI** + **PostgreSQL 16**) for web penetration testers, security analysts, and cybersecurity students (7th-semester Python project).

Instead of running CLI tools manually and parsing raw terminal outputs by hand, a single operator organizes work into **Projects → Scan Tasks → Tool Steps**, executes real locally installed CLI tools (`subfinder`, `nmap`, `dirsearch`, `nuclei`) in **Sequential** or **Parallel** mode with customizable scan templates (`Quick`, `Standard`, `Deep`) and granular flag/header overrides, controls running scans mid-flight with ARTEX-style **Pause / Stop / Resume** backed by POSIX process-group signals and PostgreSQL checkpoints, observes **live incremental findings** and **dynamically re-rendered `matplotlib` analytics charts** while a task is running, and exports structured **JSON** and **CSV** reports.

**UI Implementation Handoff:** The frontend UI layer (ARTEX-inspired dark/light dashboard templates, components, theme persistence, and styling) will be implemented separately by **Codex** using the `impeccable` UI skill. Accordingly, this spec defines strict backend-to-UI contracts (Jinja2 template paths, typed context schemas, HTMX partial routes, SSE event streams, and REST API endpoints) so the UI plugs in cleanly without modifying backend architecture.

## Tech Stack

- **Runtime & Packaging:** Python `3.12` (provisioned reproducibly inside `/opt/venv` via `uv`), Docker + Docker Compose (`docker-compose.yml`)
- **App Container Base:** `kalilinux/kali-rolling` (Linux container runtime providing POSIX `SIGSTOP`/`SIGCONT`/`SIGTERM`/`SIGKILL` process-group control and native Kali APT installation of `nmap`, `subfinder`, `dirsearch`, `nuclei`, and standard wordlists, with Docker `cap_add: [NET_RAW, NET_ADMIN]` enabled for full `nmap` `-sS`/`-O` support)
- **Database Container:** `postgres:16-alpine` with persistent Docker volume
- **Web & API Framework:** `fastapi >=0.115,<1.0`, `uvicorn[standard] >=0.32`, `jinja2 >=3.1`, `python-multipart >=0.0.12`, `sse-starlette >=2.1`
- **ORM, Migrations & Validation:** `sqlalchemy[asyncio] >=2.0`, `asyncpg >=0.30`, `alembic >=1.14`, `pydantic >=2.9`, `pydantic-settings >=2.6`
- **HTTP Client:** `httpx >=0.28` (preferred modern async/sync HTTP library; never `urllib`)
- **Data Processing & Visualization:** `pandas >=2.2`, `numpy >=2.1`, `matplotlib >=3.9` (`Agg` non-interactive backend)
- **Frontend Layer (Server-Rendered, No Node.js):** Jinja2 templates + HTMX + Alpine.js (or lightweight vanilla JS) + CSS custom properties (ARTEX-inspired dark/light theme via `impeccable` UI skill)
- **Testing & Quality:** `pytest >=8.3`, `pytest-asyncio >=0.24`, `ruff >=0.8`, `mypy >=1.13`

## Commands

```text
Build:      docker compose build
Dev:        docker compose up -d && docker compose exec app alembic upgrade head
Logs:       docker compose logs -f app
Migrate:    docker compose exec app alembic upgrade head
Test (All): docker compose --profile test up -d --build && docker compose exec app alembic upgrade head && docker compose exec app sh -c 'pytest -v -ra -o xfail_strict=true && ruff check app tests && mypy app'
Lint:       docker compose exec app sh -c 'ruff check app tests && mypy app'
Stop:       docker compose down
```

## Project Structure

```text
docker-compose.yml               → Multi-container stack: `app` (FastAPI + CLI tools with `cap_add: [NET_RAW, NET_ADMIN]` and `/workspace` bind mount), `db` (`postgres:16-alpine` hosting both `DATABASE_URL` and isolated `TEST_DATABASE_URL`), and `test-target` (test profile only)
Dockerfile                       → `kalilinux/kali-rolling` image using `uv` for Python 3.12 `/opt/venv` deps + `nmap`, `subfinder`, `dirsearch`, `nuclei`, Kali `dirb` wordlists, and `nuclei` templates
pyproject.toml                   → Python dependencies, `ruff`, `mypy`, and `pytest` configuration
alembic.ini                      → Alembic database migration config
alembic/versions/                → Schema migrations for Projects, Templates, ScanTasks, TaskSteps, Findings
app/
  main.py                        → FastAPI entrypoint, lifespan, router registration, static mount
  config.py                      → `pydantic-settings` env configuration (DB URL, wordlists dir, chart output dir, throttle intervals)
  db/
    session.py                   → Async SQLAlchemy engine, `async_sessionmaker`, dependency injection
    base.py                      → Declarative base and timestamp/UUID mixins
  models/                        → SQLAlchemy ORM models (`Project`, `ScanTemplate`, `ScanTask`, `TaskStep`, `Finding`)
  schemas/                       → Pydantic v2 contracts for REST payloads, UI view models, SSE events, template configs
  scanners/
    base.py                      → Abstract `BaseScanner` OOP interface, CLI arg builder, target normalizer, `list[FindingCreate]` incremental line parser, input validator
    registry.py                  → Scanner registry mapping tool IDs (`subfinder`, `nmap`, `dirsearch`, `nuclei`) to scanner classes
    subfinder.py                 → `SubfinderScanner` (JSONL incremental streaming parser)
    nmap.py                      → `NmapScanner` (streaming grepable/verbose multi-port output parser)
    dirsearch.py                 → `DirsearchScanner` (custom headers, wordlists, threads, incremental output parser)
    nuclei.py                    → `NucleiScanner` (custom headers, severity/rate flags, JSONL incremental parser)
  orchestrator/
    state_machine.py             → Explicit ARTEX-style state transitions (`Pending`, `Running`, `Pausing`, `Paused`, `Stopped`, `Completed`, `Failed`)
    process_manager.py           → POSIX process-group launcher (`start_new_session=True`), `SIGSTOP`/`SIGCONT` pause/resume, `SIGTERM`->`SIGKILL` stop
    runner.py                    → Sequential (asset-chaining) & Parallel task orchestration, incremental DB commits, checkpoint recovery
  analytics/
    aggregator.py                → `pandas` + `numpy` statistical aggregation (ports, severities, tool counts, discovery timeline)
    charts.py                    → Theme-aware (`dark` / `light`) `matplotlib` chart generator (`Agg` backend, throttled async re-render)
    exporter.py                  → JSON and CSV streaming/file exporters using `pandas` / Python `csv`/`json`
  api/
    pages.py                     → FastAPI HTML page routes rendering Jinja2 templates with typed context view models
    partials.py                  → HTMX partial routes returning HTML fragments + SSE live update stream
    projects.py                  → REST endpoints for Projects CRUD and scope management
    templates.py                 → REST endpoints for ScanTemplates (`Quick`, `Standard`, `Deep`, custom presets)
    tasks.py                     → REST endpoints for creating, launching, pausing, stopping, resuming tasks/steps, and exporting JSON/CSV
    analytics.py                 → REST endpoints for summary metrics JSON and regenerated `matplotlib` chart images
  templates/                     → Jinja2 HTML pages & HTMX partials (implemented by Codex + `impeccable` UI skill)
  static/                        → CSS/JS/chart cache assets (ARTEX dark/light theme styles & theme persistence script)
tests/
  fixtures/tool_outputs/         → Captured real stdout/JSONL/grepable outputs from `subfinder`, `nmap`, `dirsearch`, `nuclei`
  unit/                          → Parser, arg-builder, validator, state-machine, analytics, and exporter unit tests
  integration/                   → PostgreSQL checkpoint/resume, Alembic migration, and FastAPI endpoint tests
  e2e/                           → Live real-tool subprocess tests executed inside Docker against local `test-target` service
```

## Architecture & Contracts

### 1. Domain Model (`Project → ScanTask → TaskStep → Finding`)

- **Project:** `id` (UUID), `name`, `description`, `targets` (list of domains, IPs, CIDRs, or URLs), `authorized_confirmed` (bool), `created_at`, `updated_at`.
- **ScanTemplate:** `id`, `name` (`Quick`, `Standard`, `Deep`, or user-saved custom), `is_preset` (bool), `tool_configs` (JSONB holding per-tool enablement, concurrency/threads, RPS/timing, custom HTTP headers dict, port ranges, wordlists, severity filters).
- **ScanTask:** `id`, `project_id`, `template_id` (nullable), `name`, `targets` (subset or full project scope), `execution_mode` (`sequential` | `parallel`), `chain_discovered_assets` (bool for sequential asset forwarding), `resolved_config` (frozen JSONB snapshot of template + pre-launch overrides), `status` (`Pending`, `Running`, `Pausing`, `Paused`, `Stopped`, `Completed`, `Failed`), `started_at`, `paused_at`, `completed_at`, `error_message`.
- **TaskStep:** `id`, `task_id`, `tool_name` (`subfinder` | `nmap` | `dirsearch` | `nuclei`), `step_order` (int), `input_targets` (JSONB list), `status` (same 7-state enum), `pid` (nullable int), `pgid` (nullable int), `checkpoint_data` (JSONB: completed targets, remaining targets, lines processed, tool-specific resume path if applicable), `started_at`, `finished_at`, `exit_code`, `error_message`.
- **Finding:** `id`, `task_id`, `step_id`, `project_id`, `tool_name`, `finding_type` (`subdomain` | `port` | `endpoint` | `vulnerability`), `target`, `title`, `severity` (`info` | `low` | `medium` | `high` | `critical`), `port` (nullable int), `protocol` (nullable str), `url` (nullable str), `status_code` (nullable int), `details` (JSONB), `raw_line` (text), `discovered_at`.

### 2. OOP Scanner Extensibility

- All CLI integrations subclass `BaseScanner(ABC)` in `app/scanners/base.py`.
- Adding a new tool requires implementing one subclass (`tool_name`, `validate_options()`, `normalize_targets()`, `build_command()`, `parse_line() -> list[FindingCreate]`) and registering it in `ScannerRegistry`.
- `BaseScanner` enforces strict input validation (rejecting leading `-` flags and shell metacharacters, validating targets/ports/headers, and confining wordlists to `settings.WORDLISTS_DIR` and templates to `settings.NUCLEI_TEMPLATES_DIR`) and passes explicit `argv` lists to `asyncio.create_subprocess_exec(..., start_new_session=True)`.

### 3. ARTEX-Style Task & Step Lifecycle (Pause / Stop / Resume)

- **No Mock / Dry-Run Mode:** Every launched task/step executes real host/container subprocesses.
- **Granular States:** Both `ScanTask` and `TaskStep` share the 7-state lifecycle:
  `Pending` → `Running` ↔ `Pausing` → `Paused` → `Running` (on Resume), or `Running`/`Paused` → `Stopped`, or `Running` → `Completed` / `Failed`.
- **Per-Tool & Task-Level Controls:** Users can invoke Pause, Stop, or Resume on an individual `TaskStep` or on the parent `ScanTask` (which propagates to all active child steps).
- **Pause Behavior:**
  1. Transitions state to `Pausing` and immediately flushes any buffered incremental findings to PostgreSQL.
  2. Sends POSIX `SIGSTOP` to the subprocess group (`os.killpg(pgid, signal.SIGSTOP)`), keeping the process warm in memory without killing active connections/scan state, and persists `checkpoint_data` + `Paused` status in PostgreSQL.
  3. On **Resume** while the process group is still alive in the running backend container, sends `SIGCONT` (`os.killpg(pgid, signal.SIGCONT)`) and transitions back to `Running`.
  4. If the backend container restarted while `Paused` (PGID no longer exists), **Resume** skips all `Completed` steps and resumes/re-runs `Paused`/`Pending` steps using `checkpoint_data["remaining_targets"]` without losing already persisted findings.
- **Stop (Cancel) Behavior:**
  1. Sends `SIGTERM` to `os.killpg(pgid, signal.SIGTERM)`, waits up to `5s` while draining remaining buffered `stdout` lines and committing parsed findings to PostgreSQL, then escalates to `SIGKILL` if still alive.
  2. Updates `checkpoint_data` (preserving unexecuted steps/remaining targets) and marks state `Stopped`.
  3. From `Stopped`, the operator can either **Resume Remaining Steps** (skipping `Completed` steps) or **Restart Task** (new run or clean reset).

### 4. Real-Time Incremental Streaming & Live Chart Re-rendering

- **Incremental Line-by-Line Parsing:**
  - `subfinder`: `-silent -oJ` (streams JSONL discoveries per line to stdout).
  - `nuclei`: `-jsonl -silent` (streams JSONL vulnerability/template hits per line, forwarding custom `-H` headers, `-rl` rate limit, `-c` concurrency, `-severity`, allowlisted `-t`).
  - `dirsearch`: `--no-color -q` (streams live discovered endpoint lines to stdout with `PYTHONUNBUFFERED=1`, forwarding `-t` threads, `--max-rate`, `-H` headers, `-w` wordlist).
  - `nmap`: `--stats-every 3s -v -oG /dev/stdout` (emits live `Discovered open port` verbose lines immediately AND grepable `Host: ...\tPorts:` records in one scan—fanning out multi-port entries via strict 7-slash parsing that ignores interleaved normal prose fused after a port's trailing `/`, and enriching earlier `-v` lines monotonically via `ON CONFLICT (task_id, dedup_key) DO UPDATE`; `-oX` XML parsing is intentionally omitted) plus port selection (`-p`, `-p-`, or `--top-ports`), optional `-sC`/`-sV`, scan type (`-sT`/`-sS`/`-O`), and timing (`-T2`..`-T4`).
  - As each `stdout` line yields zero, one, or multiple `FindingCreate` objects (`list[FindingCreate]`), the runner deduplicates within the batch and commits via monotonic `ON CONFLICT (task_id, dedup_key) DO UPDATE` in short-lived async transactions (`<= 250ms`) so live UI and mid-run checkpoints stay up to date.
- **Throttled `matplotlib` Re-rendering:**
  - `AnalyticsService` observes new finding commits per task/project and triggers `ChartRenderer` at most once per `2.0s` (or every `10` new findings, plus a guaranteed final render on step/task terminal state).
  - Uses `pandas.DataFrame` + `numpy` aggregations to generate both `dark` and `light` theme PNG charts (`port_distribution.png`, `severity_breakdown.png`, `discoveries_by_tool.png`, `discovery_timeline.png`) off the event loop (`asyncio.to_thread`) via atomic temp-file rename so browser `<img>` fetches never see half-written files.
- **Live UI Update Endpoints:**
  - On each initial connection or reconnect, `GET /partials/tasks/{task_id}/stream` sends a
    typed `snapshot` as the first SSE data event. It contains the task and steps, all committed
    findings for that task, authoritative analytics/chart series, chart artifact metadata, and
    a task-scoped ordered `snapshot_cursor` from the same read boundary. The browser replaces
    its table, chart data and status from the snapshot, then applies only newer ordered
    `task-status`, `step-status`, `new-finding`, and `charts-updated` events. It resets the
    cursor on every new snapshot, even after a server restart. Upserts replace a finding with
    the same ID. Post-snapshot changes trigger authoritative data refresh when needed.
    Live task-status updates include `can_export`. Chart metadata identifies the source
    data revision for each available render so an older artifact cannot replace current
    chart data.
  - Fallback HTMX polling partials return HTML fragments for task summary, findings table, and chart gallery with cache-busting `?v=<updated_ts>`.

### 5. UI Handoff Contract (Backend ↔ Codex Frontend)

Codex + `impeccable` UI skill owns **100% of `app/templates/**` and `app/static/**`**. Backend execution must NOT create placeholder or final HTML templates/CSS in `app/templates/**` or `app/static/**`—only the FastAPI route handlers (`app/api/pages.py`, `app/api/partials.py`), Pydantic context view models (`app/schemas/ui.py`), SSE stream, REST endpoints, and chart/export endpoints. In backend `tests/integration/`, page and partial route handlers are verified via injected in-memory Jinja2 test loaders (`tests/`-only fixtures) plus view-model schema assertions.

#### Page Routes (`app/api/pages.py`)
| Route | Template | Context Schema (`app/schemas/ui.py`) |
|---|---|---|
| `GET /` | `pages/dashboard.html` | `DashboardViewModel` (projects count, active tasks, all-project analytics and chart URLs, severity/type counts, paginated findings across all projects/tasks, and an explicit empty state) |
| `GET /projects` | `pages/projects.html` | `ProjectListViewModel` (`projects: list[ProjectSummary]`) |
| `GET /projects/{project_id}` | `pages/project_detail.html` | `ProjectDetailViewModel` (`project`, `tasks`, `templates`, `analytics`, `chart_urls`, `can_export`) |
| `GET /tasks/{task_id}` | `pages/task_detail.html` | `TaskDetailViewModel` (`task`, `steps`, `findings_page`, `analytics`, `chart_urls`, `allowed_actions`, `can_export`; task-only live updates and persisted final results after `Completed`) |
| `GET /templates` | `pages/templates.html` | `TemplateListViewModel` (`presets`, `custom_templates`, `available_tools`) |

#### HTMX Partials & SSE Stream (`app/api/partials.py`)
| Endpoint | Purpose | Response |
|---|---|---|
| `GET /partials/tasks/{task_id}/stream` | Initial/reconnect `snapshot`, followed by ordered task-scoped JSON updates | `text/event-stream` |
| `GET /partials/tasks/{task_id}/status` | Task + per-step status badges and action buttons (`Pause`/`Stop`/`Resume`) | `partials/task_controls.html` (`TaskControlsViewModel` with `can_export`) |
| `GET /partials/tasks/{task_id}/findings` | Paginated/filtered live findings table (`tool`, `severity`, `q`, `page`) | `partials/findings_table.html` (`FindingsTableViewModel`) |
| `GET /partials/tasks/{task_id}/charts` | Theme-aware (`?theme=dark\|light`) `matplotlib` chart cards with cache-busting URLs | `partials/charts_panel.html` (`ChartsPanelViewModel`) |

#### REST JSON & Export API (`app/api/*.py`)
- `POST /api/projects`, `GET /api/projects`, `GET /api/projects/{id}`, `PATCH /api/projects/{id}`, `DELETE /api/projects/{id}` (`force: bool = False`: rejects with `409 Conflict` returning active task count/IDs when nonterminal tasks or live processes exist; `?force=true` stops active tasks/processes, awaits finalization, then cascade-deletes)
- `GET /api/templates`, `POST /api/templates`, `PATCH /api/templates/{id}`, `DELETE /api/templates/{id}`
- `POST /api/projects/{id}/tasks` (accepts preset `template_id` + inline config overrides, `execution_mode`, `targets`), `GET /api/tasks/{id}`
  (User-approved 2026-12-15: creating a task for any existing project starts the scan immediately. There is no authorization gate and no `422` rejection based on `authorized_confirmed`; no separate authorization endpoint or project-page authorization control is added.)
- `POST /api/tasks/{id}/pause`, `POST /api/tasks/{id}/stop`, `POST /api/tasks/{id}/resume`, `POST /api/tasks/{id}/restart`
- `POST /api/tasks/{id}/steps/{step_id}/pause`, `POST /api/tasks/{id}/steps/{step_id}/stop`, `POST /api/tasks/{id}/steps/{step_id}/resume`
- `GET /api/tasks/{id}/analytics`, `GET /api/projects/{id}/analytics`
- `GET /api/tasks/{id}/charts/{chart_name}?theme=dark|light`, `GET /api/projects/{id}/charts/{chart_name}?theme=dark|light` (accepts `ChartName` with or without `.png` suffix)
- `GET /api/dashboard/analytics` and `GET /api/dashboard/charts/{chart_name}?theme=dark|light`
  serve global analytics and the same themed chart types as task/project routes, without a
  scope UUID. The dashboard reads committed data and can render an empty state.
- `GET /api/tasks/{id}/export?format=json|csv` and
  `GET /api/projects/{id}/export?format=json|csv` serve terminal results only. The eligible
  statuses are `Completed`, `Failed`, and `Stopped`. Task export returns `409 Conflict` for
  `Pending`, `Running`, `Pausing`, or `Paused`. A project report returns `409 Conflict` if any
  child task is nonterminal. A project with no tasks exports an empty report. The server checks
  eligibility before writing response headers and reads the complete report in deterministic
  order from the same consistent database snapshot. The UI disables download while
  ineligible. A client disconnect closes the stream and releases the query and database
  resources promptly.

## Code Style

All backend modules use Python `3.12` type annotations, Pydantic v2 schemas, async I/O (`asyncio`, `SQLAlchemy 2.x`, `httpx`), strict OOP scanner abstractions, and zero `shell=True` subprocess calls. Style is enforced with `ruff` and `mypy`.

```python
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
import asyncio
import hashlib
import os
import re
import signal
import tempfile

from app.config import get_settings
from app.schemas.finding import FindingCreate
from app.schemas.scanner import ToolExecutionConfig

_SAFE_TARGET_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$")


class BaseScanner(ABC):
    """Abstract base class for streaming CLI reconnaissance scanners."""

    tool_name: str

    def __init__(self, stream_limit: int | None = None) -> None:
        self.stream_limit = stream_limit if stream_limit is not None else get_settings().STREAM_READER_LIMIT

    def validate_target(self, target: str) -> str:
        cleaned = target.strip()
        if not cleaned or not _SAFE_TARGET_RE.match(cleaned):
            raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
        return cleaned

    def build_env(self) -> dict[str, str]:
        return {**os.environ, "PYTHONUNBUFFERED": "1"}

    @staticmethod
    def compute_dedup_key(tool_name: str, finding_type: str, target: str, identity: str) -> str:
        payload = f"{tool_name}|{finding_type}|{target}|{identity}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def normalize_targets(self, targets: list[str]) -> list[str]:
        return [self.validate_target(t) for t in targets]

    @abstractmethod
    def validate_options(self, config: ToolExecutionConfig) -> None:
        """Validate tool-specific execution options against allowlists."""

    @abstractmethod
    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        """Build an explicit argv list without shell interpolation."""

    @abstractmethod
    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        """Parse one streamed stdout line into zero or more structured findings."""

    async def stream_execute(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        on_process_started: Callable[[asyncio.subprocess.Process, int], Awaitable[None]],
        on_process_exited: Callable[[int, str], Awaitable[None]],
    ) -> AsyncIterator[str]:
        self.validate_options(config)
        normalized = self.normalize_targets(targets)
        target_file: Path | None = None
        proc: asyncio.subprocess.Process | None = None
        pgid: int | None = None
        stderr_task: asyncio.Task[None] | None = None
        stderr_tail: deque[str] = deque(maxlen=50)
        exited_reported = False
        try:
            try:
                if len(normalized) > 1:
                    fd, tmp_name = tempfile.mkstemp(prefix=f"{self.tool_name}_", suffix=".txt")
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write("\n".join(normalized) + "\n")
                    target_file = Path(tmp_name)
                cmd = self.build_command(normalized, config, target_file=target_file)
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=self.build_env(),
                    limit=self.stream_limit,
                    start_new_session=True,
                )
                pgid = os.getpgid(proc.pid)
                if proc.stdout is None or proc.stderr is None:
                    raise RuntimeError(f"{self.tool_name} started without stdout/stderr pipes")

                async def _drain_stderr() -> None:
                    assert proc is not None and proc.stderr is not None
                    try:
                        while chunk := await proc.stderr.readline():
                            stderr_tail.append(chunk.decode("utf-8", errors="replace").rstrip("\r\n"))
                    except ValueError as exc:
                        raise RuntimeError(f"{self.tool_name} stderr exceeded {self.stream_limit}-byte limit") from exc

                stderr_task = asyncio.create_task(_drain_stderr())
                await on_process_started(proc, pgid)
                while True:
                    read_task = asyncio.create_task(proc.stdout.readline())
                    done, _ = await asyncio.wait(
                        {read_task, stderr_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if stderr_task in done:
                        if not read_task.done():
                            read_task.cancel()
                            await asyncio.gather(read_task, return_exceptions=True)
                        if (err := stderr_task.exception()) is not None:
                            raise RuntimeError(f"{self.tool_name} stderr reader failed") from err
                    if read_task in done:
                        try:
                            raw_line = read_task.result()
                        except ValueError as exc:
                            raise RuntimeError(
                                f"{self.tool_name} stdout exceeded {self.stream_limit}-byte limit"
                            ) from exc
                        if not raw_line:
                            break
                        yield raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    elif stderr_task in done:
                        continue
                await stderr_task
                exit_code = await proc.wait()
                exited_reported = True
                await on_process_exited(exit_code, "\n".join(stderr_tail))
                if exit_code not in (0, 130, 143, -signal.SIGTERM, -signal.SIGKILL):
                    raise RuntimeError(f"{self.tool_name} failed ({exit_code}): {' | '.join(stderr_tail)}")
            finally:
                if proc is not None and proc.returncode is None and pgid is not None:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            pipe.feed_eof()
                            if hasattr(pipe, "_transport") and pipe._transport is not None:
                                pipe._transport.close()
                    await proc.wait()
                if stderr_task is not None:
                    if not stderr_task.done():
                        stderr_task.cancel()
                    await asyncio.gather(stderr_task, return_exceptions=True)
                if proc is not None and proc.returncode is not None and not exited_reported:
                    await on_process_exited(proc.returncode, "\n".join(stderr_tail))
        finally:
            if target_file is not None:
                target_file.unlink(missing_ok=True)
```

## Testing Strategy

- **Framework & Execution:** `pytest` + `pytest-asyncio` run inside the Docker `app` container against an isolated disposable PostgreSQL test database (`TEST_DATABASE_URL`, never `DATABASE_URL`).
- **No Mock Mode in Application Runtime:** The production application never contains mock/dry-run scanner implementations.
- **Unit Tests (`tests/unit/`):**
  - Test every `BaseScanner` subclass (`validate_options`, `normalize_targets`, `build_command`, header/flag injection validation, `parse_line`) using real local captured output fixtures for `nmap`, `dirsearch`, and `nuclei` plus a CLI-schema-verified JSONL fixture for passive `subfinder` (zero external network calls in tests) stored in `tests/fixtures/tool_outputs/`.
  - Test `StateMachine` transitions (`Pending`..`Failed`), `pandas`/`numpy` aggregation edge cases (empty findings, single target, mixed severities), and JSON/CSV exporters.
- **Integration Tests (`tests/integration/`):**
  - Test Alembic migrations up/down exclusively against isolated `TEST_DATABASE_URL`, PostgreSQL `ScanTask`/`TaskStep` checkpoint persistence, incremental `Finding` commits, throttled `matplotlib` PNG generation, HTMX partial contracts, and REST API CRUD/export endpoints.
- **Real-Tool E2E Tests (`tests/e2e/`):**
  - Spin up the isolated Docker-local fixture HTTP server via `docker compose --profile test up -d --build` inside the compose network.
  - Execute real `nmap`, `dirsearch`, and `nuclei` subprocesses against `test-target` (and real `subfinder` subprocess lifecycle verification against a reserved non-external domain `test-target.invalid`, with JSONL parsing covered by the CLI-schema-verified fixture), verifying live incremental DB commits, mid-run `SIGSTOP`/`SIGCONT` Pause → Resume, `SIGTERM` Stop with partial findings saved, dynamic chart regeneration, live SSE events, and JSON/CSV export.

## Boundaries

- **Always:**
  - Invoke CLI binaries via `asyncio.create_subprocess_exec` with `argv` lists and `start_new_session=True`.
  - Use `kalilinux/kali-rolling` in `Dockerfile` and enable `cap_add: [NET_RAW, NET_ADMIN]` on `app` in `docker-compose.yml`.
  - Validate and sanitize all target inputs, HTTP headers, port specs, and wordlist paths before constructing CLI commands.
  - Commit parsed findings incrementally during streaming and flush buffered lines on Pause/Stop.
  - Enforce explicit `Pending`/`Running`/`Pausing`/`Paused`/`Stopped`/`Completed`/`Failed` state machine transitions.
  - Keep Jinja2 template contexts, HTMX partial endpoints, and REST schemas strictly typed in `app/schemas/` and verify `pages.py`/`partials.py` in tests using in-memory `tests/`-only Jinja2 overrides so `app/templates/**` and `app/static/**` remain completely untouched during backend phases.
  - Run `pytest`, `ruff`, and `mypy` inside Docker before marking any task row done.
- **Ask first:**
  - Changing the container base image (`kalilinux/kali-rolling`) or adding new OS/CLI binary dependencies.
  - Altering database schemas (`app/models/`, Alembic migrations) or breaking UI template/HTMX/API contracts after initial agreement.
- **Never:**
  - Create or modify any files under `app/templates/**` or `app/static/**` (including placeholder HTML/CSS) during backend execution; 100% of frontend UI belongs exclusively to Codex using `impeccable`.
  - Use `shell=True`, string-interpolated shell commands, or `urllib` (use `httpx`).
  - Add a mock/dry-run scanner mode to the application code.
  - Scan external third-party targets inside automated tests or CI.
  - Delete or weaken failing tests to achieve green builds.

## Success Criteria

- [ ] `docker compose --profile test up -d --build && docker compose exec app alembic upgrade head` starts `app`, `db`, and `test-target` cleanly, creates all tables on `DATABASE_URL`, and keeps `TEST_DATABASE_URL` isolated for destructive tests.
- [ ] Operator can create a Project, launch both **Sequential** (with optional asset chaining) and **Parallel** `ScanTask` runs using `Quick`/`Standard`/`Deep` presets or customized concurrency, HTTP headers, port ranges, wordlists, and severity filters.
- [ ] All launched tasks execute real CLI subprocesses (zero mock/dry-run code paths) and stream parsed findings incrementally into PostgreSQL while the task status is `Running`.
- [ ] `Pause` suspends active tool/task process groups (`SIGSTOP`) and checkpoints state to PostgreSQL (`Running` → `Pausing` → `Paused`), and `Resume` continues via `SIGCONT` (or PostgreSQL checkpoint recovery after container restart) without re-running `Completed` steps.
- [ ] `Stop` cleanly terminates active process groups (`SIGTERM` → `SIGKILL`), persists all partial findings parsed before termination, and leaves the task `Stopped` with optional resume of remaining unexecuted steps.
- [ ] `AnalyticsService` recomputes `pandas`/`numpy` metrics and regenerates dark & light `matplotlib` PNG charts incrementally (throttled) during active scans and upon completion.
- [ ] The global dashboard renders empty and multi-project datasets. Task detail loads saved
  results for its own task, applies live updates while running and still displays all persisted
  results after completion and reload.
- [ ] Every initial or reconnecting task SSE client receives a complete committed snapshot first,
  resets its display and accepts only newer ordered events. HTMX partials remain available for
  refresh and fallback.
- [ ] Eligible task/project JSON and CSV reports match a consistent PostgreSQL snapshot.
  Nonterminal scopes return `409 Conflict`. Disconnecting mid-download releases the stream
  resources before the API accepts the verified follow-up export.
- [ ] All documented page routes, HTMX partials, SSE events, and Pydantic view-model contracts pass integration tests and are ready for the Codex UI templates.
- [ ] Inside Docker (`docker compose --profile test up -d --build`), the unfiltered `pytest -v -ra -o xfail_strict=true` suite (zero skips), `ruff check app tests`, and `mypy app` pass with zero failures.

## Out of Scope (Deferred)

- **Authentication, RBAC & Multi-Tenancy:** V1 is strictly single-user local operator mode.
- **Scheduled / Recurring Cron Scans:** Scans are manually triggered/controlled on demand in V1.
- **Active Exploitation / Post-Exploitation:** Reconnaissance and passive/template vulnerability detection only; no exploit payload delivery.
- **Distributed Worker Brokers:** No Celery/Redis multi-node worker cluster; orchestration runs inside the FastAPI Linux container.
- **PDF / DOCX Report Generation:** V1 supports structured **JSON** and **CSV** exports only.
- **Separate Frontend Build Pipeline (Node.js / React / Vue):** UI stays server-rendered Jinja2 + HTMX/Alpine.js.

## Resolved Decisions & Open Questions

- **Container Base Image (Resolved):** `kalilinux/kali-rolling` locked in as the `app` base image in `Dockerfile`.
- **`nmap` Privileges in Docker (Resolved):** `cap_add: [NET_RAW, NET_ADMIN]` enabled on `app` in `docker-compose.yml` for full `-sS`/`-O` support.
- **UI Ownership Boundary (Resolved):** Backend phases execute first under Codex orchestration without touching `app/templates/**` or `app/static/**`; 100% of frontend UI phases execute separately in Codex using the `impeccable` UI skill via explicit opt-in recorded in `docs/build-status.md`.
- **Phase 2 decisions (user confirmed):** Global and per-task views, SSE reset from an
  authoritative snapshot on connect/reconnect, and terminal-only exports with disconnect cleanup.
- **Phase 2 row 2.8 authorization-gate revision (user approved 2026-12-15):** Task creation
  does not require `authorized_confirmed=true` and returns no `422` authorization error.
  Creating a task for an existing project immediately starts the scan. Project metadata APIs
  keep the stored flag display-only and passive; no authorization endpoint or project-page
  authorization control is added.
- **Open Questions:** None — all V1 design questions resolved.
