# Plan: Phase 2 — ARTEX Orchestrator, Live Analytics & UI/REST Contracts

Status: approved
Approved scope: Entire Phase 2 (user approved). Codex orchestration resumed through the pinned Claude Code worker.
Spec: `SPEC.md`
Phase: 2

## RALPLAN-DR

### Principles

1. **Explicit ARTEX State & Signal Integrity:** All task/step transitions (`Pending`, `Running`, `Pausing`, `Paused`, `Stopped`, `Completed`, `Failed`) flow through one authoritative state machine synchronized with per-step `asyncio.Lock` guards, DB row locks, and POSIX process-group signals (`SIGSTOP`/`SIGCONT`/`SIGTERM`→`SIGKILL`).
2. **Real-Time Incremental Persistence & Visualization:** Findings commit during active streaming (`<= 250ms` short-lived sessions via `ON CONFLICT DO UPDATE`), and `pandas`/`numpy`/`matplotlib` chart regeneration runs off the event loop with throttled debouncing (`>= 2.0s` or `10` new findings) and atomic `.tmp`→`os.replace()` writes.
3. **Graceful Restart & Checkpoint Recovery:** Container restarts reconcile orphaned `Running`/`Pausing` records to `Paused` with `pid=NULL, pgid=NULL` (preventing OS PID-reuse hazards) and resume from PostgreSQL target checkpoints without re-running `Completed` steps.
4. **Hard UI Ownership Boundary:** Phase 2 builds REST APIs, JSON SSE stream, HTMX partial routes, and Jinja2 page routes using `Depends(get_templates)` and `StaticFiles(..., check_dir=False)`, creating zero files in `app/templates/**` or `app/static/**` (tested via `tests/`-only `DictLoader`).

### Decision Drivers

1. **Zero Data Loss & Zero Deadlocks on Mid-Run Pause/Stop:** Interrupting a scan must flush buffered `stdout` lines before `SIGSTOP` or after `SIGTERM` drain while holding zero DB sessions across subprocess `readline()` awaits.
2. **Event-Loop Non-Blocking Performance:** Lightweight projected columns (never full ORM `raw_line`/`details` blobs) feed `pandas`/`numpy`/`matplotlib` `Figure()` rendering inside `asyncio.to_thread`, preserving SSE heartbeats.
3. **Typed UI Handoff:** Codex using `impeccable` can drop HTML/CSS into `app/templates/**` and `app/static/**` in Phase 3 against verified typed JSON/HTMX/ViewModel contracts.

### Viable Options

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **A: In-process `EventBus` (bounded `put_nowait` + initial snapshot) + throttled background `ChartRenderer` (`Figure()` + `asyncio.to_thread`)** | Sub-millisecond live SSE fan-out (`task-status`, `step-status`, `new-finding`, `charts-updated`); pre-rendered dark/light PNGs serve instantaneously over HTTP with zero event-loop stall | Single-worker `--workers 1` constraint and non-replayable historical events beyond initial state snapshot | **Chosen** |
| **B: PostgreSQL `LISTEN/NOTIFY` outbox table + lazy TTL-cached on-demand `matplotlib` rendering on `GET /charts/...`** | Survives multi-worker scaling; avoids chart work when no browser views charts | Extra DB write amplification per finding for outbox rows; first `GET /charts/...` after `charts-updated` incurs synchronous render latency spike; unnecessary given `--workers 1` + direct `SIGSTOP`/`SIGCONT` requirement | **Rejected** — adds DB outbox overhead and chart-fetch latency without multi-worker payoff |

### Pre-mortem (high-risk only)

1. **Deadlock, Lost Findings, or Zombie Processes on `Pause` / `Stop`:** Sending `SIGSTOP` before flushing the runner's `<= 250ms` batch buffer loses discoveries; calling `os.killpg(pgid, 0)` on unreaped zombies reports alive until `proc.wait()`; holding a DB session across `SIGSTOP` starves the pool.
   - *Likelihood:* High.
   - *Mitigation:* Acquire per-step `asyncio.Lock`, verify `proc.returncode is None`, request/await runner buffer flush before `SIGSTOP`, await `asyncio.wait_for(proc.wait(), STOP_GRACE_SECONDS)` during `Stop` while draining `stdout`, and commit findings only in short-lived sessions.
2. **PID/PGID Reuse & Concurrent API State Races:** After a container restart, low PIDs/PGIDs recycle; calling `os.killpg(db_step.pgid, SIGCONT)` hits an unrelated process. Concurrent `Pause`/`Stop` HTTP requests vs natural step completion race on status updates.
   - *Likelihood:* Medium.
   - *Mitigation:* `ProcessManager.resume_step` calls `SIGCONT` **only** if `step_id` is present in its in-memory active registry; startup reconciliation resets `pid=NULL, pgid=NULL` on stale rows; all state transitions lock via per-task `asyncio.Lock` + `SELECT ... FOR UPDATE`.
3. **Event Loop Starvation, Corrupt PNGs, or Missing `app/templates`/`app/static` Crash:** Heavy `nuclei`/`dirsearch` bursts trigger concurrent `pyplot` mutations or half-written PNGs; mounting missing `app/static` crashes FastAPI boot.
   - *Likelihood:* High.
   - *Mitigation:* `ThrottledChartCoordinator` coalesces dirty `(scope_type, scope_id)` flags (`>= 2.0s` or `10` findings), passes plain projected lists into `asyncio.to_thread` using isolated `matplotlib.figure.Figure` (`Agg`), writes `.tmp`→`os.replace()` into `CHARTS_DIR`, and mounts `/static` with `StaticFiles(..., check_dir=False)`.

### Expanded Test Plan (High-Risk)

- **Unit (`tests/unit/`):** Exhaustive `TaskStateMachine` transition & rollup precedence matrix (`2.1`), `ProcessManager` real child POSIX `SIGSTOP`/`SIGCONT`/`SIGTERM`→`SIGKILL` tests + stale-PGID safety (`2.2`), `AnalyticsService` (`pandas`/`numpy` empty/single/multi-tool) (`2.4`), and `ExportService` JSON + CSV formula escaping (`2.6`).
- **Integration (`tests/integration/`):** `TaskRunner` Sequential chaining (including 0-asset fallback), Parallel concurrency, `<= 250ms` incremental commits + `DO UPDATE` enrichment, Pause/Resume + simulated restart checkpoint recovery (`2.3`); `ThrottledChartCoordinator` dark/light PNGs + debounce + terminal final render (`2.5`); DI providers (`2.7`) and lifespan seed/reconciliation/shutdown (`2.10`); REST API task creation for confirmed and unconfirmed projects with no authorization gate, `restart`, `409` concurrency, `ChartName` allowlist (`2.8`); SSE snapshot + backpressure (`2.9`); and `pages.py`/`partials.py` contracts via `tests/`-only `DictLoader` asserting `app/templates`/`app/static` remain untouched (`2.9`).
- **E2E (`tests/e2e/`):** Full Docker Compose (`--profile test`) with isolated `test-target` executing real `nmap`, `dirsearch`, `nuclei` (custom baked template), and `subfinder` (`test-target.invalid` lifecycle), verifying mid-scan DB commits, SSE events, dynamic PNG regeneration while `Running`, `Pause`→`Resume`, `Stop` partial preservation, Sequential chaining, Parallel mode, and JSON/CSV export (`2.11`).
- **Observability:** Structured JSON/key-value logging configured in `app/logging_config.py` / `app/main.py` (`2.7`, `2.10`) and verified via `pytest` `caplog` on state transitions (`2.1`), POSIX signals with `pid`/`pgid` (`2.2`), finding batch commit counts (`2.3`), and chart render durations (`2.5`).

## ADR

- **Decision:** Implement an in-process `asyncio` `TaskRunner` backed by `TaskStateMachine`, POSIX `ProcessManager` (`os.killpg` gated by in-memory ownership + per-step locks), short-lived `DO UPDATE` finding batches, a thread-offloaded `ThrottledChartCoordinator` writing atomic PNGs to `settings.CHARTS_DIR`, `sse-starlette` JSON SSE streams, and typed `Depends(get_templates)` FastAPI routers.
- **Drivers:** Real-time incremental visibility, warm `SIGSTOP`/`SIGCONT` Pause + restart-safe target checkpoint Resume, zero event-loop blocking, and 100% backend/UI filesystem isolation.
- **Alternatives considered:** Postgres `LISTEN/NOTIFY` outbox + lazy on-demand chart rendering (rejected due to DB write amplification and first-fetch render latency on live dashboards).
- **Why chosen:** Keeps signal control and live SSE fan-out fast inside `--workers 1` while protecting concurrency invariants via per-task/step locks, `Figure()` isolation, and `os.replace()`.
- **Consequences:** Single-replica `--workers 1` runtime (horizontal scaling deferred); `app/main.py` lifespan handles startup reconciliation and runner-reader/chart-draining shutdown. PostgreSQL remains the sole source of truth: in-memory SSE/chart work is a recoverable acceleration layer, not a durable outbox. Offset-page ordering is deterministic only for an unchanged dataset; reconnect/snapshot/polling recovers live inserts and dropped events. Chart PNGs are derived cache data under `/var/lib/recon/charts`, never UI-owned `app/static`.
- **Follow-ups:** Codex in Phase 3 using `impeccable` implements `app/templates/**` and `app/static/**` against these verified Phase 2 contracts.

## Read-only reporting contracts

- **Global and task scopes.** `/` uses a dedicated `DashboardAnalyticsSummary` with
  `scope_type="global"` and no UUID. It aggregates all committed findings across projects/tasks,
  includes severity/type buckets and chart series, and exposes all findings through a
  deterministic paginated list with an empty state. Existing `AnalyticsSummary` task/project
  contracts keep their required UUID. Global charts have their own `CHARTS_DIR/dashboard/{theme}`
  namespace. Successful finding writes and deletions invalidate the global chart view. This
  includes the cascade after a project deletion without requiring a subsequent write.
  `/tasks/{task_id}` loads task-only results and uses task SSE for live updates. A completed
  task displays its persisted results and final statistics on reload.
- **Task snapshot and ordering.** Each connection and reconnection emits `TaskSnapshotEvent`
  as its first SSE data event. The typed payload has task and steps, the complete ordered set of
  committed findings for that task, task analytics/chart series, cache metadata for available
  artifacts, `can_export`, and an integer `snapshot_cursor`. Use a single consistent read view.
  The snapshot boundary must be coordinated with commit and event publication so all
  display-affecting changes omitted by that view arrive with a cursor strictly greater than
  `snapshot_cursor`. A timestamp can accompany the cursor for display. The four delta event
  types carry ordered per-task cursors after commit or chart publication. Row 2.7 owns the
  read-side publication contract and reuses the data-commit seam delivered by 2.3. Row 2.9
  owns the snapshot payload and HTTP stream. Only task-scoped updates for the requested task
  enter that stream. On any connection restart the snapshot replaces the old view and cursor,
  including if the server cursor has
  restarted. The browser applies only cursors greater than its current cursor and uses finding
  IDs to replace upserts. Authoritative snapshot chart series come from the same view as the
  findings. The renderer records the input-data revision separately from each artifact's
  publication cursor and file version. Treat artifacts as pending when their input-data
  revision is older than the displayed chart data or its freshness cannot be proven.
  Release the snapshot database view before writing to a potentially slow client.
  Subscriber overflow that would drop any needed update forces reconnect and a new snapshot.
- **Export eligibility and cleanup.** `Completed`, `Stopped`, and `Failed` are eligible.
  `Pending`, `Running`, `Pausing`, and `Paused` return 409. A project applies the same rule
  to every child and exports an empty report when it has no tasks. Check eligibility and export
  rows in one consistent, read-only database view. Order by `(discovered_at DESC, id DESC)`.
  Updates after that view belong to a later request. A disconnect after a partial response
  closes the iterator, cursor and transaction and releases the connection by the time request
  cancellation unwinds, without draining the remaining rows. Phase 2 exposes typed
  `can_export` flags and publishes the current flag with each task-status delta so the
  button can update without reconnecting. Phase 3 consumes these flags and resets the
  display on receipt of `snapshot`.

## Task Rows

The named acceptance checks supplement the per-row `pytest`, `ruff`, and `mypy` checks in
[SPEC.md](../../SPEC.md#boundaries). Tests that write chart files inject a temporary
`CHARTS_DIR` before application or renderer construction and verify the application chart
directory stays untouched. Keep the existing disposable database guard and phase-close gate.

| ID | Repo | Deps | Risk | Task | Contract | Acceptance |
|---|---|---|---|---|---|---|
| 2.1 | app | 1.11 | ⚠ | Implement `app/orchestrator/state_machine.py` (`TaskStateMachine`) + `tests/unit/test_state_machine.py` | Enforces valid transitions across 7 states and an exhaustive child-to-parent rollup: no steps/all `Pending` → `Pending`; `Pausing > Running > Paused > Stopped > Failed`; sequential `Stopped`/`Failed` halts remaining `Pending` steps and rolls the parent to that halted state; otherwise any mixed `Completed`/`Pending` set with no active or halted state → `Running`; all `Completed` → `Completed`. Implements `allowed_actions(task_status, step_statuses)` and pins the shared structured-log keys used by `2.1`–`2.5` (`event`, `task_id`, `step_id`, plus row-specific fields) | `docker compose exec app pytest tests/unit/test_state_machine.py -v` covers every valid/illegal edge, empty/all `Pending`, `[Completed, Pending] -> Running`, halted sequential sets with remaining `Pending`, mixed parallel/sequential rollups, and `caplog` assertions for `event`, `task_id`, `step_id`, `from_status`, `to_status` |
| 2.2 | app | 1.11 | ⚠ | Implement `app/orchestrator/process_manager.py` (`ProcessManager`) + `tests/unit/test_process_manager.py` | Tracks `step_id → ActiveProcess(proc, pid, pgid, reader_task, lock)` as the signal/registry adapter while `TaskRunner` (`2.3`) solely coordinates lifecycle state. `pause_step` acquires the step lock, checks `proc.returncode is None`, awaits runner flush before `SIGSTOP`; warm `resume_step` requires a registry entry for the same live `Process`, `proc.returncode is None`, and the expected stored PGID before `SIGCONT` (never signals DB-only PGIDs), otherwise requests checkpoint recovery. Every natural/operator exit removes the registry entry under the step lock. `stop_step` sends `SIGTERM` → `asyncio.wait_for(proc.wait(), STOP_GRACE_SECONDS)` → `SIGKILL`; runner finalization then awaits `reader_task`. Logs use `event`, `step_id`, `pid`, `pgid`, `signal` | `docker compose exec app pytest tests/unit/test_process_manager.py -v` verifies real POSIX child `SIGSTOP`/`SIGCONT`, `SIGTERM`→`SIGKILL` reaping, registry cleanup on every exit, rejection of DB-only and stale registered entries without sending a signal, live-PGID checks, and `caplog` signal keys |
| 2.3 | app | 2.1, 2.2 | ⚠ | Implement `app/orchestrator/events.py` (`EventBus`) and `app/orchestrator/runner.py` (`TaskRunner`) + `tests/integration/test_task_runner.py` | `TaskRunner` is the sole lifecycle coordinator. Lock order is task → step → finding buffer; DB row locks/transactions are short and never held across `readline()`, signal, reader, or buffer waits. Operator intent is recorded before signals; exit callbacks arbitrate natural exit vs Pause/Stop, await reader drain and final finding commit, and cannot overwrite `Stopped`/`Paused` with late `Completed`. Parallel is bounded by `MAX_PARALLEL_STEPS`; Sequential chains `subfinder → nmap → dirsearch → nuclei` (subdomains→hosts and open HTTP ports `[80,443,8000,8080,8443]`→URLs, falling back to `task.targets` on 0 assets). Checkpoints are chunk-atomic: `completed_targets` advances only after successful target/chunk process exit; interrupted chunks remain in `remaining_targets` and rerun with dedup; `lines_processed` and optional `tool_resume_path` are persisted. Consumes `parse_line(...) -> list[FindingCreate]` and commits batches every `<=250ms` via Phase 1 `upsert_findings` (Python pre-dedup + monotonic `ON CONFLICT (task_id,dedup_key) DO UPDATE`); only after commit do injected sinks publish `new-finding` and dirty task/project charts. Task/step events publish after their state commit; terminal publication follows final finding/state commits, and an injected terminal sink drives `2.5` final rendering. Logs use `event`, `task_id`, `step_id`, `finding_count`. Supports `restart_task` (new `ScanTask` from `resolved_config`) and `reconcile_orphaned_tasks` (`Running`/`Pausing`→`Paused`, `pid=NULL,pgid=NULL`) | `docker compose exec app pytest tests/integration/test_task_runner.py -v` verifies chaining/fallback, parallel bounds, multi-port fan-out, pre-exit commits + `-v`/`-oG` monotonic enrichment, commit-before-publish/dirty ordering, Pause/Resume, Stop final reader drain + partial save with no late `Completed`, interrupted-chunk rerun without advancing completion, `lines_processed`/resume-path persistence, orphan reconciliation/resume without re-running `Completed` steps, separate `restart_task` semantics, and `caplog` batch keys |
| 2.4 | app | 1.11 | — | Implement `app/analytics/aggregator.py` (`AnalyticsService`), the dashboard summary in `app/schemas/analytics.py` and `tests/unit/{test_aggregator,test_schemas}.py` | Queries minimal projected scalar columns (excluding `raw_line`/`details`); uses `pandas.DataFrame` + `numpy` to produce `AnalyticsSummary` and plain-primitive chart series for `ScanTask` and `Project` (reporting both total and unique `dedup_key` project counts) and a dedicated global summary with no scope UUID, handling 0 findings cleanly | `docker compose exec app pytest tests/unit/test_aggregator.py tests/unit/test_schemas.py -v` passes on empty, single-tool, and multi-task datasets, asserting mixed-severity totals, a repeated dedup key across two tasks in one project, isolation from another project, system-wide severity/type counts across both projects, and zero global findings on an empty database |
| 2.5 | app | 2.4 | ⚠ | Implement `app/analytics/charts.py` (`ChartRenderer` + `ThrottledChartCoordinator`) + `tests/integration/test_charts.py`; verify the existing app service `CHARTS_DIR=/var/lib/recon/charts` in `docker-compose.yml` | Uses isolated `matplotlib.figure.Figure` (`Agg`, zero global `pyplot`) in `asyncio.to_thread` on plain projected inputs. Runtime files stay outside `app/templates`/`app/static` at `CHARTS_DIR/{scope}/{id}/{theme}/{chart}.png`; charts are derived cache data regenerable on demand. Per-scope single-flight locks + monotonically increasing generations prevent stale replacement; a global render semaphore bounds concurrent rendering to 1 while dirty flags coalesce queued work. Atomic `.tmp`→`os.replace()` writes cover all 4 charts × 2 themes for each task/project scope, including empty states. Global charts use the dedicated dashboard cache namespace and regenerate from current commits on demand. Separate render input-data revisions from publication cursors and file versions. Live renders coalesce (`>=2.0s` or `10` findings); terminal rendering starts only after final data commit, awaits earlier scope work, then replaces PNGs and emits `charts-updated` through the injected sink; `close()` drains all final renders. Logs use `event`, `scope_type`, `scope_id`, `duration_ms` | `docker compose exec app pytest tests/integration/test_charts.py -v` verifies the exact 4×2 PNG file set and PNG signatures for each scope, global chart regeneration after changed persisted data, input-data revision attached to artifacts (even when older work publishes late), burst coalescing, a nonterminal update below the finding threshold rendered when the time threshold elapses during idle, max concurrent render count 1, deliberately out-of-order generations cannot overwrite newer PNGs, terminal render after final commit, `close()` drain, non-blocking event loop, `st_mtime_ns` cache versions, no files under `app/templates`/`app/static`, and `caplog` render keys |
| 2.6 | app | 2.4 | ⚠ | Implement `app/analytics/exporter.py` (`ExportService`) + `tests/unit/test_exporter.py` | Streams structured JSON and RFC 4180 CSV (neutralizing leading `=`, `+`, `-`, `@`, `\t`, `\r`) for task/project scopes admitted by the terminal-only gate, using a consistent ordered read and cancelling the iterator without consuming the remaining rows on disconnect | `docker compose exec app pytest tests/unit/test_exporter.py -v` verifies schema fidelity, empty-set headers, CSV formula-injection escaping, deterministic row order, and resource finalization when a partially consumed generator closes |
| 2.7 | app | 2.3, 2.5, 2.6 | ⚠ | Implement `app/logging_config.py` (structured logging), `app/api/deps.py` (`get_db`, `get_runner`, `get_event_bus`, `get_chart_coordinator`, `get_templates`), `tests/unit/test_deps.py`, and `tests/integration/test_runtime_wiring.py`; define the ordered read-side delta envelope and task-status eligibility in `app/schemas/analytics.py` and update its unit tests | Configures JSON/KV formatting without renaming the log keys pinned in `2.1`–`2.5`. DI providers wire the concrete integration seam backed by `app.state`: runner finding commits → `EventBus.new-finding` + task/project chart dirty marks and global chart invalidation; committed transitions → `task-status`/`step-status`; terminal finalization → awaited final chart renders → `charts-updated`. Owns ordered read-side publication and the snapshot boundary through the existing commit seam, assigns per-task cursors, and emits authoritative `can_export` with task-status deltas. Providers do not import unbuilt routers or create `app/templates`/`app/static` files | `docker compose exec app sh -c "pytest tests/unit/test_deps.py tests/unit/test_schemas.py tests/integration/test_runtime_wiring.py -v && ruff check app/logging_config.py app/api/deps.py && mypy app/logging_config.py app/api/deps.py"` exits 0; the integration test commits real findings/transitions and proves DB-commit-before-event ordering, both chart scopes dirtied, terminal final render before `charts-updated`, and typed payload delivery to an in-process subscriber. Verify revision/cursor order across concurrent display commits and snapshot read, task isolation, eligibility payloads, and global invalidation for finding writes (row 2.9 verifies HTTP SSE) |
| 2.8 | app | 2.7 | ⚠ | Implement REST & export routers `app/api/{projects,templates,tasks,analytics}.py` (importing `ChartName` from `app/models/enums.py` / `app/schemas/analytics.py`) and write `tests/integration/test_rest_api.py` | Implements all `SPEC.md` §5 `/api/**` routes; creates tasks for any existing project regardless of stored `authorized_confirmed` and starts them immediately (user-approved 2026-12-15 revision: no authorization gate, no authorization endpoint); freezes `resolved_config` before spawning `TaskRunner`; handles task- and per-step Pause/Stop/Resume through runner locks (`409` on invalid state) and implements `restart`. Uses canonical `ChartName` (`port_distribution`, `severity_breakdown`, `discoveries_by_tool`, `discovery_timeline`), with optional `.png` normalization. Chart responses serve only `CHARTS_DIR` through the documented task/project and global dashboard API routes, rebuilding missing or stale artifacts from persisted findings. Verify scope existence before using cached files. Treat persisted chart files from a prior application process as unverified until regenerated. Produce empty-state PNGs for existing scopes or a global dashboard with no findings. Both report endpoints enforce terminal eligibility before response headers and hold a consistent read across the eligibility check and streamed rows. Two-step active-project deletion (**D1**): `DELETE /api/projects/{id}` (`force: bool = False`) rejects with `409 Conflict` returning `{detail, active_task_count, active_task_ids}` when any child task is nonterminal or any live process is registered; `DELETE /api/projects/{id}?force=true` acquires project task locks, stops all active tasks/subprocesses, awaits runner/reader/finding/chart finalization, then cascade-deletes (`204`) leaving zero live processes or late writes targeting cascaded rows. Successful project deletion invalidates dashboard charts after its cascade commits | `docker compose exec app pytest tests/integration/test_rest_api.py -v` covers every project/template CRUD route; task create/list/get/restart; task-level and per-step Pause/Stop/Resume including concurrent `409`; task creation for both confirmed and unconfirmed existing projects with no authorization gate; both analytics summaries; all 4 `ChartName` values with/without `.png` for both scopes plus traversal rejection, populated and empty cache misses, a persisted stale PNG after restart, and missing/deleted IDs returning 404 without generating or serving a PNG; global analytics and chart routes (empty and multi-project), including a pre-rendered global chart refreshed after deleting one contributing project while a second remains and no later findings are written; both JSON and CSV with the task state matrix and project eligibility cases (mixed, all terminal, empty); a write after the report read boundary excluded from the current report; real HTTP client disconnect after one streamed chunk releases the iterator, cursor, transaction and pooled connection before a follow-up export; and both default `409` active-deletion rejection and `?force=true` stop→await→cascade deletion |
| 2.9 | app | 2.7 | ⚠ | Implement `app/api/partials.py` (SSE `/stream` + `/status`, `/findings`, `/charts`) and `app/api/pages.py` (5 page routes), add `TaskSnapshotEvent` and update typed display schemas and unit tests, and add `tests/integration/test_ui_contracts.py` | Subscribe before reading the task snapshot and apply the documented commit/publication boundary. Emit the committed `snapshot` first on each connection, then only newer cursor-bearing updates for that task using the row 2.7 ordered envelope. If overflow can miss any required update, disconnect for a full reset. Dashboard and task view models expose their distinct read scopes; task and status contexts expose `can_export`, and project detail exposes project export eligibility. `/findings` uses `(discovered_at DESC,id DESC)` page pagination: repeated requests over an unchanged dataset have deterministic order/page boundaries, and new inserts are observed on a refreshed page 1 (no unsupported cross-offset no-skip guarantee). `/charts` uses the documented task/project API URLs with `?v=<final_png_st_mtime_ns>`; polling/snapshots recover every dropped event. `pages.py` renders via `Depends(get_templates)` & `app/schemas/ui.py`, raises `HTTPException(status_code=404)` (no `404.html`), and creates **0 files in `app/templates/**` or `app/static/**`** | `docker compose exec app pytest tests/integration/test_ui_contracts.py tests/unit/test_schemas.py -v` verifies a first-frame full snapshot at initial connect, reconnect and server restart; coordinated writes before, during and after the snapshot yield convergent findings/chart data with no lost committed update or duplicated finding; overflow including non-finding-only queues forces reset; global empty and multi-project pages, task-only rendering before/after completion and reload, task-status deltas updating export eligibility without reconnect, pending charts rejecting late artifacts for older input revisions, and a representative large complete snapshot that releases the DB view before sending to a slow client; tool, severity, and query filters alone and combined, task isolation, filtered pagination metadata, deterministic unchanged-dataset pagination and refreshed-page-1 insertion behavior, exact chart URL/cache version, all 5 page & 3 partial contexts via tests-only `DictLoader`, `404`, and zero UI-owned files |
| 2.10 | app | 2.8, 2.9 | ⚠ | Expand Phase 1 `app/main.py` (`create_app`, lifespan startup `seed_preset_templates` + `reconcile_orphaned_tasks`, shutdown runner `stop_all`/finalization + draining chart coordinator close, `StaticFiles(directory="app/static", check_dir=False)`, `include_router` for all `2.8`/`2.9` routers) + `tests/integration/test_app_lifespan.py` | Expands Phase 1's minimal `/health` `app/main.py` bootstrap to mount all REST, partial, and page routers on `app.main:app`; sets the Compose host publication for the app to loopback before exposing Phase 2 routes; boots cleanly with zero files in `app/templates` or `app/static`; startup seeds presets & clears stale `Running`/`Pausing` rows (`pid=NULL,pgid=NULL`). Shutdown goes through `TaskRunner`: records Stop intent, terminates groups, awaits every reader/final DB callback and terminal state publication, then drains final chart renders before coordinator close | `docker compose exec app pytest tests/integration/test_app_lifespan.py -v` verifies route registration for every `/api/**`, `/partials/**`, `/`, and `/health` path (page rendering itself remains covered by `2.9` tests-only `DictLoader`), startup seed, orphan reconciliation, reader/final-commit completion before shutdown, final chart drain, clean process teardown, and structured logging. Verify the resolved Compose app port binds only to host loopback to enforce the SPEC's local-operator boundary |
| 2.11 | app | 2.10 | ⚠ | Add `test-target` HTTP fixture (`tests/e2e/test_target_server/` + `docker-compose.yml` `profiles: ["test"]` service), real-tool E2E suite (`tests/e2e/test_recon_e2e.py`), and `tests/integration/test_runtime_source_gate.py` | `test-target` has a healthcheck plus deterministic known paths, status codes, headers, and a local nuclei-marker template. Per-tool workloads include a generated local slow-path wordlist with bounded request rate for dirsearch/nuclei and a broad local `-T2` port range for nmap; every lifecycle case waits on an observable output/request barrier and asserts the process is still alive before Pause/Stop (bounded timeout and premature exit are failures, never skips). Expected findings/export rows are pinned; waits use readiness + bounded polling, not fixed sleeps. Real `subfinder` exercises lifecycle against `test-target.invalid`. Cases cover mid-run commits, SSE, dynamic PNGs while `Running`, Pause→Resume, Stop partial save, Sequential chaining, Parallel, `?force=true` project deletion, and exports; the case list is handed to `e2e-tester` as its brief. Tests run against isolated `TEST_DATABASE_URL`. The source-gate test rejects `unittest.mock`/`mock` imports and dry-run scanner branches under `app/` | `docker compose --profile test up -d --build && docker compose exec app alembic upgrade head && docker compose exec app sh -c 'python -c "import os; u=os.environ.get(\"TEST_DATABASE_URL\",\"\"); d=os.environ.get(\"DATABASE_URL\",\"\"); assert u and d and u!=d and u.endswith(\"_test\")" && alembic -x db_url="$TEST_DATABASE_URL" upgrade head && pytest -v -ra -o xfail_strict=true --junitxml=/tmp/phase2.xml && python -c "import xml.etree.ElementTree as ET; r=ET.parse(\"/tmp/phase2.xml\").getroot(); assert sum(int(s.get(\"skipped\",\"0\")) for s in r.iter(\"testsuite\")) == 0" && ruff check app tests && mypy app'` exits 0; captured output also contains zero XFAIL/XPASS, `test_runtime_source_gate.py` passes, and all E2E cases produce evidence |

## Review

### Antigravity Rounds 1–2

- **Round 1 (Architect & Critic) findings checked and applied:**
  - *Confirmed (Critic #1):* Replaced out-of-scope Celery/Redis & invalid end-of-scan alternatives in `Viable Options` with `EventBus` + throttled background rendering vs PostgreSQL `LISTEN/NOTIFY` outbox + lazy on-demand rendering.
  - *Confirmed (Critic #2, #3, #7, #13, Architect #7, #9):* Added `StaticFiles(..., check_dir=False)`, startup preset seeding, shutdown process cleanup, `authorized_confirmed` gate, `ChartName` enum with `.png` normalization & lazy empty-state PNGs, stable `(discovered_at DESC, id DESC)` pagination, and `404` error handling.
  - *Confirmed (Critic #8, Architect #1):* Resolved `new-finding` vs `finding-row` to `new-finding` JSON payloads across `SPEC.md` and `2.9`, with initial SSE snapshot and bounded non-blocking `put_nowait` backpressure.
  - *Confirmed (Critic #10, #11, Architect #5, #6):* Added child-to-parent rollup precedence & `allowed_actions(task_status, step_statuses)` (`2.1`), `ProcessManager` in-memory-only `SIGCONT` check & `proc.wait()` `SIGTERM`→`SIGKILL` reaping (`2.2`), flush-before-`SIGSTOP` handshake, Sequential 0-asset fallback, per-target checkpointing, `SELECT ... FOR UPDATE` locks, `POST /api/tasks/{id}/restart`, and `pid=NULL, pgid=NULL` startup reconciliation (`2.3`).
  - *Confirmed (Critic #12, #13, Architect #8, #9):* Added structured logging + `caplog` checks across `2.1`, `2.2`, `2.3`, `2.5`, `2.7`; clarified `AnalyticsService` projected columns (`2.4`); scoped `subfinder` E2E to `test-target.invalid` lifecycle while `nmap`/`dirsearch`/`nuclei` hit `test-target`; added SSE verification and `docker compose exec app` to Acceptance commands.
- **Round 2 (Architect & Critic) defects checked and applied:**
  - *Confirmed (Architect #2):* Added explicit `Pending` handling in `TaskStateMachine` rollup (`2.1`) and clarified `HTTPException(status_code=404)` (no undocumented `404.html` template) in `2.9`.
  - *Confirmed (Critic New Issue B):* Split `app/api/deps.py` + `app/logging_config.py` (`2.7`, `Deps: 2.3, 2.5, 2.6`) ahead of parallel `2.8` (REST routers) & `2.9` (partials/pages), and moved `app/main.py` (`include_router` + lifespan + `test_app_lifespan.py`) into `2.10` (`Deps: 2.8, 2.9`) ahead of `2.11` (E2E).

### Claude Code independent review — Round 1

Both reviewers inspected the same pre-revision snapshot. Verdicts: Architect **REJECT**; Critic **REJECT / changes requested**. Each finding below was checked against its cited `SPEC.md`, plan, convention, or repository-state evidence.

#### Architect

- **A1 blocker — Confirmed:** `[Completed, Pending]` had no rollup result; `2.1` now maps it to nonterminal `Running` and names the test.
- **A2 blocker — Confirmed:** `SPEC.md:254-259` drains/waits in the scanner generator and accepts signal exit codes, while the plan split finalization; `2.2`/`2.3`/`2.10` now define runner-owned intent, lock order, reader drain, final commit, and shutdown arbitration.
- **A3 major — Confirmed:** registry presence alone did not prove liveness; `2.2` now requires live process identity/return code/PGID, locked exit removal, and stale-entry tests.
- **A4 major — Confirmed:** streamed findings do not prove target completion; `2.3` now makes checkpoints chunk-atomic after successful process exit and reruns interrupted chunks with dedup.
- **A5 major — Confirmed:** no contract ordered DB commits before events/dirty marks; `2.3`/`2.7` now pin post-commit publication and terminal ordering.
- **A6 major — Confirmed:** snapshot subscription and non-finding queue overflow could lose terminal state; `2.9` now specifies subscribe-first sequencing and forced reconnect with a fresh snapshot.
- **A7 major — Confirmed:** atomic rename does not prevent stale render replacement; `2.5`/`2.10` now require bounded single-flight/generation checks and draining close.
- **A8 major — Confirmed; decision required:** cascading deletion during active work is unsafe (`SPEC.md:153`, Phase 1 `1.3`); semantics are **D1**, blocking `2.8` until chosen.
- **A9 major — Confirmed; partly decision-gated:** lifecycle timing lacked deterministic barriers and plain full-suite `pytest` lacks the profile target; `2.11` now pins readiness/workload/liveness checks, while command reconciliation is **D2**.

#### Critic

- **C1 blocker — Confirmed:** commit→event/chart and terminal-render wiring had no owner; `2.3`/`2.7` now name the sinks, providers, and integration evidence.
- **C2 major — Confirmed (key-contract portion):** early rows asserted unstructured `caplog` keys; `2.1`–`2.5` now pin keys and `2.7` formats them without renaming. A formatter itself is not required for `caplog` to inspect `LogRecord` fields.
- **C3 major — Confirmed:** `ChartName` had no explicit owner/values; `2.8` now places it in `app/schemas/analytics.py` with all four values and suffix checks.
- **C4 major — Confirmed:** `2.11` did not build/start/migrate the full stack; the proposed command now does, pending **D2** spec reconciliation.
- **C5 major — Confirmed:** exit code 0 alone does not prove no skips/mocks; `2.11` adds JUnit skipped=0, strict xfail, output, and application-source gate evidence.
- **C6 major — Confirmed (acceptance ambiguity):** mounted `/` could be read as live rendering without templates; `2.10` now explicitly asserts route registration while `2.9` owns `DictLoader` rendering.
- **C7 major — Confirmed:** chart location/URL/version were unpinned; `2.5` sets `/var/lib/recon/charts`, `2.8` serves only through API routes, and `2.9` uses final-PNG `st_mtime_ns`.
- **C8 major — Confirmed:** route acceptance omitted per-step controls and both analytics/chart/export scopes; `2.8` now enumerates them.
- **C9 major — Rejected as a decision gate:** the plan explicitly selects new-task restart, rollup, `409`, and drop semantics for user plan approval; `SPEC.md:114` permits new-run restart and does not require a second clean-reset mode. No silent executor choice remains.
- **C10 minor — Confirmed:** `SPEC.md:91` also names lines processed/tool resume path; `2.3` now persists and tests them.
- **C11 minor — Rejected as stated:** no-duplicate/no-skip across live offset pages is not a `SPEC.md` guarantee and cannot be promised by ordering alone; `2.9` instead makes unchanged-dataset ordering, refreshed-page-1 insertion, and chart mtime assertions concrete.
- **C12 minor — Confirmed:** “all 4 dark/light” was ambiguous; `2.5` now requires exactly 4 charts × 2 themes for each scope.
- **C13 minor — Confirmed:** restart/recovery was ambiguous; `2.3` now separately asserts orphan recovery and `restart_task`.
- **C14 minor — Confirmed (documentation gap):** orchestration conventions already route E2E to `e2e-tester`; `2.11` now explicitly turns its case list into that brief.
- **C15 minor — Rejected:** the `422` consent gate is an explicit new plan contract tied to the specified `authorized_confirmed` field, not a silent break of an existing documented response; plan approval decides it.

Round 2 revisions applied per user decisions **D1** (two-step `409` → `?force=true` project deletion) and **D2** (`--profile test` full-suite command reconciled in `SPEC.md`), plus alignment with Phase 1's `parse_line(...) -> list[FindingCreate]` and `upsert_findings`.

### Codex independent review — Round 1

Fresh Codex Architect and Critic contexts reviewed the same plan snapshot
(`73e9306c2e62d229325bbd9e6719eb787b622feb21c836dff196aa904cd776d5`) and spec
(`d4c34e64bfb501bfe6fc6b247afda729b5a5f6ca2ac4fc1894dd7ad045e4a1b9`).
Both returned **changes requested**. Review covered local deployment boundaries,
stored findings, analytics, exports and read-only display contracts. Scan automation
and live-tool E2E were outside the review coverage. No phase execution occurred.

| Finding | Severity | Verdict | Evidence and disposition |
|---|---|---|---|
| CR1–1 Dashboard analytics scope | Blocker | Confirmed, open | `SPEC.md:138` requires a dashboard summary and chart URLs at `/`. `app/schemas/ui.py:16–25` requires both fields, while `app/schemas/analytics.py:22–33` and `tests/unit/test_schemas.py:762–766` restrict the summary to task/project scopes, and `SPEC.md:158–160` exposes task/project chart routes. Resolve D3, then verify empty and multi-project databases. |
| CR1–2 Local-only host exposure | Blocker | Confirmed, addressed in plan | `SPEC.md:373` excludes authentication in local operator mode. The current Compose mapping at `docker-compose.yml:34–35` leaves the host address unspecified. Row 2.10 now requires and checks loopback host publication. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/#setting-the-default-bind-address-for-containers) |
| CR1–3 Initial and reconnect SSE frames | Major | Confirmed, open | Row 2.9 promises a snapshot and suppression of covered updates, but `SPEC.md:147` and `app/schemas/analytics.py:36–75` define only the four existing event payloads. Specify initial/reconnect frames and what the snapshot is guaranteed to cover. Check controlled interleavings on either side of the snapshot so a committed display update cannot be missed. Public event or schema changes require approval. |
| CR1–4 Chart cache recovery and isolation | Major | Confirmed, addressed in plan | Row 2.8 originally rendered an empty chart on a cache miss despite PostgreSQL being authoritative. `docker-compose.yml:31–33` also persists existing files, and `tests/conftest.py:81–83` redirects only the database. Rows 2.5/2.8 and the common test gate now cover missing and stale files, nonexistent scopes, and a temporary chart directory. |
| CR1–5 Export consistency | Major | Confirmed, open | Row 2.6 checks shape and escaping but leaves the meaning of “complete ... matching PostgreSQL state” in `SPEC.md:367` undefined during concurrent changes. Document the consistency and ordering guarantees and verify them, including resource cleanup on client disconnect. |
| CR1–6 Check and dependency coverage | Major | Confirmed, addressed in plan | `SPEC.md:347` requires per-row checks. Row 2.7 now verifies in-process delivery and row 2.9 retains HTTP SSE verification. Row 2.4 adds explicit aggregate values and project isolation; row 2.5 adds the quiet-tail chart check from `SPEC.md:125`. |
| CR1–7 Findings filtering gate | Minor | Confirmed, addressed in plan | `SPEC.md:149` and `app/schemas/finding.py:51–58` require filter and pagination parameters. Row 2.9 now checks filtering, task isolation and filtered pagination metadata. |

### Codex independent review — Round 2

Both prior reviewers verified the same amended plan
(`f5859391ab63a2d79c31c6da8e0edfc7f73c399edc985344ef05e6b10edaba08`) and spec
(`0c9ba43a85151d7c77cdc7cad63b541bf889fa94741e82209ee7cafba7a2d224`).
They found the Round 1 decisions covered and returned **changes requested** for gaps in
the revised contracts. The following edits address their confirmed findings. This round's
independent verdict applies to the cited snapshot, before these edits.

| Finding | Severity | Verdict | Evidence and disposition |
|---|---|---|---|
| CR2–1 Global chart invalidation on deletion | Major | Confirmed, amended | `app/models/finding.py:43–53` cascades finding deletion, but the reviewed rows did not own global invalidation at that boundary. Rows 2.7/2.8 name finding writes and successful project deletion, with a chart refresh check against the surviving project. |
| CR2–2 Ownership of ordered display events | Major | Confirmed, amended | The amended snapshot contract required a shared boundary, but only row 2.9 named the new event schemas. Row 2.7 owns task delta cursors and the ordered read-side publication contract at the row 2.3 seam. Row 2.9 owns HTTP snapshot serialization and task-only filtering. |
| CR2–3 Export eligibility during live updates | Major | Confirmed, amended | `app/schemas/analytics.py:36–43` has no existing eligibility field for task-status events. Rows 2.7/2.9 specify delivery and verification of `can_export` on a status change without reconnecting. |
| CR2–4 Chart input revision vs file publication | Major | Confirmed, amended | Rows 2.5/2.9 originally used file versions for display without identifying the data used for rendering. Metadata now carries the input-data revision and tests cover late stale artifacts. |
| CR2–5 Export risk and snapshot resource lifetime | Minor | Confirmed, amended | Row 2.6 now carries `⚠` for consistency and cancellation. Row 2.9 adds a large task snapshot check and requires releasing the read view before transport waits on the client. |

### Final independent review — Wave A

The Architect and Critic independently checked the same locked plan
(`63cfa9d164128f0a8e7dbccea97257da3529fb3a4af5cdceb009dc06541bb51b`) and spec
(`22f7b3736ce044d3cd450fdb1843d5b036c64752a92ed0fb06adf60e3ea67f2e`).
Both passed row 2.4 and verified that the read-side CR2 amendments identify owners and checks.
The finding model exposes the projected columns and allows the same dedup key in multiple tasks.
The existing task/project summary retains UUIDs. The dedicated global summary has no scope UUID.
The review assessed read-only reporting contracts. That review covered only row 2.4. The user subsequently approved the remaining plan.

## Open Decisions

- [x] **D1 — Active project deletion (User confirmed):** Default `DELETE /api/projects/{id}` rejects with `409 Conflict` (`{detail, active_task_count, active_task_ids}`); `DELETE /api/projects/{id}?force=true` stops active tasks/subprocesses, awaits finalization, then cascade-deletes.
- [x] **D2 — Full-suite entrypoint vs profile-scoped E2E target (User confirmed):** `SPEC.md` updated so `docker compose --profile test up -d --build` + migrations precedes the unfiltered zero-skip `pytest` gate against isolated `TEST_DATABASE_URL`.

- [x] **D3 — Global dashboard and task detail (user confirmed):** `/` aggregates all projects
  and tasks. `/tasks/{task_id}` renders its own live and persisted final results.
- [x] **D4 — SSE reset (user confirmed):** Every connect/reconnect sends a committed `snapshot`
  first. The browser resets its display and applies only events newer than its cursor.
- [x] **D5 — Terminal exports (user confirmed):** Eligible tasks export final persisted results.
  Ineligible requests receive 409, the UI disables download, and HTTP disconnect cancellation
  promptly releases resources. A project report follows the same rule for every child task.
- [x] **D6 — Task creation authorization gate removed (user approved 2026-12-15):** The original
  row 2.8 `422` rejection unless `project.authorized_confirmed is True` is revised at user
  direction. Creating a task for any existing project immediately starts the scan. No
  authorization endpoint or project-page control is added, and project metadata APIs keep the
  stored flag display-only. `SPEC.md` and row 2.8 acceptance/tests reflect this revision.

### Row 2.8 REST lifecycle contract (pinned 2026-12-15)

- **Write-origin guard.** Extend the existing loopback/same-origin write middleware (keep the
  installed `ProjectRecordWriteAccessMiddleware` class name for existing contract checks) to
  cover every unsafe `/api/**` method (`POST`, `PATCH`, `PUT`, `DELETE`): exactly one loopback
  `Host`, matching `Origin` when present, and `Sec-Fetch-Site` in `{same-origin, none}` when
  present; `403` before routing/session work with no DB mutation. `GET`/`HEAD` pass unchanged.
  Cover project, template, task-create and task/step-control writes.
- **Templates CRUD.** `GET /api/templates` → `200 list[TemplateRead]` ordered `(name, id)`;
  `POST /api/templates` strict JSON (`extra="forbid"`) `name` 1–120 chars without NUL and
  `tool_configs: ToolExecutionConfig` → `201 TemplateRead` with `is_preset=false`; duplicate
  name → `409`; `PATCH /api/templates/{id}` partial strict JSON (`name`, `tool_configs`),
  explicit null/unknown fields `422`, unknown id `404`, duplicate name `409`, `200 TemplateRead`,
  `is_preset` immutable; `DELETE /api/templates/{id}` → `204`, unknown `404`, task references
  keep frozen `resolved_config` with `template_id` nulled by the FK. All templates (preset or
  custom) are editable/deletable; missing presets reseed at next startup.
- **Task creation and launch.** `POST /api/projects/{project_id}/tasks` accepts strict JSON
  (`extra="forbid"`) with `name` 1–200 chars without NUL, required stored `template_id` (422 if
  missing/null), non-empty `targets: list[str]` without NUL, `execution_mode` canonical
  `sequential|parallel`, `chain_discovered_assets: bool`, and optional `tool_overrides`
  mapping canonical `ToolName` keys to complete `ToolConfigItem` values. `authorized_confirmed`
  and other extra fields are rejected (`422`) and never gate creation. `404` for missing
  project/template; `422` for invalid payload/config or zero enabled tools. Freeze
  `resolved_config` (stored template config with complete per-tool overrides) before any
  process spawn, create the `Pending` `ScanTask` and canonical enabled `TaskStep` rows
  (`subfinder, nmap, dirsearch, nuclei` order, `input_targets=targets`, empty checkpoints) in
  one commit, then call `runner.launch_task(task_id)`. Return `201 TaskRead` only when launch
  returns `OK`; if launch fails, mark the created task `Failed` with the error (no orphan
  `Pending` task) and return `500 {"detail": ...}`.
- **Task list/get.** `GET /api/projects/{project_id}/tasks` → `200 list[TaskSummary]` ordered
  `(created_at DESC, id DESC)`, `404` unknown project. `GET /api/tasks/{task_id}` → `200
  TaskRead` with finding count, `404` unknown task.
- **Task actions.** `POST /api/tasks/{id}/{pause,stop,resume}` call the runner method and map:
  `OK` → `200 TaskRead` (including runner-idempotent already-paused/stopped results),
  `NOT_FOUND` → `404`, `INVALID_STATE` → `409 {"detail": ...}`, `STOP_INCOMPLETE` or
  `RECOVERY_REQUIRED` → `500 {"detail": ...}`. `POST /api/tasks/{id}/restart` calls
  `runner.restart_task(task_id)` (`TaskNotFoundError` → `404`, `InvalidTaskOperationError` →
  `409`, which rejects non-terminal/non-halted tasks), then immediately calls
  `runner.launch_task(new_task_id)` with the same failure policy as creation; `201 TaskRead`
  returns the launched new task while the old task remains unchanged/terminal. Tests assert the
  restarted task actually enters `Running` (or completed/failed naturally) and exposes server
  actions.
- **Step actions.** `POST /api/tasks/{task_id}/steps/{step_id}/{pause,stop,resume}` call the
  runner step methods with the same outcome mapping (`OK` → `200 StepRead` including server
  `allowed_actions`, `NOT_FOUND` → `404` for missing task or step/step-task mismatch,
  `INVALID_STATE` → `409`, incomplete/recovery failures → `500`). Task-level rollup changes
  remain observable through status/snapshot/SSE.
- **D1 project deletion.** `DELETE /api/projects/{id}` without force (`force: bool = False`)
  returns `404` if missing; returns `409` with top-level JSON
  `{"detail": "...", "active_task_count": n, "active_task_ids": [...]}` (deterministic sorted
  UUID strings, union of nonterminal `Pending|Running|Pausing|Paused` child tasks and tasks
  owning any registered live process) when active work exists; otherwise cascade-deletes
  `204`, including projects with only terminal children/findings. `?force=true` stops all
  active child tasks through the runner, awaits reader/final finding commits, terminal
  publication and finalization, serializes against concurrent creation with project/task locks,
  retries bounded if new active work appears, refuses (`500`, no deletion) if any process/
  task stop remains incomplete or live, then cascade-deletes `204` leaving zero live processes
  or late writes targeting cascaded rows; after the cascade commits it invalidates dashboard
  charts. Existing passive project-slice tests that rejected any child task or forbade `force`
  are reconciled to D1 and the full route surface, preserving write-guard and rejected-write
  DB-unchanged assertions. Cover global chart refresh after deleting one contributing project
  while another remains with no later findings.

## As Built

The narrower standalone Stop/save operation passed independent review. It stops a directly
owned fixture child, drains its received output before persistence, and reports only started
step outputs. A failed write keeps the batch for retry. Guarded Docker verification covered
four new tests, with scoped Ruff lint/format and mypy also passing. The isolated H3 suite
previously passed ten Docker tests. See `docs/build-status.md` for failure and cancellation
evidence. These results do not close row 2.3 or verify production runner cadence. The passive
Pending Review list passed independent review with 16 guarded Docker tests and scoped
Ruff/mypy. The app mount also passed independent review and 16 guarded Docker tests.
The recreated container serves the route with the effective `127.0.0.1:8000` binding.
The three read-only analytics routes are live on the same loopback app after independent
review, with 28 guarded Docker tests, Ruff and mypy passing. Standalone structured logging
passed independent review and 20 Docker tests, including the regression for colliding
exception keys. Startup wiring remains open. The terminal-only task and project export
GETs are live on loopback after independent review and 50 combined Docker tests. A real
HTTP disconnect regression passed independent review, including five guarded Docker runs
on the revised test and a fragmented-stream probe. Stored-findings pagination passed
independent review and seven guarded Docker tests, Ruff, and mypy. The task findings
partial passed independent review with 12 guarded Docker tests, including read-only snapshot
release before rendering. The stored task status partial passed independent review with 27
guarded Docker tests and a direct render of the existing Phase 3 template. The standalone
project and template page contracts passed independent review with 10 guarded Docker tests.
Production template registration and Phase 3 live integration still await the backend handoff.

The standalone stored PNG chart routes and bounded freshness cache passed independent
review, 34 guarded Docker tests, Ruff and mypy. The chart mount and structured startup logging
passed independent review, then a local container smoke check confirmed ten GET routes and a
dashboard PNG. Live chart publication remains pending. Freshness metadata is bounded per
process. Database projection, temporary sorting and renderer-owned storage have separate costs.
The standalone dashboard reader passed independent review and 23 guarded Docker tests.
The project detail reader also passed independent review and three guarded Docker tests.
Independent review passed task-detail/findings refresh parity (23 guarded Docker tests) and
stored chart metadata (36 chart tests). The dashboard/project adapters passed independent
runtime review and a fresh public view-model review (161 guarded Docker tests, scoped Ruff/mypy
and rendering through the actual staged templates). Task chart and status-count parity
passed independent review with 81 guarded Docker tests, Ruff lint and mypy. The task chart
HTML partial passed independent review with 39 guarded Docker tests and a render of the
actual staged template. The task detail page passed fresh review with 190 guarded Docker
tests, scoped Ruff/mypy and the staged task and findings templates. Full-app mypy remains
blocked by three existing `_save_step_progress` references in the runner. The public status
and charts partial models passed fresh review with 230 guarded Docker tests and eight actual
staged-template renders. The five read-only pages, three partials and `/static` mount are
registered in the app source and passed fresh review with 40 guarded Docker tests. The existing
loopback process still serves the prior route surface. The passive stream payload models passed
cross-runtime review with 263 carried-forward Docker tests and 15 replayed events. The stored-task
snapshot reader passed independent review with 13 guarded Docker tests. The isolated HTTP
transport passed independent review with 274 guarded Docker tests and additional ASGI probes.
The passive feed for coordinated stored/imported writes and chart metadata adapter are in
progress. Production feed integration, stream acceptance and the live handoff remain open.

Row 2.1 is complete through the pinned Claude Code DeepSeek worker. A fresh Codex reviewer
independently passed 248 Docker tests, focused Ruff/mypy and additional ordered rollup/action
probes (2,801 child-state tuples; 19,607 parent/action combinations). Recovery/finalization
edges and action vocabulary are recorded in `docs/build-status.md`. No findings remain.
Row 2.5 is complete after independent review found and verified repairs for cancellation
ownership and source revision relabelling. The fresh Docker re-review passed 26 tests,
focused Ruff/mypy and independent gated-thread/freshness probes. Worker-owned thread locks
retain capacity-one render protection through real file/metadata publication even if an
async caller cancels. Runtime must await coordinator close (or renderer drain for direct
usage). Stale final sources raise a retryable error rather than inventing a current revision.
Row 2.2 is complete: independent 25-test Docker gate, Ruff/mypy (module and tests), and real
group/cancellation/backpressure/retry probes pass. Manager success means leader and owned
group teardown; `transport_pending` is advisory and row 2.3 owns final reader/finding drain.
Unknown group ownership remains registered for retry until absence is proven.
Row 2.6 is complete after independent review verified
33 Docker tests, focused Ruff/mypy and real PostgreSQL resource/race probes. Exports use
bounded streaming and a response-owned cleanup adapter; cancellation unwinds only after
cursor, transaction and session release. REST integration must return `download.as_response()`.

Wave A (row 2.4) is complete. The approved `gpt-6.2-sol` fallback at medium effort implemented the
read-only task, project and global analytics and the UUID-free dashboard summary. Timeline
buckets use populated UTC days. The global unique count deduplicates findings within each project.

A fresh Codex reviewer ran the focused Docker gate against the disposable test database.
All 132 tests passed, Ruff passed, and mypy passed for 32 files. The installed SQLAlchemy emits
eight nonblocking deprecation warnings for `.tuples()`. Phase approval covers row 2.4.

Row 2.3 closed on 2026-12-15. `_save_step_progress` flushes buffered findings and persists
checkpoint progress at the configured interval (200 ms effective cap) and reader EOF; the
runner also retains batches across failed/cancelled flushes, distinguishes persistence from
post-commit publication errors, performs owned-group teardown and honest failure reporting
through Stop/reader/publication/wait paths, retries terminal publication once, and preserves
original failure causes on resume and terminal rows. Fresh independent review passed 40 runner
integration tests plus 29 EventBus/ProcessManager tests, focused Ruff/mypy and adversarial
probes. Idle-stdout publication samples measured 223–282 ms under shared Docker load; the test
records measured ms with a non-flaky <=0.5 s bound (recorded as an open timing observation in
`docs/build-status.md`).

The reporting handoff is complete and verified live. Rows 2.7/2.9/2.10 reporting slices ship a
passive task feed with one stored projection snapshot per connection, a both-theme verified
chart metadata adapter, on-demand chart regeneration, a mounted `GET /partials/tasks/{task_id}
/stream`, canonical strict live DTOs in `app/schemas/analytics.py` (`reporting_live.py` remains
a re-export), cursor/data-revision-bearing runner events, and all stored read routes and pages.
Fresh independent reviews passed the live-stream/chart-metadata slice (58 integration, 172
unit, 55 chart regression tests plus concurrency/recovery probes) and the schema alignment
(365 unit, 67 integration tests plus cursor/revision probes). The Phase 3 real-app contract
probe returns `{"missing": []}`. The user clarified that original rows 2.8, 2.10 and 2.11
remain requested. All three rows remain open under their original acceptance criteria.
Standalone project record CRUD is live on loopback as one slice of 2.8. Its independent
app registration and prefix re-review passed 109 and 80 guarded Docker tests, respectively.
Live smoke verified the project list and the write origin guard. Scanner execution and control
wiring and real-tool chain verification remain undelivered. See `docs/build-status.md`.

**2026-12-15 CRUD/delete/stop completion pass:** templates CRUD API
(`GET/POST /api/templates`, `PATCH/DELETE /api/templates/{id}`), project D1 deletion
(`DELETE /api/projects/{id}` default 409 top-level active-task payload; `?force=true`
stop→await→cascade 204 with chart/feed/cache invalidation), task APIs (`GET
/api/projects/{id}/tasks`, `GET/PATCH/DELETE /api/tasks/{id}` with active edit/delete 409 and
force delete cleanup), runtime chart invalidation helpers, feed `invalidate_task`, and
project-row serialization with task creation are implemented on `dev`. Independent review
returned CHANGES REQUESTED (P1 force-delete concurrent launch/resume hang; P2 feed invalidation
race, template-delete/task-create FK race, terminal publication-error force delete, client
allowed_actions validation); all confirmed findings were fixed with regressions and final
independent recheck returned **PASS** (after the final UI partial-authority fix `5408feb`,
independent fallback probe + Node 16/16). Final essential Docker tests **208 passed in
55.73s**, broader reporting/runtime regression **393 passed**, Ruff/mypy clean (70 files),
live browser smoke **21/21** checks with only the intentional 409 console entry, production
baseline `2/3/7/28/86` preserved. Remaining deferred: full row 2.11 real-tool E2E, per-step
control endpoints/UI and full acceptance matrix; see `docs/backlog.md`.
