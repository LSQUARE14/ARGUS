# Plan: Phase 3 — ARTEX-inspired reporting frontend

Status: approved
Spec: `SPEC.md`
Phase: 3

## Scope and entry gate

Build the Codex-owned Jinja2 frontend for the global dashboard, projects, task details and
templates inventory. The frontend displays existing records and provides filters, charts,
live reporting updates and eligible downloads. This plan covers display of task and tool
statuses. Scan launch, restart and execution controls from the broader roadmap are outside
this plan and its acceptance checks.

Start implementation after the user approves this plan and authorizes Codex frontend
execution. Before Wave A, verify the Phase 2 report interfaces below against the shipped
application and record evidence in `docs/build-status.md`. Phase 2 is currently user-led and
the reporting interfaces are still pending verification.

- Run the Phase 2 route and context checks with the tests-only injected Jinja loader before
  Wave A. Check page and partial registration, typed fixture rendering and the static mount.
  Verify that the resolved reporting app Compose configuration publishes only to host loopback
  as required by Phase 2 row 2.10.
  Row 3.7 verifies rendering and static assets with real frontend files. The global page needs
  UUID-free dashboard analytics and global paginated findings. The current
  `app/schemas/ui.py` has scoped analytics and recent findings on the dashboard. It also lacks
  the planned `can_export` fields. Treat these differences as handoff checks.
- Verify `/partials/tasks/{task_id}/{status,findings,charts}`, the task `snapshot` and cursor-bearing
  display events, global/project/task chart URLs with `theme` and cache versions, and
  project/task JSON and CSV export eligibility. Verify that the task snapshot and live/partial
  chart payloads expose comparable current-data and artifact-input revisions separately from
  event cursors and URL cache versions. Use a fixture with an older artifact to prove the
  contracts carry enough information to keep it pending. Obtain valid and empty responses for
  global, project and task reporting from disposable stored fixtures.
- Required contract mismatches block Wave A. Record them for the backend owner and rerun the
  handoff checks before starting. Use the shipped schemas to confirm field names and query parameters.
  Keep browser fixtures under `tests/` and out of application runtime.

If the roadmap's `impeccable` skill is unavailable when execution starts, agree on the design
workflow at approval. Frontend files live under `app/templates/` and `app/static/`, with
verification fixtures and tests under `tests/`.

## RALPLAN-DR

### Principles

1. Use the backend as the source of truth for stored records, chart freshness and export eligibility.
2. Deliver useful server-rendered pages on first load. Enhance them with HTMX and a small SSE client.
3. Give each page a clear scope, meaningful empty and error states, and keyboard-accessible controls.
4. Preserve existing API and data contracts. Keep fixtures disposable and local.

### Decision Drivers

1. Correct reporting through reconnects, scope changes, theme changes and stale responses.
2. An accessible, readable dashboard that keeps dense tables usable on narrow screens.
3. Small frontend runtime and straightforward Docker verification with existing dependencies.

### Viable Options

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| A. Jinja2 + HTMX partial refreshes, plus one task-scoped SSE client | Reuses typed page and partial contracts, gives a server-rendered first view, limits browser state | Requires one refresh coordinator and explicit ordering across reconnect and polling | Chosen |
| B. Jinja2 + polling only | Simpler transport with no reconnect cursor handling | Increases repeat requests and omits the required live snapshot handoff | Rejected as primary; retain polling as fallback |

### Pre-mortem

1. **A late partial restores older data after reconnect or filter change.** Likelihood medium.
   Discard responses from superseded request generations and verify snapshot reset even when the
   new connection has a lower server cursor.
2. **Charts and labels disagree after theme changes.** Likelihood medium. Request the active theme
   and accept a chart response only for the active scope, theme and data revision.
3. **A stale download button implies an ineligible export is available.** Likelihood medium.
   Use typed server eligibility, update it from task status or the authoritative partial,
   and show a clear recovery state if the export endpoint returns 409.

### Expanded Test Plan

- **Unit:** Test cursor reset, duplicate/stale update rejection, request generations, URL query
  preservation and chart freshness with synthetic payloads.
- **Integration:** Render actual Jinja2 templates using shipped view models and disposable
  fixtures. Check scoped links, escaping, accessible labels, empty states and disabled exports.
- **Browser E2E:** Row 3.7 owns an explicit host-only entry point,
  `python tests/browser/run_phase3_reporting.py`, using Playwright Chromium in a separate
  test environment. Keep the browser harness outside pytest collection by using a standalone
  runner and non-test module names, with host dependencies imported only when invoked.
  The runner launches an isolated Docker fixture app and PostgreSQL instance and connects
  Chromium only to the fixture app's loopback ephemeral port. The host runner needs no
  direct database connection. Check the fixture database identity before seeding; use an
  independent disposable `recon_test` instance and temporary chart storage. Exercise actual
  templates, routes and downloads with stored synthetic findings. Run controlled browser
  transport replay for disconnect and ordering assertions, return nonzero on failure, and
  clean up the fixture stack and storage even when a check fails. The existing Docker pytest
  suite keeps its database guard and normal unfiltered collection.
- **Observability:** Check browser console errors, failed chart requests and transport recovery.
  Report sanitized fixture evidence and screenshots in both themes.

## ADR

- **Decision** Use a shared server-rendered shell, HTMX partials and one task-scoped EventSource.
- **Drivers** Contract reuse, accurate reconnect behavior and a small frontend runtime.
- **Alternatives considered** Polling-first keeps transport simple but misses the required
  snapshot experience. A client-side SPA conflicts with the approved server-rendered stack.
- **Why chosen** Server-rendered content handles first load and fallback, while a small browser
  coordinator handles user intent and keeps competing refreshes from reverting state.
- **Consequences** Browser tests must exercise ordering, eligibility and cleanup as well as rendering.
- **Follow-ups** Record any discrepancies in backend contracts and return them to the backend owner.

## Task Rows

| ID | Repo | Deps | Risk | Task | Contract | Acceptance |
|---|---|---|---|---|---|---|
| 3.1 | app | Phase 2 reporting handoff | — | Build `base.html`, shared CSS and theme JS | Responsive navigation and accessible persisted dark/light control; initialize safely with denied storage | Keyboard reaches skip link and navigation; theme survives reload, denied storage keeps the theme control usable, and main content fits 390px |
| 3.2 | app | 3.1 | — | Build `pages/{dashboard,projects,project_detail}.html` | Global, project and task links retain their scope; dashboard uses global totals and paginated findings; project detail presents its own reports | Two-project fixture proves isolated project counts and global totals; use two sibling tasks to prove task reports stay isolated; an empty DB shows useful empty state; links navigate correctly |
| 3.3 | app | 3.1 | — | Build `pages/task_detail.html` and `partials/{task_controls,findings_table,charts_panel}.html` | Render task and step status, findings, chart freshness and eligibility from typed data; completed results stay visible on reload | Render fixtures for all seven statuses, empty and completed results; verify labels and reject unescaped finding text |
| 3.4 | app | 3.1 | — | Build `pages/templates.html` | Display passed preset/custom summaries, available tools and empty state with ordinary links to related reports where supplied | Render populated and empty groups; keyboard and narrow-layout checks pass |
| 3.5 | app | 3.2, 3.3 | ⚠ | Wire report filtering, pagination, charts and downloads | Use same-origin shipped methods and URLs; combine tool, severity and query filters on task findings; filter changes reset page and retain other filters; global findings use the shipped paging contract; older filter/theme responses cannot overwrite current output; server eligibility governs exports | Test rapid filter/theme changes, combined task filters and global paging, themed chart URL freshness plus loading and error states, and both export formats for task/project. Cover eligible empty projects, disabled exports with active children, and authoritative eligibility refresh after a 409 |
| 3.6 | app | 3.3, 3.5 | ⚠ | Wire stored-data SSE and polling fallback | Install the first snapshot and cursor on each connection; refresh the server-owned findings projection with the retained filter and page, clamped if out of range; apply only newer current-task updates and replace findings by ID; discard responses superseded by a reconnect or a newer accepted update and stop fallback polling after a valid snapshot. Compare chart input revisions independently of event cursors and use escaped live fields | Reconnect with lower cursor preserves a filtered non-first page or clamps it after a shrink; a same-ID update leaves one current row; late pre-snapshot polls and duplicate/out-of-order events cannot revert display; a findings partial requested before a newer accepted update cannot replace that view and a current refresh resolves the page; a later event carrying an older chart revision leaves it pending; polling starts on disconnect and stops after the valid recovery snapshot; navigation closes the stream and timers; a synthetic live finding with markup renders as text; latest eligibility and chart state display |
| 3.7 | app | 3.2, 3.3, 3.4, 3.5, 3.6 | — | Verify frontend and add the tests-only `tests/browser/` launcher with read-only reporting fixtures | Exercise all five routes with actual templates plus reconnect, paging, themes and exports from disposable fixtures | Focused render/browser checks pass, Ruff passes for app and tests and mypy passes for app, screenshots show both themes, and no browser console errors remain |

Each task row closes after independent review and Docker checks. Row 3.1 adds
`tests/integration/test_phase3_reporting_ui.py`. Rows 3.2–3.7 extend or rerun that suite.
Run `docker compose exec -T app sh -c 'pytest tests/integration/test_phase3_reporting_ui.py -v && ruff check app tests && mypy app'`
after each row. For rows 3.1–3.6, cover contract and browser-state behavior in focused tests.
Row 3.7 runs the complete real-browser matrix for those rows before phase close.

Wave A starts with 3.1 after the handoff gate. Rows 3.2–3.4 can proceed independently once the
shared shell is approved. Rows 3.5–3.7 follow the dependency order in the table.

## Open Decisions

### Proposed project records amendment

Amendment status: approved.

| ID | Repo | Deps | Risk | Task | Contract | Acceptance |
|---|---|---|---|---|---|---|
| 3.8 | `project-phase3-codex` | Verified Phase 2 project record API and accepted Phase 3 reporting baseline | — | Add project record creation and editing to the existing projects UI | Use the write contract and handoff below. | Pass the guarded browser matrix below and obtain a fresh independent code review before promotion. |

**Write contract.** Reuse the project list and detail pages, with a page-scoped client holding
the draft and calling the real API. Send relative, same-origin JSON to `POST /api/projects`
(`201`) or `PATCH /api/projects/{uuid}` (`200`). Create requires a name of 1–200 characters and
`targets: list[str]`, which may be empty. PATCH sends only changed fields, with `description: null`
to clear the description and `targets: []` to clear targets. Preserve target order, duplicates,
whitespace and empty strings. Omit `authorized_confirmed` from both payloads and display the saved
value as read-only. During either save, disable the draft controls and prevent repeat submission.
After success, use the response `ProjectRead.id` to load the canonical project report. On failure,
restore the controls, announce the error and retain the submitted draft. This amendment covers
create and edit of project records.

**Staging and promotion.** Implement in `/mnt/d/7th_semester/python/project-phase3-codex`
(`phase3-codex-parallel`). Before dispatch, capture the integrated source in an isolated snapshot
and stage it in that worktree,
checking for existing edits before replacing any file. The accepted 18-file `app/templates` and
`app/static` inventory has digest
`86790dac22de1c1ed3c2360fee7dd06f720d758f2be43eb6d5f2a4b0c92daaa0`.
The five reviewed backend entry files (`app/main.py`, `app/project_records.py`,
`app/project_record_access.py`, `app/schemas/project.py`, `docker-compose.yml`) have digest
`10e36ced17ddc7d223ea0e764679772ca5be8a64d8b2035fe88a61d2c784ee25`.
For each inventory, sort relative paths lexicographically by path components and hash the
concatenation of each relative UTF-8 path,
a NUL byte and the raw SHA-256 of each file. The full mounted source baseline covers `app/`,
`tests/` (including the accepted 13-case harness and fixtures), `alembic/`, `docker/`,
`alembic.ini`, `pyproject.toml`, `Dockerfile`, and `docker-compose.yml`. Exclude any path
with a `__pycache__`, `.pytest_cache`, `.mypy_cache`, or `.ruff_cache` component. Its 160-file
inventory has digest `237e0d5decabe5b06edf8ce53e130f65679b726a166cd092c9f30dbe601764e1`.
Verify it before implementing, then record the staged baseline and reviewed diff in the case evidence.
The reviewed runtime image ID is `sha256:a9d50348bc9b2611e57afc08dfd86ae8ffa1059b1949842ae57cc9d88e51c144`.
Resolve and verify that ID at execution and pass it to the launcher with `--image`. The launcher
mounts the staged source separately. Check the staged build exposes the reviewed POST
and PATCH operations with the write guard before implementation. The frontend author owns
project page templates, project-specific client and styling, and the corresponding browser tests.
Backend source is a read-only integration dependency. Promote only the independently reviewed
frontend and test diff after guarded real-app verification. Use read-only live checks after promotion.

**Acceptance.** Extend `tests/browser/run_phase3_reporting.py` and its fixture/case helpers
to verify the POST/PATCH methods explicitly and exercise both through the mounted app with
disposable PostgreSQL `recon_test`. Run the full existing reporting matrix plus the new cases
with `python tests/browser/run_phase3_reporting.py --image "$PROJECT_APP_IMAGE_ID" --evidence "$PROJECT_RECORD_EVIDENCE"`
in the staged worktree. Verify all of the following.

- Create from an empty list. Assert `201` on create and `200` on edit. Match the response `id`
  to the report URL and the record in reloaded list and detail views. Inspect the outgoing JSON.
  Create and edit omit `authorized_confirmed`. A description-only PATCH contains only `description`.
  The clear requests contain only `description: null` or `targets: []`, respectively. A target edit
  sends and round-trips a non-empty list with duplicates, whitespace and empty strings in order.
  New records have authorization `false`, and existing `true` and untouched targets survive edits.
  For delayed POST and PATCH, check that draft controls stay disabled and repeated activation sends
  one request. Check that a failed save restores controls and preserves the draft.
- A server `422`, a `404` for an edit whose record was removed, and a write-guard `403` each
  leave the draft visible, announce the error and leave the database at its pre-request state.
  Observe outgoing form mutations and verify they use only the project POST and PATCH routes.
  Verify stored task, step and finding rows remain unchanged.
- Use labeled controls, visible focus, keyboard submission, and accessible messages. Verify
  390 px layout in both themes. Render stored markup as text in list, detail and edit views.
  Collect the existing reporting matrix evidence alongside the new case results.
- In Docker with the staged source, run `pytest -q tests/integration/test_phase3_reporting_ui.py
  tests/integration/test_project_record_registration.py tests/integration/test_project_records.py`
  against guarded disposable `recon_test`, plus `ruff check app tests` and `mypy app`. Run pytest
  with its own fixture database or before seeding the browser matrix. Record all three results.

**Amendment review record.** The first independent review round confirmed that the older Phase 3
worktree differs from the integrated frontend and lacks the mounted project API. It also confirmed
that the current launcher checks GET routes only, PATCH preserves omitted values, and the API
supports explicit clearing. Both reviewers requested a fixed baseline, a precise write contract
and observable success/failure checks. Round two on snapshot
`4caea86a234edd1c32438095d22e4e78287688abf71753a66c17d1894f243b40` verified the initial
inventories and found that the original inventory omitted the browser harness, the browser checks
could miss extra JSON fields or edits typed during a pending save, and the amendment did not name
the Docker quality checks. The orchestrator confirmed each finding against the launcher, PATCH
handler, and spec, then added the requirements above. The user approved row 3.8 for
implementation, independent review and full verification in a separate worktree.

**Row 3.8 staging record.** The 160-file baseline and runtime image match the pinned inputs.
The Phase 3 worktree was staged from `/tmp/phase3-row38-baseline.9f_gglsg/source`; 16 prior
versions were preserved alongside that snapshot. The mounted-source preflight confirmed
the project POST and PATCH operations and the write middleware. Frontend and browser-test
changes were consolidated in the named Phase 3 worktree
(`/mnt/d/7th_semester/python/project-phase3-codex`); backend entry files match main and all
work remains uncommitted there. The reviewed staged diff covers 12 files:
`app/templates/pages/projects.html`, `app/templates/pages/project_detail.html`,
`app/templates/components/project_record_form.html`, `app/static/css/app.css`,
`app/static/js/project-records.js`,
`tests/browser/{project_record_cases,reporting_cases,reporting_real_app,run_phase3_reporting,test_reporting_real_app}.py`,
`tests/integration/test_phase3_reporting_ui.py` and `tests/unit/test_config.py`. The last two
test-only files were added during implementation to cover the rendered form wiring/escaping and
the updated approved UI inventory. Independent review verified the 12-file patch, backend entry
files equal to main, and that older worktree copies of docs/scripts/logo are outside the row and
must not be promoted.

The full real-browser matrix passed twice on the staged snapshot (reviewer run
`/tmp/phase3-row38-review-2-matrix` and continuation run `/tmp/phase3-row38-continuation-1`),
16/16 cases with zero unexpected diagnostics and clean resources. Fresh independent review then
found a formatting-only gate defect: `ruff format --check` failed on
`tests/browser/run_phase3_reporting.py` and `tests/integration/test_phase3_reporting_ui.py`
(the pre-existing `tests/unit/test_config.py` format baseline was left untouched). The minimal
`ruff format` repair changed no semantics. Re-attestation passed on the formatted snapshot:
`/tmp/phase3-row38-format-rerun/matrix` 16/16 cases (24 screenshots, zero unexpected
diagnostics, `cleanup_errors: []`, chart dir removed), Docker pytest 140 passed in 19.88s,
`ruff check app tests` clean, `mypy app` 65 files clean, 10 Node tests passed,
`node --check project-records.js` OK, and the 12-file candidate patch
(`sha256:fa4a916d91826e10c1e9d05c636132b44da80ce472da9dce5ff8d55b88b938b5`) applied cleanly to
main. Fresh reviewer final verdict: PASS. The 12-file diff was promoted to main on 2026-12-15
without modifying the five read-only backend entry files; main verification passed 149 Docker
tests (including `test_config.py`), Ruff and mypy, and live loopback smoke returned 200 for
`/health`, `/`, `/projects` (create form present), `/templates`, `project-records.js` and
`/static/favicon.svg` with stored rows unchanged (`0|0|0|0`).

### Proposed task execution UI amendment

Amendment status: round-1 Architect/Critic review returned CHANGES REQUESTED; revision 2 is in
progress and full approval/round-2 re-review remains pending. **Emergency demo-first partial
delivery (2026-12-15):** under an urgent user directive (prioritize a usable real-scan demo,
defer nonessential polish/exhaustive acceptance/per-step controls/full E2E), a minimal subset
was implemented and deployed to the loopback app ahead of full plan approval: project-detail
task-create form (`project_detail.html` + appended `project-records.js` handler) and task-level
Pause/Stop/Resume/Restart buttons/handler (`task_controls.html` + appended `task-live.js`
handler), backed by live `POST /api/projects/{id}/tasks` and `POST /api/tasks/{id}/{pause,stop,
resume,restart}` endpoints. Row 3.9 is **PARTIAL**; row 3.10 custom template CRUD UI is deferred
to the backlog under demo-first priority despite the earlier user scope choice. Deferred: full
request coordinator/pending-mask/stale-partial/focus/error acceptance, per-step controls,
browser matrix new cases, full validation/error coverage, and round-2 plan approval. Quick
fresh independent review of the demo diff returned **PASS** (no blocking defects; non-blocking
nits recorded: 409 error text wiped by status-partial swap, whitespace/empty target looseness,
old-scope test reconciliation). Essential demo checks passed: 169 Docker tests, Ruff/mypy
(69 files), Node 10, JS syntax; runtime/lifespan recheck PASS (400 tests). No full row/phase
completion is claimed.

**2026-12-15 CRUD/delete/stop UI completion pass:** under a follow-up user directive
("complete add/edit/delete/stop end to end"), the template page now has full custom template
create/edit/delete dialogs with confirmation and complete ToolExecutionConfig fields (row 3.10
UI implemented; presets read-only in UI); project detail has delete with 409 active-work
confirmation and force-stop→cascade flow; task rows have Edit and Delete dialogs with
validation/draft retention/active 409 force flow; task-level Pause/Stop/Resume/Restart controls
now use persistent feedback outside the swapped status partial, pending locks across awaited
status refresh and focus restoration, and SSE `allowed_actions` reconciliation so stopped tasks
show Resume/Restart reliably. Independent review findings (including strict client
`allowed_actions` validation/step actions/pending-lock re-render) were fixed; final live
Playwright smoke passed **21/21** checks with `errors: []` and one intentional 409 console
entry; final essential Docker tests **208 passed**, Ruff/mypy clean, Node **16/16** passed.
Final independent review recheck returned **PASS** after `actionStateDirty` fix `5408feb`
(partial controls preserved when no SSE update during pending; fallback probe verified).
Row 3.9 full acceptance (per-step controls, full client coordinator edge matrix, full browser
matrix additions/round-2 formal plan closure) remains partial/backlog; see `docs/backlog.md`
and `docs/build-status.md`.

| ID | Repo | Deps | Risk | Task | Contract | Acceptance |
|---|---|---|---|---|---|---|
| 3.9 | `project-phase3-codex` | Verified Phase 2 rows 2.8 and 2.10 integrated in main (pinned below) | ⚠ | Add task creation and live task/step scan controls to the existing UI | Use the API, control-coordinator and handoff contracts below. | Pass the guarded real-app browser matrix and fresh independent code review before promotion. |
| 3.10 | `project-phase3-codex` | Row 2.8 template CRUD API integrated in main; may share the row 3.9 worktree staging | — | Add custom template create/edit/delete forms to the templates page | Use the template UI contract below. | Pass guarded browser cases and fresh independent code review before promotion. |

**User-approved scope decisions.** By explicit user decision (2026-12-15), task creation has no
`authorized_confirmed` gate: any existing project can create a task and the scan starts
immediately. No authorization endpoint or project-page authorization control is added; the
project metadata forms keep displaying the stored flag read-only. The user also approved adding
full custom template CRUD UI (row 3.10), including tool configuration fields, rather than keeping
template management API-only. The approved Phase 3 plan previously excluded scan
launch/restart/execution controls; this amendment supersedes that scope statement on approval.

**Backend contract prerequisite (Phase 2 rows 2.8/2.10; read-only dependency).**
The exact REST contract is pinned in `docs/plans/phase-2.md` "Row 2.8 REST lifecycle contract
(pinned 2026-12-15)" and must be integrated and behaviorally verified in main and in the Phase 3
worktree before frontend implementation:
- Write-origin guard covers every unsafe `/api/**` write (`POST`/`PATCH`/`PUT`/`DELETE`) with
  loopback `Host`, exact same-origin `Origin` when present and `Sec-Fetch-Site` same-origin/none,
  rejecting before routing with `403` and no DB mutation; `GET`/`HEAD` unchanged.
- `POST /api/projects/{project_id}/tasks` accepts strict JSON (`extra="forbid"`) with exactly
  `name` (1–200 Unicode code points), required stored `template_id`, non-empty `targets:
  list[str]`, `execution_mode` (`sequential|parallel`), `chain_discovered_assets` (bool) and
  optional `tool_overrides`; rejects `authorized_confirmed`/other extra fields with `422`;
  `404` missing project/template; `422` invalid payload/config/zero enabled tools. It freezes
  `resolved_config`, creates `Pending` task+steps, calls `runner.launch_task` and returns
  `201 TaskRead` only when launch is `OK` (launch failure marks the task Failed and returns
  `500`, never an orphan Pending task). There is no authorization gate.
- `GET /api/projects/{project_id}/tasks` → `200 list[TaskSummary]`, `GET /api/tasks/{id}` →
  `200 TaskRead`, `404` missing.
- `POST /api/tasks/{id}/{pause,stop,resume}` → `200 TaskRead` on runner OK (including
  idempotent already-paused/stopped), `404` missing, `409` invalid state, `500` incomplete/
  recovery failure. `POST /api/tasks/{id}/restart` creates a new task and **immediately launches
  it**, returning `201 TaskRead` for the launched new task (old task unchanged/terminal); `404`
  missing, `409` non-terminal/non-halted source, `500` if launch fails. `POST
  /api/tasks/{id}/steps/{step_id}/{pause,stop,resume}` → `200 StepRead` with server
  `allowed_actions`; same `404/409/500` mapping (`404` includes task/step mismatch).
- `GET /api/templates`/`POST /api/templates`/`PATCH /api/templates/{id}`/`DELETE
  /api/templates/{id}` follow the pinned strict schemas/statuses (`200/201/204/404/409/422`),
  with `is_preset` immutable and task references retaining their frozen `resolved_config`.
- `DELETE /api/projects/{id}` follows D1 (`force` default false; `409` top-level
  `{detail, active_task_count, active_task_ids}` for active work; else cascade `204`;
  `?force=true` stops/awaits/finalizes then cascade-deletes, invalidates dashboard charts after
  commit, and refuses deletion if stop/teardown is incomplete).
- Server-authored `allowed_actions` comes from `TaskStateMachine` in task pages, status
  partials, snapshots (`TaskSnapshotEvent.allowed_actions`), `TaskStatusEvent` and
  `StepStatusEvent`; `can_export` is unchanged. Task actions are `pause`, `stop`, `resume`,
  `restart`; the UI offers only `pause`, `stop`, `resume` at step scope and ignores unsupported
  names such as `restart`.
- The Phase 3 worktree must pass a recorded behavioral preflight against the staged backend
  before frontend implementation: real `GET` route/response-schema probe for every above route,
  OpenAPI absence of any authorization endpoint/control, real `403` write-guard rejection on
  project/template/task-create/task-control/step-control writes, real unconfirmed-project task
  creation `201` starting a task, restart returning a launched task, `allowed_actions` present
  in snapshot/status, and `test-target` reachability. Route presence alone is insufficient.

**Backend contract (read-only dependency delivered by Phase 2 rows 2.8/2.10).**
- `POST /api/projects/{project_id}/tasks`: same-origin JSON with exactly the UI fields `name`
  (1–200 characters), `template_id` (UUID of a stored template), `targets` (list of target
  strings), `execution_mode` (`sequential` or `parallel`) and `chain_discovered_assets` (bool).
  The UI omits `tool_overrides` and never sends `authorized_confirmed`. Response `201` with
  `TaskRead` (the created task is already started; the UI uses the returned canonical UUID `id`
  to navigate to `/tasks/{id}`). Errors: `404` unknown project/template, `422` invalid payload
  or configuration, `403` write-origin rejection.
- Task controls: `POST /api/tasks/{id}/pause`, `/stop`, `/resume` return `200` `TaskRead`;
  `POST /api/tasks/{id}/restart` returns `201` `TaskRead` for the new task while the old task
  remains terminal. Per-step controls: `POST /api/tasks/{id}/steps/{step_id}/pause`, `/stop`,
  `/resume` return `200` `StepRead`. Errors: `404` unknown task/step, `409` invalid state,
  `500` operational failure, `403` write-origin rejection. Unsafe `/api/**` writes use the
  existing loopback/same-origin write guard.
- Server-authored `allowed_actions` comes from `TaskStateMachine`: task pages, status partials,
  snapshots and `task-status`/`step-status` SSE deltas carry it; `can_export` is unchanged.
  Task actions are `pause`, `stop`, `resume`, `restart`. Step actions come from the same runner
  derivation; the UI offers only `pause`, `stop`, `resume` at step scope and ignores unsupported
  names such as `restart`. `TaskSnapshotEvent.allowed_actions` restores task controls on
  snapshot/reconnect without client inference.

**Write/control contract.**
- Reuse `pages/project_detail.html` with a task creation form. Labeled controls: task name
  (required, 1–200 characters), template selector populated from the stored templates in the
  project detail context (`template_id` options), targets editor (one target per line, prefilled
  with the project's targets; on submit split on line endings, trim surrounding whitespace from
  each line, drop empty lines and preserve order/duplicates), execution mode selector
  (`sequential` default, `parallel`) and `chain_discovered_assets` checkbox (default checked).
  The form works for both `authorized_confirmed=false` and `true` projects and adds no
  authorization control. With no stored templates, show clear empty-state guidance and disable
  submission. Client validation requires a 1–200 character name, a selected template and at
  least one non-empty target; invalid input is announced and preserves the draft.
- Submit sends one relative same-origin `POST /api/projects/{project_id}/tasks` with exact JSON
  `{name, template_id, targets, execution_mode, chain_discovered_assets}` and expects `201`.
  During the save disable all draft controls and submission, preventing repeat activation by
  click, Enter, keyboard or `requestSubmit`. Validate the response UUID and navigate to
  `/tasks/{id}`. On failure restore controls, retain every submitted draft field, announce a
  readable error through `role="alert"`/status and keep controls usable; map `403`, `404`,
  `409`, `422` and unexpected statuses to safe messages without exposing internals.
- `partials/task_controls.html` and task detail pages render task action buttons from
  `allowed_actions` (Pause, Stop, Resume, Restart) and per-step buttons from each step's
  `allowed_actions` intersected with `{pause, stop, resume}`. Each button is labeled, shows its
  step context where applicable, is keyboard operable and calls the matching real API endpoint
  with same-origin `POST` and no body. During a request disable the affected controls and mark
  the region busy; allow one request per activation. After a successful pause/stop/resume,
  refresh the server-rendered status partial/authoritative view so buttons and status reflect
  the new server `allowed_actions`, announce completion and restore focus to the equivalent
  control (or the status heading if it disappeared). `restart` navigates to the new task report
  only after a `201` with a valid new UUID. On `409` refresh status/actions and announce the
  state conflict; on `404`/`403`/`500` restore controls and announce the error. Never infer
  action availability from task status client-side beyond mapping server action names to
  endpoints.
- Extend the live task client so snapshot and `task-status`/`step-status` deltas retain and
  apply server `allowed_actions` (task and steps) live, updating the rendered controls without
  reload; HTMX/status partial refresh remains the fallback. Preserve existing SSE snapshot,
  revision, clamping, theme and export behavior and strict payload validation.
- Visible focus, accessible names/descriptions/live regions, 390 px layout in both light and
  dark themes, and no unexpected console/page/request/chart/HTTP diagnostics are required.
- Out of scope: custom template create/edit/delete UI, authorization UI, and any change to
  project metadata form semantics.

**Staging and promotion.** Refresh `/mnt/d/7th_semester/python/project-phase3-codex` from the
verified main worktree backend source before implementation, preserving main's docs, scripts and
logo and the accepted row 3.8 frontend; record the staged baseline file hashes and the verified
runtime image ID (resolve `project-app:latest`; pass the exact ID to the launcher). Frontend
author owns `app/templates/**`, `app/static/**` and browser-test files; backend source is a
read-only integration dependency. Promote only the independently reviewed frontend/test diff
after all checks pass; never wholesale-sync worktree docs/scripts/logo.

**Acceptance.**
- Extend `tests/browser/run_phase3_reporting.py` and its fixture/case helpers with real-app
  browser cases using the isolated `recon_test` stack plus an ephemeral `test-target` fixture
  container from `tests/e2e/test_target_server` on the owned network (using the pinned image and
  read-only mounted source; no host port). Use a seeded deterministic slow workload (for example
  a custom template enabling only `dirsearch` with `common.txt` and a bounded low rate limit
  against `http://test-target:8080`) with bounded polling/observable status barriers, never
  fixed sleeps.
- Task creation case: load a real project detail page (test both `authorized_confirmed=false`
  and a confirmed project), assert no authorization control/endpoint exists, and submit the form
  with a delayed real POST. Inspect the exact outgoing JSON body (the five fields above, no
  `authorized_confirmed`/`tool_overrides`), assert controls disabled and repeat activation sends
  one request, `201` navigates to the matching `/tasks/{id}`, and reloaded project/task views
  and DB rows match. Trigger a real failure (for example a deleted template or server
  `422`/`404`) and assert the draft is retained, controls restored, error announced and no
  unintended DB mutation. Verify empty-template guidance and client validation, keyboard
  submission, visible focus, 390 px both themes.
- Task/step controls case: on the real slow task created through the UI, verify initial buttons
  equal server `allowed_actions`; click Pause, Resume and Stop through real API requests with
  pending/duplicate-protection checks and server status/button updates; exercise per-step
  Pause/Resume/Stop on a real running step; verify `Restart` creates a new task via `201` and
  navigates to the new task UUID while the prior task remains terminal; trigger an invalid-state
  or real error path and verify `409`/failure resyncs/restores controls and announces the error.
  Verify SSE snapshot and status/step deltas update controls live, keyboard operation and focus
  restoration, both themes at 390 px, and zero unexpected diagnostics. Clean up all processes,
  containers, networks and temporary chart/wordlist files.
- Run the full existing 16-case real-browser matrix plus the new cases with the launcher and
  exact pinned image; record `summary.json`/`resources.json` evidence. In Docker with the staged
  source, run affected render/unit/integration tests (including new template/control tests and
  `tests/integration/test_phase3_reporting_ui.py`), `ruff check app tests`, `mypy app`, scoped
  `ruff format --check` on changed files, and Node tests; zero skips. Obtain fresh independent
  code review before promotion.

- [x] User approved the Phase 3 reporting plan. The Phase 2 reporting handoff still gates implementation.
- [ ] Confirm the execution-time design workflow if `impeccable` is unavailable.

## Review

Round 1 Architect and Critic reviewed snapshot
`837732619b5b7faac778c1e89e535721330836c310f1e56acc17f8991bad4b59`.
The reviewers requested changes.

- **Confirmed** The handoff must check backend contracts and the static mount before frontend
  production templates exist. The entry gate now uses the SPEC's tests-only Jinja loader.
- **Confirmed** Filtered/paginated table ownership after SSE reconnect was ambiguous. Row 3.6 now
  defines the retained projection, same-ID updates and stale-response tests.
- **Confirmed** The browser harness and isolation needed a named launch path. Row 3.7 now owns the
  test-only launcher, loopback service, disposable database and temporary chart storage.
- **Confirmed** SPEC requires per-row Docker pytest, Ruff and mypy checks. The plan now names the
  command and retains independent review.
- **Confirmed** The final tests now spell out global paging, both report formats in both scopes,
  stale chart input revisions, navigation cleanup and denied theme storage.

Round 2 Architect passed, and Critic passed subject to matching the acceptance text to the
named checks and retaining the original browser cases. Both reviewed snapshot
`68b4a76f21196fd2d4dc66caea335cc54c4aabc083411d6ef346d96a15f05cd6`. The final wording
restores the chart loading/error and polling transition assertions, adds a live escaping check,
and matches the mypy target to the Docker command.

### Fresh plan review

The Architect and Critic reviewed snapshot
`849c8fa46cb6721fc46a1766b46b1b6e2acf06afe4ec4edcc609e9c9d4dca938` against the approved spec.

- **Confirmed** Wave A remains blocked by the current Phase 2 reporting handoff. The
  checked-out app registers only `/health`, and the page/partial view models do not yet provide
  all of the approved reporting fields. The global aggregation service already exists.
- **Confirmed** Chart freshness needed a specific backend admission check. The gate now
  verifies the source-data and artifact revisions separately from transport and cache versions.
- **Confirmed** The host browser pytest command would share the root test collection and
  database fixtures. The browser check is now a separately invoked host runner with an
  isolated container fixture stack. The existing Docker pytest gate keeps its coverage.
- **Confirmed** The shipped app host mapping also needs a gate check. The current Compose
  mapping omits a host address. The gate now checks the Phase 2 loopback requirement.
- **Confirmed** A post-snapshot partial can also be superseded by a later accepted update.
  Row 3.6 now includes that interleaving and checks that a current refresh resolves the page.

Round 2 passed with both reviewers on snapshot
`2badc91ea7943b349c3aa6bc30961c0ba5cfcc12f3cd6cdd6708483677046fa9`. No plan-level
blockers remain. The user subsequently approved the plan. Wave A still requires the verified Phase 2 handoff.

## As Built

The user authorized concurrent Codex frontend execution while Phase 2 continues. Work is
staged in a separate worktree (`phase3-codex-parallel`) to preserve backend file ownership
and the Phase 2 zero-UI checks. Final integration and row acceptance still require the
verified reporting handoff. Native Codex design supplies the ARTEX workflow because the
optional `impeccable` skill is unavailable. Shared backend contracts remain Phase 2-owned.

Staged row 3.1 passed fresh independent Codex review: 7 isolated Docker tests, Ruff, mypy
(32 files), 8 Chromium checks plus responsive 320–1440px, table keyboard and theme-event
probes. Screenshots cover desktop/390px in both themes. Evidence:
`/tmp/argus-review31-evidence/`. This accepts the isolated shell preparation, not the pending
live reporting handoff. Rows 3.2–3.4 are now being authored in the same isolated worktree.

Staged row 3.2 independently passed 48 Docker tests, Ruff/mypy and 9 browser checks, with
scope/navigation and both-theme responsive evidence at `/tmp/argus-review32-evidence/`.
Rows 3.3 and 3.4 passed fresh independent re-review after a shared text-wrapping repair:
long step errors and valid Nmap port lists fit 390px in both themes with full text retained.
Row 3.3 evidence: `/tmp/phase3-review33b-report.md` (29 render tests, 7 browser checks).
Row 3.4 evidence: `/tmp/argus-phase3-review34r2-evidence/` (7 render tests, 6 browser checks).
Ruff/mypy and original adversarial probes pass.
Staged row 3.5 independently passed 55 Docker tests, Ruff/mypy, 20 browser cases and five
additional race/recovery probes; `/tmp/phase3-row35-independent-review.md`. Exactly two
deliberate HTTP 409 resource diagnostics were retained and matched to the negative cases,
with zero unrelated console or uncaught JS errors. The author now prepares row 3.6 against
coordinated backend payload names, with the same isolated ownership and final handoff gate.
These staged verdicts do not replace the live reporting handoff.

Staged row 3.6 passed independent re-review after obsolete-theme warming ownership repair;
evidence `/tmp/row36_warmfix_review.log`. The user then paused all work outside Phase 2
row 2.3. The frontend author stopped with source/worktree/evidence preserved and no active
writers or owned fixture resources. Row 3.7 launcher preparation has 7 passing checks,
clean Ruff and one unresolved mypy return-type error at `run_phase3_reporting.py:187`.
The user resumed launcher preparation with Codex `gpt-6.2-sol` / `medium`. The return-type
fix passed independent review, scoped mypy and Ruff, and all seven isolated launcher checks,
then was applied to the separate `project-phase3-codex` worktree. Actual backend handoff,
live integration and the full browser matrix remain pending.

The reviewed follow-up launcher patch is present in `project-phase3-codex`. It removed
21 launcher-preparation mypy diagnostics and passed scoped Ruff, mypy and all seven isolated
launcher checks. The dashboard and project detail templates rendered with the stored-report
adapters during Phase 2 independent review. The public UI schemas, route registration and
stored-data SSE contract still need to pass the backend readiness check before live integration.
The task charts partial rendered correctly in both themes during Phase 2 review. The launcher
readiness correction for FastAPI 0.168.0 passed fresh independent Docker review and was applied
to the separate Phase 3 worktree. OpenAPI-based detection cleared eight false missing-route
reports against the current main backend. The remaining missing routes and contracts still
cause readiness to exit 20. No live browser acceptance was run.

The chart file-version compatibility patch passed independent medium-effort review and was
applied in the separate Phase 3 worktree. The patched `TaskState` accepted all 15 replayed events,
including real PNG timestamps and two adjacent URL versions that round to the same JavaScript
number. The ten focused Node tests passed after the patch was applied. Live SSE delivery and the
browser acceptance matrix remain pending.

The approved frontend and browser harness were integrated into the main worktree on
2026-12-15 after the verified Phase 2 reporting handoff. Phase 2 zero-UI staging assertions
were replaced by assertions over the approved Phase 3 frontend inventory while retaining
before/after UI-path snapshots, loader/autoescape, route/escaping/DB-isolation and no-DB boot
checks. The real-browser matrix (`run_real_matrix`, 13 approved cases) runs against an
isolated real-app/PostgreSQL stack with real routes, downloads and SSE; controlled transport
replay is limited to ordering, disconnect and delta assertions. Integration test-only seeding
adds 50 deterministic findings on Task A for paging/filter coverage without changing the base
fixture states.

Live acceptance found and fixed two real defects rather than exempting them: added
`app/static/favicon.svg` and its base-template link to remove the `/favicon.ico` 404 console
error, and implemented frontend clamping for out-of-range findings pages using `data-pages`
from the server projection plus a real follow-up request (preserving filters/page_size while
leaving the row 2.9 backend requested-page behavior unchanged). Row 3.7 passed fresh
independent review: launcher exit 0, 13/13 cases, `readiness.json` `{"missing": []}`, 20
both-theme desktop/390 screenshots, zero unexpected console/page/request/chart/HTTP entries,
clean resource audit, 58 render tests, 475-test bounded suite, `ruff check app tests`,
`mypy app` (63 files) and 10 Node tests clean. Live loopback smoke returned 200 for `/`,
`/static/css/app.css` and `/static/favicon.svg`. Evidence: `/tmp/phase3-row37-final/`.
Remaining non-blocking nit: one Playwright pending-task warning at interpreter exit.

Row 3.8 shipped in main on 2026-12-15 as the reviewed 12-file project create/edit forms and
browser-test diff. The immutable target-lossless edit (including CRLF/CR targets), exact
request-body checks, duplicate-submit prevention, draft retention on 422/403/404, stored-row
invariants, markup escaping and both-theme 390px layouts passed the 16-case real-app browser
matrix; final independent review passed after the formatting-only repair. Evidence:
`/tmp/phase3-row38-format-rerun/` (`changed-file-sha256.json`, `candidate.patch`,
`docker-checks/results.json`, `matrix/summary.json`). The production loopback app was restarted
to load the promoted forms and verified read-only. Open follow-up outside row 3.8: the Phase 3
plan still excludes task-launch/scan-control UI; a separate amendment will be required for the
full task-creation/scan-control flow requested by the user. By explicit user decision
(2026-12-15), task creation has no `authorized_confirmed` gate and no authorization endpoint or
UI control is added; creating a task starts it immediately.
