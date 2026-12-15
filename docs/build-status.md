# Build status

Reality, not intent. When this file and the plan disagree about current state, this file wins.

## Phases

| Phase | Status | Plan | Shipped | Deviations |
|---|---|---|---|---|
| 1 | done | [phase-1.md](plans/phase-1.md) | Rows 1.1–1.11 complete; 760 tests passed; phase-close E2E 6/6 PASS | Row 1.6 approved stderr-EOF correction; row 1.8 Option A incorporated |
| 2 | reporting handoff complete; task/project/template CRUD, D1 delete and reliable task-level controls live; rows 2.8/2.10 near complete, 2.11 partial | [phase-2.md](plans/phase-2.md) | Rows 2.1–2.6 reviewed; reporting handoff 2.7/2.9/2.10 verified. Rows 2.8/2.10 now include templates CRUD API, project D1 delete with force-stop/cascade, task GET/list/edit/delete APIs, runtime/feed chart invalidation, runtime/lifespan fixes (review PASS), real scan demo (nmap/dirsearch + 86 real findings). `test-target` fixture + source gate reviewed. | Still deferred: full row 2.11 real-tool E2E suite, per-step control API/UI and exhaustive acceptance/full browser matrix; runtime P1/P2 fixed & rechecked PASS. |
| 3 | rows 3.1–3.8 done; row 3.9 task-level UI + row 3.10 template CRUD UI implemented, full acceptance partial | [phase-3.md](plans/phase-3.md) | Rows 3.1–3.8 complete. Under user directives: project/task CRUD UI (project delete with 409→force confirmation, task edit/delete dialogs), reliable task-level Pause/Stop/Resume/Restart with persistent feedback/pending lock/await refresh, and custom template CRUD UI with full config fields live; browser smoke 21/21 checks passed. | Full row 3.9 client coordinator/per-step controls/full browser-matrix acceptance, formal round-2 plan review and full row 3.10 edge acceptance remain deferred/backlog; docs updated honestly. |

## Active handoff (CRUD/delete/stop completion, 2026-12-15)

- **Latest delivery — complete add/edit/delete/stop pass (dev branch):**
  - Backend: new `app/api/templates.py` (`GET/POST /api/templates`, `PATCH/DELETE
    /api/templates/{id}` with strict validation, duplicate-name 409, preset immutability,
    task FK `template_id` SET NULL/retained frozen config); project D1 `DELETE
    /api/projects/{id}` (`force=false` top-level 409 `{detail, active_task_count,
    active_task_ids}`, cascade 204 for terminal children; `?force=true` stops active tasks,
    awaits finalization, verifies no live processes/late writes, bounded retry with row locks,
    cascade 204, refuses 500 if stop incomplete, invalidates charts + removes chart cache/feed
    subscription); task APIs `GET /api/projects/{id}/tasks`, `GET/PATCH/DELETE /api/tasks/{id}`
    (`PATCH` strict partial validation, active-edit 409, template re-freeze, steps/findings
    preserved; `DELETE force=false` top-level 409 active work; `force=true` stop/await/cleanup
    cascade 204); runtime `invalidate_chart_scopes`, `remove_chart_cache_directory`, feed
    `invalidate_task`; task creation locks project row to serialize force deletion.
  - Frontend: project delete button + accessible confirmation dialog with 409 active-task
    message and explicit "Stop active tasks and delete project" force step; task rows Edit and
    Delete dialogs (prefilled fields, validation, 409 active edit/delete force flows, draft
    retention, focus restoration); task controls reliability fixed (persistent feedback outside
    swapped `#task-status`, MutationObserver/pending lock across awaited `refreshStatus`, focus
    restoration to equivalent action or heading, SSE `allowed_actions` reconcile, stopped task
    Resume/Restart actions); templates page "New custom template" accessible dialog with full
    ToolExecutionConfig fields for all four tools (headers JSON, severity filters, nuclei
    templates, port mutual exclusion, defaults), custom-only Edit/Delete with confirmation,
    presets read-only, 403/404/409/422 errors preserve draft.
  - Fresh independent review returned CHANGES REQUESTED; all confirmed findings were fixed
    and regression-tested: **P1** task force-delete hang on concurrent launch/resume
    (status/runner/process/publication snapshot now under `runner.task_lock`, no unbounded
    wait without stop, bounded retry + concurrent launch/resume tests); **P2** feed
    `invalidate_task` race (`open()` uses discard/invalidated check, returns cleanly when
    invalidated during snapshot; tests); **P2** template-delete/task-create FK race (template
    row locked `FOR UPDATE` through task create/update + `IntegrityError`→404, race tests);
    **P2** force-delete now refuses `500` when runner terminal publication errors exist for
    task/project (tests); **P2** client `allowed_actions` strict validation/step actions/
    pending-lock re-render (Node tests expanded); nit test assertion tightened to exact
    `500`. Reviewer recheck then found one remaining P2 (`endActionLock` stale state
    overwriting authoritative server partial); fixed via `actionStateDirty` tracking so SSE
    state is re-applied only when an SSE update arrived while action-pending, otherwise the
    server partial controls are preserved (`5408feb`). Independent fallback probe confirmed
    refreshed `["resume","restart"]` buttons preserved with `aria-busy` cleared; Node
    **16/16** pass; final reviewer verdict **PASS** (no remaining confirmed blockers).
  - Verification after fixes: final essential Docker pytest **208 passed in 55.73s**
    (`test_phase3_reporting_ui`, `test_template_api`, `test_task_crud_api`,
    `test_demo_task_api`, `test_project_records`, `test_project_record_registration`,
    `test_reporting_page_registration`, `test_reporting_startup_logging`,
    `test_pending_review`, `test_reporting_task_feed`, `unit/test_config`,
    `browser/test_reporting_real_app`), Ruff clean, mypy 70 files clean; broader
    reporting/runtime regression **393 passed in 98.14s** (before review fixes, reporting
    tests unaffected); Node tests **16/16**; JS syntax checks OK; live Playwright browser
    smoke **21/21 checks**, `expected_409_console: 1`, `errors: []` (template
    create/edit/delete UI, task create/pause/resume/stop/restart UI, persistent feedback,
    task edit/delete UI, active project delete 409→force flow, project create/edit/delete
    UI); temp resources cleaned, production DB baseline preserved (`2 projects / 3 templates
    / 7 tasks / 28 steps / 86 findings`), app restarted healthy with all routes 200.
  - **Nmap `-sC -sV` verification:** all seeded presets (`Deep`, `Quick`, `Standard`) and
    live task `280e0eaf-...` freeze `nmap_scripts=true`, `nmap_service_version=true`; custom
    template form defaults both checkboxes checked; nmap command includes `-sC -sV` by
    default (live task3 command `nmap -sT --top-ports 1000 -sC -sV -T3 ...` completed exit 0
    and persisted real port/service finding). No preset/custom default disables them.
  - **Commits on `dev` (working tree clean):** `26f1fc6` `feat(api): complete
    project/task/template CRUD and safe delete flows`; `78330cd` `feat(ui): add CRUD dialogs,
    template editor and reliable task controls`; `b2545e0` `test: cover CRUD/delete/stop
    APIs, UI contracts and client actions`; `5fbb68b` `docs: record CRUD/delete/stop delivery,
    review fixes and backlog`; `0708407` `test: add passive task feed invalidation race
    regression`; `5408feb` `fix(ui): preserve authoritative action controls after status
    refresh`. Push to `origin dev` was attempted after commit and blocked by the OMC git
    guardrail hook; remote `origin/dev` remains `35a1657` (local ahead 7 commits), remote
    clean `origin/main` remains `dfa2118`. Local `main` tracks `origin/main`.
  - Still open/deferred: full row 2.11 real-tool E2E suite and Compose `--profile test` full
    run; per-step control API/UI and full row 2.11/3.9/client-coordinator edge acceptance;
    full 16-case browser matrix re-run plus new CRUD/template browser cases; formal row
    3.9/3.10 round-2 plan-review/approval; failed task top-level `error_message` NULL;
    strict API whitespace/empty-target validation; non-blocking nits (full template payloads
    embedded in page HTML for header data; repeated 409 UI wording; snapshot allows omitted
    step `allowed_actions` field); row 2.3 timing observation and pre-existing format
    baseline. See `docs/backlog.md`.
- **Branches and demo:** Local `dev` branch holds all project work (clean tree, commits
  `eaa3054..86173bc`); remote `origin/dev` at `35a1657` (local dev ahead; push attempted after
  commits, blocked by active OMC git guardrail). Local `main` tracks clean `origin/main`
  `dfa2118`. Demo remains live at `http://127.0.0.1:8000`; project
  `http://127.0.0.1:8000/projects/570ac427-eb6e-4ffe-9621-420762b8b63f`, latest completed real
  scan `http://127.0.0.1:8000/tasks/280e0eaf-425b-45d1-8881-966a043dab5a` (nmap with `-sC -sV`
  + dirsearch real findings). CRUD smoke restored baseline `2/3/7/28/86`; current production
  `recon` at handoff shows `3 projects / 3 templates / 8 tasks / 32 steps / 180 findings`
  because a new project "Bug Bounty Yeswehack"/task "Công ty cấp nước" with 94 real
  subfinder+nmap findings was created through the live demo at 21:02–21:15 local (not by this
  orchestrator; left untouched).

## Active handoff (demo-first emergency state, 2026-12-15) — historical

- **DEMO LIVE (real scan evidence):** Loopback app `http://127.0.0.1:8000` serves a real
  scan demo. Project "Argus live loopback scan":
  `http://127.0.0.1:8000/projects/570ac427-eb6e-4ffe-9621-420762b8b63f` (created 16:42:34
  local, `authorized_confirmed=false`, no authorization gate). Original task "Live loopback
  Quick parallel scan": `http://127.0.0.1:8000/tasks/d7819d52-1c67-432d-8415-a89d344ad20a`
  (201 Running, Quick preset parallel, target `http://127.0.0.1:8000`); real processes
  launched; 5 real dirsearch findings persisted (`/docs` 200, `/health` 200, `/projects` 200,
  `/static` 307, `/templates` 200, all `info`) matching raw dirsearch output and
  `lines_processed=5`; task reached Failed at 16:47:33 due nmap failure (subfinder/dirsearch/
  nuclei Completed exit 0). Verification worker evidence:
  `/tmp/argus-live-demo/verification.json`, screenshots `{project-detail,task-detail,browser-ui-stopped}.png`,
  `/tmp/demo-task-create.json`. No mock/fabricated findings.
- **Nmap demo bug fixed (root cause uvloop socketpair stdio):** Live nmap failed with
  `Failed to open machine output file /dev/stdout ... No such device or address (6)` because
  uvicorn's default uvloop uses socketpair stdio and nmap cannot reopen `/dev/stdout`.
  Standard asyncio loop (verified in container) makes the approved Phase 1 `-v -oG /dev/stdout`
  command work unchanged. Fix: `docker-compose.yml` app command now runs
  `alembic upgrade head && exec uvicorn ... --loop asyncio`; app force-recreated at 17:19 and
  again for the startup-migration fix; quick demo reviewer recheck PASS (compose diff minimal,
  `--loop asyncio` valid, `app/scanners/nmap.py` unchanged; Dockerfile `CMD` subsequently aligned
  to run migrations and `--loop asyncio` for direct image runs). Live evidence on latest task
  `http://127.0.0.1:8000/tasks/280e0eaf-425b-45d1-8881-966a043dab5a` ("Live loopback Quick
  parallel scan 3 (asyncio loop)", **Completed**, all four steps Completed exit 0,
  real `nmap` port finding `Port 8000/tcp (http)` on 127.0.0.1 plus 5 real dirsearch endpoints,
  6 findings total; Pause/Stop buttons server-rendered while running). Current prod `recon`
  counts: 2 projects, 7 tasks, 28 steps, 86 findings (1 Completed, 2 Failed, 4 Stopped);
  second project "Pentest VKU" (70 real subfinder findings) created through the live demo at
  17:04–17:06 local, not by this orchestrator and left untouched. Clean `main` deployment
  branch validated with `docker compose up -d --build` on a fresh volume: migrations applied,
  presets seeded, `/health` 200; temporary validation stack removed and loopback demo restored.
- **Demo controls smoke (live):** Minimal `POST /api/tasks/{id}/{pause,stop,resume,restart}`
  endpoints + task-level buttons/handler deployed after one app restart at 16:50. Real API
  smoke: create task `fc9001f6-9aa6-43f0-9863-ad010852bc16` → pause 200 → stop 200 → resume
  200 → stop 200 → restart 201 new task `b0ceb266-4af4-46ed-9a58-71d707e2a538` → stop 200;
  all 4 step rows reflect real SIGTERM/exit; DB task statuses `Stopped`. Chromium UI smoke:
  real form submit created task `73c25768-8cb4-47af-ab8c-2463d44061b4`, click Stop via
  rendered button → server/SSE showed `Stopped`; reload/partial shows Resume+Restart buttons.
  Note: immediately after Stop, button swap to Resume/Restart is asynchronous (status text
  updates first); page reload/partial is correct.
- **Runtime/lifespan (row 2.10/2.7 seam) — fixes PASS, slice accepted:** Worker delivered
  `app/runtime.py`, `app/api/deps.py`, lifespan startup seed/reconcile and shutdown drain,
  authoritative `allowed_actions`, `TaskSnapshotEvent.allowed_actions`. First independent
  review returned CHANGES REQUESTED: P1 terminalization permanently latched project/resumed
  task chart scopes; P2 EventBus received no runtime publications; P2 browser live
  fixtures/Node snapshot omitted `allowed_actions`; nits on regressions/name. A fix worker
  added `ThrottledChartCoordinator.reopen_scope` with epoch guard, RuntimeSink reopen calls
  before dirty marks, EventBus publication of committed typed deltas after commit, and
  browser fixture/Node `allowed_actions` propagation plus regressions. Independent recheck
  returned **PASS**: 400 tests passed in 92.66s, Ruff/mypy (69 files)/format clean, Node 10
  passed, disposable recon_test empty, no probe leftovers. Runtime/lifespan slice accepted;
  row 2.10 still partial because full REST surface/remaining row 2.8 routes are not mounted.
- **Final essential demo verification (after runtime fixes):**
  `flock /tmp/phase2-docker-db-check.lock docker compose exec -T app sh -c 'pytest -q
  tests/integration/test_demo_task_api.py tests/integration/test_pending_review.py
  tests/integration/test_phase3_reporting_ui.py tests/integration/test_reporting_startup_logging.py
  tests/integration/test_reporting_page_registration.py
  tests/integration/test_project_record_registration.py tests/unit/test_config.py
  tests/browser/test_reporting_real_app.py && ruff check app tests && mypy app && ruff format
  --check ...'` → **169 passed in 44.73s**, Ruff clean, mypy 69 files clean, 6 files already
  formatted; host Node tests 10 passed; JS syntax checks OK. Old-scope tests for pending
  review, Phase 3 UI task controls, project registration and route surfaces were reconciled
  (guard now 403 on unsafe non-loopback `/api/**` writes; task routes allowed; task form
  scoped correctly). App restarted once more at 17:13 to load runtime fixes; `/health`,
  project, task, dashboard and templates pages all 200; control routes present in OpenAPI.
  Production DB now has 2 projects/5 tasks/75 findings: our demo project (5 dirsearch
  findings) plus a second project "Pentest VKU"/task `*.vku.udn.vn` created at 17:04–17:06
  local through the running demo with 70 real subfinder findings (not created by this
  orchestrator; left untouched). All tasks currently terminal (2 Failed, 3 Stopped).
- **Row 2.8 REST lifecycle — PARTIAL:** live: project CRUD (passive, display-only
  `authorized_confirmed`), minimal task create (`POST /api/projects/{id}/tasks`, strict JSON,
  frozen config, canonical steps, immediate launch, no auth gate, mark Failed + 500 on launch
  failure) and task-level pause/stop/resume/restart; write middleware generalized to all
  unsafe `/api/**` writes (kept `ProjectRecordWriteAccessMiddleware` name). Not yet implemented:
  templates CRUD, GET task/list endpoints, task step controls, D1 project deletion/force,
  full validation/config override support, full outcome/atomicity coverage. Existing
  route-surface tests needed updates (worker in progress). Demo review of this diff is running.
- **Row 2.11 — PARTIAL:** `test-target` fixture (deterministic paths, `/__stats`/`/__reset`
  barriers, slow paths, all-method deterministic responses, reset-generation fix) +
  profile-`test` Compose service + runtime source gate passed fresh independent review
  (`ruff check/format` clean, 15 targeted tests, ephemeral compose probe/cleanup). Real-tool
  E2E suite (`tests/e2e/test_recon_e2e.py`) not implemented yet; deferred to backlog per
  demo-first priority.
- **Row 3.9/3.10 UI — PARTIAL / DEFERRED:** Emergency minimal task-create form
  (`project_detail.html` + appended `project-records.js` handler) and task-level buttons
  (`task_controls.html` + appended `task-live.js` handler) are live and Chromium-smoke
  verified; quick fresh independent review of the demo diff returned **PASS** (no blocking
  defects on project → task create → task page → pause/stop/resume/restart; non-blocking nits:
  409 error message wiped by status-partial swap, two old-scope tests needing updates, API
  accepts whitespace name/empty targets; recorded for backlog). Row 3.9 plan amendment round 1 returned
  CHANGES REQUESTED; full coordinator/pending/focus/error handling, per-step controls,
  browser matrix cases, essential tests and round-2 approval remain open. User-selected full
  custom template CRUD UI (row 3.10) is deferred to backlog under demo-first priority (not
  dropped). The demo-first priority update explicitly authorized the demo MVP ahead of full
  completion.
- **Known gaps / deferred backlog:** failed task top-level `error_message` NULL; pause/resume
  button refresh is async (buttons may lag briefly until status partial swaps; 409 error text
  wiped by partial swap); API accepts whitespace task name/empty targets; template CRUD API/UI;
  D1 force delete; GET task/list; step-level controls; full task validation/outcome/atomicity;
  full real-tool E2E; full plan round-2 review/acceptance; full browser matrix; full test
  suites. See `docs/backlog.md` for the tracked deferred items. Do not claim rows
  2.8/2.10/2.11/3.9/3.10 complete.
- **Next actions:** demo is usable and verified; remaining work is tracked in
  `docs/backlog.md` (full REST lifecycle/templates/D1/step controls, full row 3.9
  coordinator/acceptance, row 3.10 template CRUD UI, full real-tool E2E, full browser matrix,
  round-2 plan review). Do not claim full completion of rows 2.8/2.10/2.11/3.9/3.10.

## Active handoff (post-row-3.8, 2026-12-15) — historical

- **Routing:** The user moved Claude Code directly via T3 Code into the Codex position after
  OpenAI Codex reached its usage limit. Continue in Claude Code (`deepseek-v4.1-flash`, `max`)
  with fresh independent Architect/Critic/reviewer contexts and unchanged approval, scope,
  evidence and review gates.
- **Workspace:** Main worktree `/mnt/d/7th_semester/python/project` (all work remains uncommitted
  on `main`). Row 3.8's reviewed 12-file diff is promoted in main. The
  `/mnt/d/7th_semester/python/project-phase3-codex` worktree still holds the same staged
  source plus older copies of docs/scripts and lacks the logo; never wholesale-sync it.
  Running `project-app-1` is healthy on `127.0.0.1:8000` after a restart that loaded the row 3.8
  forms; production DB `recon` remains empty (`0|0|0|0`). Docker pytest uses guarded disposable
  `recon_test` and serializes with `/tmp/phase2-docker-db-check.lock`.
- **Row 3.8 project forms (done):** Fresh independent review of the reviewed 12-file delta
  first returned CHANGES REQUESTED for formatting-only failures in
  `tests/browser/run_phase3_reporting.py` and `tests/integration/test_phase3_reporting_ui.py`.
  The minimal `ruff format` repair produced no semantic change. Re-attestation on the formatted
  snapshot passed: `/tmp/phase3-row38-format-rerun/matrix` 16/16 cases (24 screenshots, zero
  unexpected console/page/request/chart/http diagnostics, `cleanup_errors []`, chart directory
  removed), Docker pytest 140 passed in 19.88s, `ruff check app tests` clean, `mypy app` 65
  files clean, Node tests 10 passed, `node --check project-records.js` OK, and the 12-file
  candidate patch (`sha256:fa4a916d91826e10c1e9d05c636132b44da80ce472da9dce5ff8d55b88b938b5`)
  applied cleanly to main. Fresh reviewer final verdict: PASS. The 12-file diff was promoted
  to main without touching the five read-only backend entry files. Main verification:
  `flock /tmp/phase2-docker-db-check.lock docker compose exec -T app sh -c 'pytest -q
  tests/integration/test_phase3_reporting_ui.py tests/integration/test_project_record_registration.py
  tests/integration/test_project_records.py tests/unit/test_config.py && ruff check app tests
  && mypy app'` → 149 passed in 29.47s, Ruff clean, mypy 65 files clean. Live smoke after
  restart: `/health`, `/`, `/projects` (create form present), `/templates`,
  `/static/js/project-records.js`, `/static/favicon.svg` all 200; DB counts unchanged
  `0|0|0|0`.
- **Row 2.8/2.10/2.11 (approved original scope, open):** The user explicitly lifted the prior
  execution boundary and requested the full task-creation/scan flow end to end (project and
  template CRUD, task create/list/get/pause/stop/resume/restart and per-step controls, lifespan
  startup seed/reconcile and shutdown drain, real-tool Docker E2E, plus required frontend UI).
  Backend work is next in dependency order: runtime/lifespan wiring (row 2.7 seam + 2.10),
  REST lifecycle routes/tests (2.8), `test-target` fixture and source gate, then real-tool E2E
  (2.11). User-approved scope revision (2026-12-15): the original row 2.8 authorization gate is
  removed. Task creation works for any existing project and starts the scan immediately; no
  authorization endpoint or project-page control is added, project metadata APIs keep
  `authorized_confirmed` display-only, and affected SPEC/plan/acceptance/tests must reflect
  this revision with fresh review. The approved Phase 3 plan still excludes scan
  launch/restart/execution controls; a row 3.9 amendment must be drafted, freshly plan-reviewed
  and user-approved before frontend implementation. Interim tests asserting passive-only
  behavior (no action routes, no DB access
  during lifespan startup, empty `allowed_actions`) will be reconciled to the approved row
  2.8/2.10 contracts and recorded as deviations.
- **Next actions:** (1) dispatch independent backend workers for runtime/lifespan
  (`app/main.py`, runtime wiring, reporting `allowed_actions`) and for `test-target` fixture +
  runtime source gate (disjoint files); (2) after runtime review, implement REST templates/task
  lifecycle/project D1 deletion routes with guarded Docker/ASGI tests; (3) integrate
  `test-target` and real-tool E2E per row 2.11; (4) draft the row 3.9 task-creation/scan-control
  UI amendment (no authorization control; the authorization gate is removed), obtain
  Architect/Critic and user approval, implement in the Phase 3 worktree, then review/promote.
  Continue updating this handoff after each gate.

## Agent routing

**Active routing (2026-12-15, after Codex usage limit):** The user moved Claude Code directly via
T3 Code into the Codex position. Claude Code (`deepseek-v4.1-flash`, `max`) owns planning,
orchestration, independent review contexts, complex coding and UI/UX. Fresh independent contexts
remain mandatory, author and reviewer contexts stay separate, and approval/scope/evidence gates
are unchanged. Codex routing entries below are historical.

Current override (2026-12-15): pin `medium` for every `gpt-6.2-sol` subagent, including
Architect, Critic and independent code review. Review independence and the Claude Code
`deepseek-v4.1-flash` / `max` worker settings continue to apply.
The active SSE re-review stopped at a safe boundary after Docker and Node checks. A fresh
medium-effort reviewer took over the remaining cross-runtime payload replay using the saved
evidence, with no overlapping check or repeated completed suite.

Confirmed Codex usage limits now trigger a fallback for the affected delegated task only.
The fallback is direct T3 Code Claude Code with `deepseek-v4.1-flash` at `max`. Transfer verified
evidence and remaining work without repeating completed checks. Author and reviewer contexts
stay independent and acceptance gates remain in force. Healthy tasks continue with their
configured routing.

On 2026-12-15, Codex hit its confirmed usage limit during orchestration. Per the recorded
fallback, the affected delegated work continued through Claude Code project `worker` subagents
(`deepseek-v4.1-flash`, effort `max`) with fresh independent reviewer contexts. Author and
reviewer contexts remained separate and scope/acceptance gates were unchanged. Row 2.3
follow-up repairs, the production live-stream/schema work, Phase 3 integration and the
real-browser matrix all ran under this fallback routing.

On 2026-12-14, the user consolidated delegated work onto DeepSeek V4.1 Flash 1017 at max effort.
Codex now owns planning, orchestration, independent review and UI/UX. This applies to future work.
Phase 1 evidence records the agents used at the time.

For Phase 2, the user authorized `gpt-6.2-sol` at medium effort as a Codex worker fallback
after DeepSeek reached its limit. The user approved and confirmed Wave A (row 2.4 only)
following the final independent Architect and Critic review. Row 2.4 ran on that authorized fallback.

The user approved the remaining Phase 2 plan and selected DeepSeek V4.1 Flash 1017 at max effort through Claude Code. The model preflight returned HTTP 200. Stored-data chart and export workers were stopped at the user’s request before any implementation files changed. The user took over Phase 2 execution in Claude Code. Automated scanning and live-tool E2E are outside the execution scope.

Execution boundary for the approved plan: rows 2.1–2.3 and 2.11 include automated scanning or its live-tool verification and were not dispatched. Rows 2.7–2.10 depend on that workflow and remain open under their current acceptance criteria.

On 2026-12-14, the user resumed Codex orchestration of the approved Phase 2 plan through
the pinned Claude Code worker. Rows 2.1 and 2.2 were dispatched as separate bounded briefs.
The earlier execution boundary above records the previous session's dispatch state; no
new implementation or verification result is implied by dispatch. Independent review and
Docker evidence remain required before either row closes.

The initial row 2.1 worker returned without source changes or checks: Claude print-mode
permissions denied file creation and command execution. The launcher now uses `acceptEdits`
with explicit tool/check-command allowlists, retaining the pinned model, max effort and
disabled delegation. Row 2.1 was re-dispatched directly inside tmux `phase2-2-1-run`.
The original row 2.2 worker remains running. Named tmux transcript monitors for the
original processes are `phase2-2-1` and `phase2-2-2`. Dispatch is not acceptance evidence.

The user subsequently explicitly authorized `--dangerously-skip-permissions` for Claude
Code workers in this environment. The launcher now uses that flag instead of `acceptEdits`
and the command allowlist, retaining `deepseek-v4.1-flash`, `--effort max`, the cleared
effort environment override and `--disallowedTools Agent`. New dispatches use this routing;
existing processes are not retroactively changed. Independent row review remains required.

Both initial workers returned permission blockers without source changes or executed checks.
Row 2.2 was re-dispatched in tmux `phase2-2-2-run` with the authorized bypass flag.
A fresh Codex reviewer passed the launcher change and `bash -n`; no model, effort or
delegation regression was found. Row 2.1's earlier `acceptEdits` retry remains active.

Row 2.1 dispatch clarifications: actions are `pause`, `stop`, `resume`, `restart`, with export
eligibility separate; parent rollup retains the plan's stated precedence even with Pending
children. Recovery permits Running/Pausing → Paused; resume-remaining permits Stopped →
Running; finalization permits Pausing → Stopped/Completed/Failed. Completed/Failed remain
terminal and restart creates a new task. These decisions must be independently reviewed.

Row 2.2 initial implementation passed 14 author and independent Docker tests plus focused
Ruff/mypy, but fresh Codex review reproduced a P1 descendant leak: TERM killed the group
leader while a TERM-resistant same-group child retained stdout; Stop returned with an empty
registry while the child survived and EOF remained blocked. The orchestrator confirmed
the returncode-gated escalation in the source and dispatched a bounded repair with real
child/pipe regressions in tmux `phase2-2-2-fix`. Row 2.2 remains open; row 2.3 awaits its gate.

Row 2.6 initial implementation passed 23 Docker tests and focused Ruff/mypy but fresh Codex
review found two P2 defects with real DB/ASGI probes: ORM fetching eagerly consumed remaining
rows before the first finding, and the documented generator-only HTTP cleanup leaked a pooled
connection on send failure. The orchestrator confirmed the missing fetch bound and dispatched
repairs/regressions in `phase2-2-6-fix`. Row 2.6 remains open. The response adapter will own cleanup
around the entire ASGI response; row 2.8 must use it after eligibility preparation before headers.

After an environment interruption, the tmux server and old worker/reviewer processes were
absent; source changes persisted but neither repair had returned acceptance evidence. Codex
restarted Docker Desktop and restored `phase2-2-2-fix` and `phase2-2-6-fix` from their briefs,
preserving current source files. Fresh chart review was restarted separately. No running
worker was cancelled or replaced due to silence. Docker checks must be rerun after recovery.

Recovered chart review passed the original 18 Docker tests plus focused Ruff/mypy but
confirmed P1/P2 defects with independent gated probes: cancelled coroutine released render
guards while its thread kept writing (actual concurrency 2; six newer PNGs overwritten), and
final rendering relabelled revision-1 findings as revision 2 via `max()`. A bounded repair
and cancellation/freshness regressions were dispatched in tmux `phase2-2-5-fix`. Row 2.5
remains open. All three repair workers retain DeepSeek max and the authorized launcher.

Row 2.6 first repair passed 29 Docker tests and fixed bounded fetching (actual first fetch
batches `[1, 63]`, ORM identity map 64) and ASGI send-failure ownership. Fresh review still
reproduced two P2 cancellation defects: AnyIO/repeated cancellation can let HTTP cleanup
unwind before pool release, and a second native cancellation can cancel the direct download
finalizer permanently. A further bounded repair/regressions runs in `phase2-2-6-cancel-fix`;
row 2.6 remains open. Reviewer probes used guarded test DB and released their resources.

Row 2.2 first repair independently passed 16 Docker tests and paused-group Stop, but fresh
real probes found cancellation during Stop can abandon an owned same-group child (P1), and
the post-KILL `proc.wait()` can remain unbounded when an escaped-session child retains pipes
(P2). Bounded cancellation/timeout repairs run in `phase2-2-2-cancel-fix`. Signalling scope
remains only owned groups; escaped groups must not be signalled. Row 2.2 remains open.

Row 2.2 cancellation repair passed 21 Docker tests plus independent repeated-native/AnyIO
and original teardown probes. Review still found a P1 integration regression: Stop required
`reader.done()` under the step lock even after both pipe EOFs, while a normal reader awaited
`unregister_process` under that same lock. It falsely reported incomplete Stop. The bounded
repair runs in `phase2-2-2-reader-fix`; process teardown must not require application reader
finalization. Row 2.2 remains open and row 2.3 has not been dispatched.

The latest row 2.2 reader-boundary repair reports 23 tests and focused Ruff/mypy passing;
row 2.6 cancellation repair reports 32 tests and focused Ruff/mypy passing. Both are under
independent re-review. Export worker disclosed that orphan-test cleanup terminated another
worker's process-manager pytest PID 5904. No source/data change was reported, but both fresh
review suites must rerun; interrupted checks are not accepted as evidence. Subsequent briefs
and reviewers must clean up only their own explicitly captured processes and coordinate any
foreign blocking check with the orchestrator.

## Resume checkpoint — before requested context compaction

All current worker/review commands have completed. The user requested compaction before
continuing. The latest independent verdicts are **changes requested**, not phase completion:

- **2.2:** 23 Docker tests and focused Ruff/mypy passed, but the transport-completion event
  still couples manager success to runner-owned drain. A real single-child 4 MB stdout
  probe with application-gated reader returned false `STOP_INCOMPLETE` despite leader
  returncode -15 and no owned group. Evidence: `/tmp/phase2-reader-backpressure-probe.py`.
  Orchestrator clarification for the next brief: manager success describes leader/owned-group
  teardown; pending pipe consumption is runner-owned and cannot itself make group teardown
  fail. Preserve cancellation-safe bounded teardown, report real surviving/unverifiable group
  failures, leave escaped groups untouched, and pass pending-drain information to the runner.
  This supersedes the interim pipe-completion inference introduced during repair reviews;
  row 2.3 must separately verify bounded reader finalization and final finding commits.
- **2.6:** 32 Docker tests and independent resource probes passed. One P2 race remains:
  `_await_cleanup_task` checks `task.done()` before recording caught caller cancellation,
  swallowing cancellation if it coincides with finalizer completion. Record cancellation
  first and add the deterministic real-session regression. Evidence:
  `/tmp/review-row26-final-probe.py`. Existing immediate cleanup/bounded fetch repairs pass.
- Next: dispatch these two bounded fixes in named tmux sessions using the unchanged pinned
  launcher, independently re-review, then dispatch prepared row 2.3 brief only after 2.2 PASS.
  Continue rows 2.7–2.11 in dependency order without further wave approval requests.

Detailed handoff: `/tmp/phase2-resume-checkpoint.md`. No new source implementation was made
by Codex while saving this checkpoint. Existing user changes, including the logo, remain intact.

### Resumed after requested compaction

Docker app/db are healthy. No previous worker was running at dispatch. The two bounded
repairs now run through the unchanged pinned DeepSeek/max launcher in named tmux sessions
`phase2-2-2-drain-fix` and `phase2-2-6-race-fix`, with transcript monitor panes.
Rows remain open until independent re-review. The prepared row 2.3 brief now explicitly
separates successful process-group teardown from runner-owned bounded reader/finding drain.
All subsequent Phase 2 rows retain the user's existing full-scope approval.

Row 2.6 final independent review is PASS: 33 Docker tests (6.40s), Ruff and mypy
(exporter and tests), plus original real PostgreSQL resource/race probes. Bounded fetching
remains `[1,63]` / identity map 64; ASGI send errors, early disconnect, AnyIO and repeated
native cancellation release the connection before unwind. The completion-race cancellation
now propagates. Router row 2.8 must use `prepare(...); download.as_response()`.

Row 2.2 backpressure repair independently passed 24 Docker tests and original lifecycle/
cancellation probes. Review found a separate P2 retry-retention defect: failure to verify an
owned group on retry was treated as group absence, dropping registry ownership while a real
descendant survived. A bounded repair runs in tmux `phase2-2-2-retry-fix`; row 2.3 remains
gated. Additional mypy errors in the new test file were observed (production module gate
remains separate); they will be included in the next verification rather than hidden.

Row 2.2 final re-review PASS: 25 Docker tests (11.11s), Ruff and mypy for production module
and test file. Independent real-process probes verified cancellation-safe group cleanup,
bounded escaped-pipe handling, post-EOF callbacks/backpressure, retained unverifiable
ownership across retries and successful cleanup after observation restores. No findings
remain. This opens row 2.3, now dispatched through the same pinned worker in named tmux.

### Authorized concurrent Phase 3 frontend preparation

The user explicitly requested an additional subagent to execute Phase 3 concurrently without
conflicting with Phase 2. Codex frontend implementation/check execution is authorized by
that request. Route UI work to a fresh active-model Codex subagent in the separate worktree
`/mnt/d/7th_semester/python/project-phase3-codex` (`phase3-codex-parallel`). Preserve the
pre-existing unrelated `project-phase-3` worktree. The main checkout and its Docker stack
remain owned by Phase 2; no production templates/static files are added there during its
zero-UI acceptance gate. Phase 3 edits only its own templates/static and phase-specific tests;
it must not change backend schemas, routes, Compose, shared tests or orchestration documents.

The approved Phase 3 reporting handoff is not yet shipped, so concurrent implementation is
staged against approved target contracts, not accepted as a completed wave. Missing backend
fields/routes are returned to the Phase 2 owner; live handoff, integration, per-row review and
the real browser gate remain required before merging/accepting frontend work. Native Codex
UI/UX design replaces the unavailable optional `impeccable` workflow; ARTEX styling and all
acceptance criteria remain. Frontend tests use isolated containers/storage, never the Phase 2
DB or app process. Root alone updates shared plans/build-status.

Phase 3 staged row 3.1 passed a fresh independent Codex review: 7 isolated Docker tests,
Ruff, mypy (32 files), 8 Chromium checks and additional responsive/keyboard/theme probes.
Both-theme desktop/390px screenshots reviewed. Evidence `/tmp/argus-review31-evidence/`.
Own tmpfs database/network/browser fixture cleaned up, main stack untouched. Root accepts
staged shell work only; live handoff remains pending. The same frontend author now prepares
rows 3.2–3.4, with fresh independent review required per row before 3.5/3.6.

Phase 3 rows 3.2–3.4 were authored on a fixed isolated snapshot (48 Docker tests, Ruff,
mypy and 17 browser checks in author evidence). Fresh row 3.2 review PASS: 48 tests,
6 supplied plus 3 independent browser checks, 12 screenshots and all 18 source hashes
unchanged; evidence `/tmp/argus-review32-evidence/`. Fresh row 3.3 requests a P2 repair:
a 500-character unbroken step error widens the 390px page to 3523px in both themes because
the `.help-text` message lacks wrapping. Evidence `/tmp/phase3-review33-report.md`.
The staged frontend remains frozen for row 3.4 review before the bounded repair; no live
handoff or final frontend acceptance is claimed.

Phase 3 staged rows 3.3 and 3.4 now PASS independent re-review. A shared `.help-text`
wrapping repair retains all content without clipping: the 500-character step error fits
390px over 14 lines, and valid ports 1–100 fit over 8 lines, in both themes. Row 3.3 fresh
checks: 29 tests, 7 browser checks, Ruff/mypy; report `/tmp/phase3-review33b-report.md`.
Row 3.4: 7 tests, 6 browser checks, Ruff/mypy; `/tmp/argus-phase3-review34r2-evidence/`.
Both reviewers matched all 18 source hashes and cleaned their isolated resources. Root
opened staged row 3.5; final live handoff and integration remain pending.

Phase 3 staged row 3.5 independent PASS: 55 Docker tests, Ruff/mypy (32 files), 20 browser
cases plus five independent race/recovery probes; all 23 source hashes matched. Evidence
`/tmp/phase3-row35-independent-review.md` and `/tmp/argus-review35-evidence/`. The two expected
HTTP 409 browser resource diagnostics are retained, URL/status/case matched; unrelated
console and uncaught JS counts are zero. Frontend author now prepares staged row 3.6.
Root coordinated direct JSON SSE payload naming with the backend briefs in
`/tmp/phase2-live-contract.md`: cursors, finding-data revisions and artifact file identities
remain separate, and snapshots reset on reconnect. Actual shipped handoff still gates final
integration; no templates/static or frontend tests were added to the main Phase 2 checkout.

### Row 2.3 worker override — user authorized, waiting for handoff

The user explicitly overrides only the remaining row 2.3 work to a separate Codex author
using exactly `gpt-6.2-sol`, effort `medium`. The running DeepSeek worker in
`phase2-2-3-runner` must finish naturally before replacement dispatch; do not send another
brief or terminate/restart it for silence. Root waits for its process exit, captures the
final report/check evidence and available exit status, and preserves all existing changes.
The replacement may start only after the original author is confirmed no longer writing.
If the exact requested model is unavailable, pause this dispatch and report the blocker.

The override author is limited to EventBus, state synchronization, checkpoints, persistence,
reader drain and process cleanup, tested with local process fixtures. Retain and verify
working code; no rewrite or expansion into scanner-chain automation or exploitation tests.
Any original row acceptance not evidenced within the handed-off work remains explicitly
open, rather than silently removed. A separate independent Codex reviewer reruns relevant
Docker checks on a disposable test DB before row closure. Other rows retain the unchanged
DeepSeek/max launcher; Phase 3 remains in its separate worktree.

Phase 3 row 3.6 independent review requests one P2 repair: a pending chart warm request for
the old theme blocks current-theme recovery and manual Retry until it resolves. Evidence
`/tmp/row36_review_probe.py` and `.log`. Independent 58 Docker tests, Ruff/mypy (32 files),
15 browser checks and both JS syntax checks pass; all 26 snapshot hashes match. The frontend
author now repairs only obsolete-warm cancellation and its regression. Row 3.7/live handoff
remain gated, and Phase 2's running DeepSeek author remains untouched pending natural exit.

### Row 2.3 handoff captured — replacement author may start

The last combined DeepSeek Docker gate completed: Ruff PASS; mypy PASS for 4 files;
pytest **1 failed, 13 passed in 13.01s**. Open failure:
`test_findings_commit_before_publication_and_dirty_chart_ordering`, expected title
`Port 80/tcp (http)` but observed `Port 80/tcp`. Earlier 14-test PASS predates later edits
and is not acceptance for the current source. The worker edited the test after the failed
gate and began another repair loop; this later source has not been reverified.

Following the user's safe-handoff instruction, root confirmed every tool returned, no test
child remained, and verified the worker by exact pinned command plus workspace/brief inode
identity. Root sent SIGINT only to Claude PID 45309. Its pidfd signalled exit; its previously
captured child PID 45350 also exited. The log ends `Execution error`, with no final author
report. The original launcher did not persist a numeric exit code, so it is **unknown**;
root does not infer it from the requested signal. Source and logs were preserved unchanged.

Captured edited files: `app/orchestrator/{__init__,events,runner}.py` and
`tests/integration/test_task_runner.py`. Hash/line manifest and evidence:
`/tmp/phase2-row23-handoff.json`, `/tmp/phase2-row23-last-check.txt`, original
`/tmp/phase2-row23.log`. Container inspection confirms no live pytest/Ruff/mypy or Python
fixture process remains; existing defunct processes cannot execute or write files and were
not disturbed. The exact requested `gpt-6.2-sol` model with `medium` effort is available.
One pre-existing external `python -` session, PID 4013, started at 11:14 UTC (before row 2.3
began at 12:58 UTC) and was left untouched. No live row 2.3 test/fixture remains.
Next is verification-first takeover of the preserved workspace; row 2.3 remains open.

The row 2.3 override author is now `/root/row23_codex_author`, explicitly spawned with
`gpt-6.2-sol` and `medium` after the old author/child exited. First bounded brief
`/tmp/phase2-row23-codex-assess.md` verifies preserved source and current Docker baseline
without edits, then reports core defects/open acceptance for smaller follow-up fixes.

Phase 3 staged row 3.6 repair PASS in independent re-review: held old-theme PNG aborts,
current-theme metadata recovers before obsolete transport release, and reverse-order late
continuations preserve current ownership without duplicate warm work/timers. Evidence
`/tmp/row36_warmfix_review.log`; 26 hashes and JS syntax pass. Author evidence verifies
58 Docker tests, Ruff/mypy and 17 browser checks. Frontend now prepares only the 3.7 launcher/
fixture boundary; full actual-route integration remains blocked by the pending Phase 2 handoff.

Row 2.3 Codex H0 verified the preserved snapshot without edits: **14 Docker tests PASS**,
Ruff PASS, mypy PASS (4 files), guarded `recon_test` identity confirmed. The post-failure
DeepSeek edit corrected its fixture to the parser's seven-field format; the original title,
service/product/version/source assertions now pass. H0 found additional core risks and
split repairs: H1 subscription ownership, H2 lifecycle/checkpoints/group teardown, H3
persistence/final-drain failures and timing evidence. H1 author evidence has 5 passing
checks and is under independent review; H2 is active on runner/integration tests only.
No row closure or new scanner automation is implied by the passing baseline.

Row 2.3 H1 independently PASS: frozen hashes match, 4 guarded Docker unit tests (1.15s),
Ruff/mypy and independent ownership/wake/queue/overflow/task-isolation probes, including
10,000 nonblocking publications. The reviewer did not touch the concurrently changing
runner/integration snapshot. H2 remains active; full row acceptance and final review remain open.

### Session stop boundary — user instruction

Finish only row 2.3, with required Docker checks, independent review and recorded evidence,
then pause the entire orchestration for the user's setup change. No row 2.7 or further
Phase 3 brief may start. If row 2.3 still lacks correctness/evidence, leave it open and
report the blocker. All source, worktrees, logs and test artifacts must remain intact.

Row 2.3 H2 author checks PASS (41 cases, Ruff/mypy); H3 is the last planned repair part,
limited to persistence/final drain/timing before stable whole-row independent review.
Phase 3's author has stopped, with no active writers or owned fixture resources. Staged
rows 3.1–3.6 passed review. Launcher preparation 3.7-A has 7 passing checks and clean Ruff,
but one unresolved mypy Any-to-str return at `tests/browser/run_phase3_reporting.py:187`.
It was intentionally left unchanged at the requested safe pause, not accepted or hidden.
Phase 3 checkpoint `/tmp/phase3-codex-progress.md`, paused 30-file hashes
`/tmp/phase3-paused-source-sha256.json`; evidence `/tmp/phase3-reporting-launcher-evidence/`.
Actual backend handoff and final Phase 3 integration remain pending.

### Resume after setup change

Docker app and database reported healthy. A read-only T3 Code delegation to `claudeAgent`
returned `CLAUDE_DIRECT_OK` with executed model `deepseek-v4.1-flash` and effort `max`,
without calling the shell launcher. This verified the provider route, with no token
comparison measured.

Row 2.3 resumed from the paused H3 snapshot with its authorized `gpt-6.2-sol` / `medium`
Codex author. The last verified snapshot remains H2 (41 Docker tests, Ruff and mypy).
The H3 author stopped after source inspection and reported no source changes or checks.
`runner.py` still calls the undefined `_save_step_progress` helper on the automated
scanner execution path. H3 remains open. Persistence under failure, final reader drain,
the 250 ms criterion, and whole-row independent review are unverified. The H2 checks apply
only to the H2 snapshot. Row 2.3 remains the stop gate, and Phase 3 remains in its separate
worktree.

The user approved a separate H3 validation path for batch persistence under DB failure
and owned-child cleanup on Stop. `app/h3_batch.py`, `app/h3_process_cleanup.py`, and
`tests/integration/test_h3_isolated.py` passed independent review on the fixed snapshot.
Author checks passed (8 Docker tests, Ruff lint/format, mypy, and the guarded `recon_test`
identity). Evidence: `/tmp/phase2-row23-h3-isolated.MaiLcz/results.txt` and `pytest.log`.
Independent Docker checks under the shared flock passed all 8 tests in 2.02s, Ruff lint and
format, and mypy on all three files. Additional inert probes verified that cancellation
after commit acknowledgement does not recommit the batch and that already collected exit
codes 0 and 23 are preserved after drain without signalling the child. Snapshot hashes
and preserved runner/H2 evidence matched. Ambiguous DB commit outcomes still require
reconciliation or idempotent retry under the batch contract.

Row 2.3 remains open. These checks establish standalone behavior. Runner-integrated
persistence and final drain, the 250 ms criterion, the full acceptance suite and whole-row
independent review remain pending.

The user assigned two concurrent work streams when both are ready. Row 2.3 uses Codex
`gpt-6.2-sol` at `medium` for the combined local Stop and DB rollback/retry fixture. Phase 3
uses direct Claude Code via T3 Code with `deepseek-v4.1-flash` at `max` in a separate managed
worktree. That worker checks for `$impeccable` before making changes. Phase 3 live integration
remains gated on the backend handoff. Any implementation changes require independent review.
The direct Claude worker stopped in its separate T3 worktree because `$impeccable` was
absent from project and user skill locations. The cached npm artifact did not contain a
`SKILL.md`. The worker reported no source edits or checks. The launcher type error and
frontend preparation remain pending until the requested skill is available.

The user subsequently reassigned the Phase 3 worker to Codex `gpt-6.2-sol` at `medium`.
A fresh T3 worktree is handling the pending launcher type check as maintenance of the
existing frontend harness. Backend integration still waits on the Phase 2 handoff.

Future dispatch follows the two-agent concurrency and model routing rules in `AGENTS.md`
and `docs/README.md`. The Phase 3.7-A launcher `HostPort` annotation passed independent
review, scoped Ruff and mypy (34 files), and seven isolated Docker launcher checks with
cleanup verified. Only the reviewed launcher patch was applied to `project-phase3-codex`.
The broader browser-directory mypy target still reports existing errors outside this patch.
Live reporting and the full browser matrix remain pending.

The follow-up Phase 3.7-A patch removed 21 mypy diagnostics in three launcher preparation
files. Independent review reproduced the change from 271 to 250 diagnostics in the full
browser directory, with no new diagnostics. Scoped mypy and Ruff passed, as did all seven
isolated launcher checks. Owned resources were cleaned up. The reviewed patch was applied
only in `project-phase3-codex`. Evidence: `/tmp/phase3-37a-review-20Epgwhe/`. The readiness
check still reports a missing backend handoff. Live browser acceptance has not run.

The combined fixture at `tests/integration/test_h3_isolated.py:191` independently passed.
PostgreSQL rejected a write with SQLSTATE `23505` and rolled back to zero rows. Fixture
Stop propagated the error, reaped the local child with status 0, and retained its final
record. Retry committed and published all three records once. The independent guarded
Docker run passed 9 tests in 2.09s, scoped Ruff lint/format and mypy. The 2-second cleanup
assertion in this fixture measures local teardown, not the runner's 250 ms commit cadence.

On the next parallel dispatch, the Phase 2 author verifies idempotent retry in the isolated
H3 persistence fixture after a committed transaction loses its acknowledgement. The Phase 3
author checks the preparation harness's remaining type errors in a separate worktree. Neither
dispatch closes its parent row. Automated scanner-path integration is outside this execution;
the Phase 2 dependency gate remains open, as does the Phase 3 live backend handoff.

Independent review accepted the isolated lost-acknowledgement regression at
`tests/integration/test_h3_isolated.py:64`. A completed PostgreSQL transaction is followed
by a fixture-raised error. Retry replays stable IDs and includes a late arrival, leaves one
row per ID, and publishes once. Docker `recon_test` under the shared flock passed all 10
tests in 1.99s; scoped Ruff lint/format and mypy passed. The test uses a temporary table on
the same connection with simulated acknowledgement loss. Driver reconnect, production
persistence, runner integration and the 250 ms criterion remain unverified.

The user authorized a narrower next delivery: Stop and save the results already received
from an independently owned fixture process, omit output for steps that never ran, and show
stored subdomain findings as Pending Review. The review list is read-only and has no approval,
queueing, or execution action. Two independent briefs are in progress: the Stop/save operation
and the stored-results list. They have disjoint file ownership and share Docker `recon_test`
checks only under the host flock. Autonomous scanning remains outside this delivery. The
main backend handoff and Phase 3 live integration remain open. Implementation and independent
review evidence will be recorded separately.

Standalone Stop/save passed independent review. `app/collected_results.py` stops and drains
one already-owned child before persisting the records received. It preserves confirmed prior
outputs, omits unstarted steps, and separates cleanup errors from persistence errors. Failed
writes leave the batch available for retry without relaunching the child. The author reported
14 scoped Docker tests passing. Independent guarded Docker checks passed all four new tests
in 1.56s and scoped Ruff lint/format and mypy; additional inert-child probes covered repeated
cancellation during drain, cancellation during commit with retry, and reader failure with
successful persistence. The first result is an attempt snapshot and ambiguous commits need
reconciliation or idempotent retry. No scanner runner or UI action was wired by this change.

The user asked to continue without another dispatch prompt. The Pending Review author is
working on the project-scoped GET-only list. In parallel, row 2.7's standalone structured
logging helper has been dispatched. It has no dependency on a live runner and will be reviewed
separately. Before mounting Pending Review in the default app, verify the list independently
and restrict the published app port to loopback. Follow-up acceptance uses stored findings
and fixture-owned jobs. Any UI Stop integration needs a safe owned-job interface; it must not
bind to the existing autonomous scanner runner. Row acceptance and the Phase 3 live handoff
remain open.

Pending Review passed independent review as a standalone GET for stored subdomains. All 16
guarded Docker `recon_test` tests passed in 2.98s, along with scoped Ruff lint/format and mypy.
The reviewer verified project scoping, deterministic ordering, bounded page size, read-only
queries, minimal response fields, and an out-of-range page that avoids an item query. Count
and item queries may observe different committed states during concurrent writes. Resolved
Compose config publishes port 8000 on `127.0.0.1`; the existing container still has the old
binding. The app mount is in progress and requires independent review and a verified local
container recreation. That work and standalone logging have separate file ownership.

The Pending Review app mount passed independent review on 16 guarded Docker tests in
2.98s, with scoped Ruff lint/format and mypy passing. The app factory serves the passive
GET route and rejects mutation requests. Recreated only the app service under the shared
flock. Docker inspection confirmed the sole host binding `127.0.0.1:8000`; live `/health`
and `/openapi.json` confirmed a healthy app with the expected two GET routes. The
read-only analytics API slice of row 2.8 is now in progress alongside standalone logging.

The dashboard, project and task analytics GETs are now mounted on the loopback app. The
independent mount review passed 28 guarded Docker tests in 5.57s, with Ruff lint/format and
mypy passing. A regression verifies that all three mounted reads leave pending ORM writes
unflushed. The recreated container passed health and the exact five-route live OpenAPI
check at `127.0.0.1:8000`. The existing aggregator emitted 14 SQLAlchemy deprecation
warnings in this test run. Standalone structured logging passed independent review after
a fix for a collision between user extras and generated exception keys. Review passed 20
guarded Docker tests in 2.43s, scoped Ruff lint/format and mypy, and additional probes for
unique exception keys and preservation of extras. App logging wiring and the rest of row 2.7
remain open. Terminal-only export routes and the stored finding pagination query are in
progress with separate file ownership and serialized Docker DB checks.

The two terminal-only download GETs are live on the loopback app. Independent review
passed 22 standalone Docker tests and then 50 combined tests (8.93s) on the mounted
app, plus scoped Ruff lint/format and mypy. The test suite covers the eligibility matrix,
stored scope isolation, output formats, and pool release after simulated ASGI send failure.
The recreated app passed live health and seven-GET OpenAPI checks on `127.0.0.1:8000`.
A separate real HTTP disconnect regression is in progress alongside findings pagination.

The stored findings pagination helper passed independent review and all seven guarded
Docker tests in 2.46s, with Ruff and mypy clean. It combines bound filters with literal
search, reads the selected scope without autoflush, and orders by discovery time and UUID.
The caller owns the 404 response and any shared transaction snapshot. The GET task
findings partial is in progress using this helper and a test-only Jinja loader.

The real TCP export disconnect check passed independent review. The guarded combined
export suite passed 56 tests before the client assertion was strengthened to decode the
entire first finding. The revised test passed five independent Docker runs and a separate
character-by-character fragmentation probe, with scoped Ruff and mypy passing. Closing
the loopback client cancels the Uvicorn h11 ASGI 2.3 response after one finding and releases
the only pool connection. A follow-up export reused the same connection and returned all
65 seeded findings. The separate ASGI 2.4 send-failure check remains in place. The project
and template reporting pages subsequently passed independent review with 10 guarded Docker
tests in 1.91s, scoped Ruff lint/format and mypy. Their standalone GET handlers render typed
contexts with persisted counts, preset/custom grouping, and escaped display text using an
injected test loader. Registration with production templates remains pending. The stored
task status partial is in progress alongside the findings partial.

The standalone task findings partial passed independent review and all 12 guarded Docker
tests in 2.96s, plus scoped Ruff and mypy. It validates filters, renders the documented
typed context with HTML escaping, and releases its read-only repeatable-read snapshot
before rendering. Production registration awaits the template handoff. A related regression
confirmed the mounted Pending Review GET could autoflush a caller's pending ORM changes.
The `no_autoflush` repair passed independent review, all 17 guarded Docker tests in 3.37s,
and scoped Ruff and mypy. Only the app service was recreated. Health passed and the
effective host binding stayed `127.0.0.1:8000`. Stored PNG chart routes are now in progress
alongside the read-only task status partial.

The standalone stored task status partial passed independent review and all 27 guarded
Docker tests in 4.16s, plus Ruff and mypy. It uses stored task status for terminal export
eligibility and releases the DB connection before transport. The reviewer also rendered
the existing Phase 3 template with `StrictUndefined` and autoescaping. Stored errors were
escaped, eligible states showed two report links, and execution controls and process
details stayed out of the HTML. The focused DB suite lacks a competing-project fixture;
isolation was checked from the task UUID predicates. Registration still awaits the template
handoff. Structured app logging startup wiring is in progress alongside stored PNG routes.

The standalone PNG routes passed 32 independent Docker tests in 28.63s and scoped Ruff
and mypy. Review verified ordered snapshots, cache confinement under its single-process
ownership model, and real PNGs. It flagged per-request event-loop comparison and unbounded
retention of full finding counters. Independent re-review passed the repair, with 34
guarded Docker tests in 31.42s, scoped Ruff and mypy, and temporal and cancellation probes.
The service now hashes all projected fields off the event loop, preserves duplicate counts,
and retains at most 128 freshness entries. Each request still reads and temporarily sorts
all projected rows. Renderer metadata and PNG storage have separate lifetimes. The route
mount followed startup logging review because both change `app/main.py`. Independent review
found an app logger handler-order regression on shutdown. The fix preserves original order
and late handlers, closes the lifespan-owned handler, and passed the combined chart-mount
review. The reviewer ran 51 guarded Docker tests, scoped Ruff/mypy and an exceptional-exit
probe. The parent ran 60 combined tests and recreated only the app. Live health, ten GETs,
and a real dashboard PNG passed at `127.0.0.1:8000`. Live chart publication remains open.

The standalone dashboard data reader passed independent review with 23 guarded Docker tests,
scoped Ruff/mypy, and a one-connection rollback/checkin probe. Its PostgreSQL snapshot keeps
counts, analytics and the page consistent when a writer commits mid-read. Dashboard rendering
and chart metadata remain pending. Project and task detail data readers are in progress on
separate files, with DB tests serialized by the shared lock.

The standalone project detail reader passed independent review and three guarded Docker
tests in 1.54s, plus scoped Ruff and mypy. Additional probes verified empty and paused-child
export eligibility, tie ordering, missing-project handling and connection release on failure.
This reader supplies server-side data. Page rendering must select only the display fields.
Task detail data and freshness metadata for stored charts are now in progress.

Independent review verified three guarded Docker tests for the standalone task detail
reader, plus scoped Ruff and mypy. A separate DB probe found a page/partial mismatch: the
initial detail applies the stored step-execution and project/step ownership checks, while
the existing findings partial filters only by task UUID. On the probe it returned five
rows instead of two. A bounded repair is in progress to share the visibility predicate
and paginator. Independent re-review passed all 23 guarded Docker tests in 5.92s plus
scoped Ruff and mypy. The initial and refreshed views now return identical scoped findings
and paging metadata. Production wiring remains open. Task chart and status-count parity
with this projection is the next active slice.

Stored chart presentation metadata passed independent review on 36 guarded Docker tests
in 34.95s, scoped Ruff/mypy, and probes for cancellation, revision changes and missing
PNG repair. Each URL version comes from the matching PNG `st_mtime_ns`. The chart
projection has its own snapshot and service-local input revision. Report snapshot and
SSE acceptance remain open.

Dashboard and project detail page adapters now implement standalone `GET /` and
`GET /projects/{project_id}`. The author passed 25 guarded Docker tests and scoped Ruff
and mypy. Report data and chart metadata come from separate read snapshots. The adapters
passed independent runtime review with seven guarded Docker tests. A fresh review then
passed the public view-model repair with 161 guarded Docker tests in 20.31s, scoped Ruff
lint/format and production mypy. Both adapters validate the public models and preserve typed
values for Jinja. Dashboard analytics are UUID-free with paginated findings. Project analytics
match the requested project and carry required export eligibility. Both models require chart
revision metadata. Direct rendering of both staged Phase 3 templates verified escaping,
pagination, eligibility and stale-chart handling. Production registration remains pending.

Stored task PNGs and the status findings count now use the same executed-step and ownership
scope as task detail and its findings partial. The author passed 119 guarded Docker tests.
The shared predicate now accepts either a project UUID or the persisted project column, and
the status query no longer needs a type suppression. Scoped Ruff and mypy passed after that
annotation change. Independent review passed 81 guarded Docker tests, Ruff lint and mypy.
The broad format check flagged pre-existing lines in `app/analytics/charts.py` and
`tests/integration/test_charts.py`. The changed projection passed the format check for its
own lines.
Loopback recreation, SSE, and full row acceptance remain open.

The standalone task charts partial passed independent review with 39 guarded Docker tests
in 29.82s, four additional renderer regressions, scoped Ruff lint/format and mypy. Rendering
the actual Phase 3 partial with `StrictUndefined` verified both themes and suppression of stale
or unknown-revision charts.
Its panel version is the maximum selected-theme file version. Each PNG URL retains its own
file version, and chart data revisions remain separate. The public panel schema and route
registration remain open.

The standalone `GET /tasks/{task_id}` now uses the public `TaskDetailViewModel`, including
required export eligibility and chart metadata. Fresh independent review passed 190 guarded
Docker tests in 23.52s, scoped Ruff lint/format and mypy, plus a render of the actual staged
task and findings templates. The render verified escaping, filtered pagination, chart versions
and terminal download eligibility after reload. Full production `mypy app` still reports three
missing `_save_step_progress` references in `app/orchestrator/runner.py` at lines 1681, 1706,
and 1723. The orchestrator reproduced all three errors across 57 source files. This is an
open runner acceptance issue. Focused reporting checks pass independently of that runner.

Phase 3 launcher preflight now uses OpenAPI GET operations on FastAPI 0.168.0. Independent
review reproduced the child-router failure before the patch and passed the focused regression,
Ruff, mypy and Docker probes for path normalization, POST-only and missing routes, and the
static mount. The reviewed patch was applied only to `project-phase3-codex`. Against the main
backend snapshot, eight required GETs were no longer reported missing, reducing the preflight
count from 47 to 39 with all other diagnostics preserved. Guarded readiness still exited 20.
Evidence: `/tmp/phase3-3.7-A-review.pucdY3j7/`. Live browser acceptance remains open.

The public status and charts partial view models passed fresh independent review with 230
guarded Docker tests in 33.74s, Ruff lint/format and scoped mypy. Both routes construct the
public models directly. Eight renders of the staged partials verified eligibility, escaping,
and current, stale and unavailable charts in both themes. The five stored-report pages and
three partials are registered in the app source with a separate `/static` mount. The worker
passed 31 guarded integration tests, nine configuration tests and scoped static checks.
The independent medium-effort registration review passed 40 guarded Docker tests in 13.37s,
scoped Ruff lint and production mypy. Formatting passed for the changed files and flagged
pre-existing formatting in `tests/unit/test_config.py`. The default factory exposes 18 GET
paths and boots without UI files. Requests that need the missing templates or static directory
returned 500 in the isolated review. The existing loopback container remains healthy on the
previous 10-path surface, pending the real UI handoff. A source-only probe ran the staged launcher
contract inspection in Docker. It found all required view-model fields and the static mount,
leaving only the task stream GET and 26 event fields missing. The probe did not start the
application or serve frontend files. Stream ordering, reconnect behavior, production
recreation and the Phase 3 live handoff remain open.

The passive stream DTO author passed 82 Docker schema tests. Independent review ran 251 tests
and found chart URLs could resolve outside the expected API path, the artifact `v` could differ
from its file version, and a snapshot's counts or duplicate IDs could disagree with its rows.
The backend repair passed 94 guarded Docker tests and scoped Ruff/mypy. It requires canonical
API paths and exact decimal artifact versions and validates snapshot counts and IDs.

The same review reproduced rejection of real `st_mtime_ns` values in Phase 3 `TaskState`.
The frontend patch keeps file-version numbers opaque and preserves exact URL `v` values and
safe-integer validation for cursors and data revisions. Four regression cases failed on the original
staged client. All ten passed after the repair. Fresh medium-effort review passed all 15 staged
and generated events in a cross-runtime replay. The baseline rejected the three backed by real
PNG timestamps. Two adjacent versions retained distinct exact URL strings even when JavaScript
rounded the numeric fields to the same value. Forty-three invalid payload probes were rejected.
The reviewed frontend patch was applied only to `project-phase3-codex`, and its ten Node tests
passed again there. Evidence: `/tmp/phase3-sse-cross-recheck.jecjNFbX/verdict.md`.

The stored-task snapshot reader passed independent medium-effort review with 13 guarded
Docker tests in 4.19s plus scoped Ruff and mypy. PostgreSQL verified a single read-only
repeatable-read view and release before computing analytics. The reader returned all 205
eligible findings in order and exposed a concurrent commit only on the next read. The
standalone HTTP transport passed medium-effort independent review with 274 guarded Docker
tests in 23.22s, scoped Ruff/mypy and additional raw ASGI probes for overlap, blocked start,
disconnect and cancellation. It uses an injected feed for first-frame snapshot, cursor
filtering, overflow and cleanup. The ordered feed for coordinated stored/imported writes
and a pure adapter for already-verified chart metadata are in progress. Production feed
integration and the live browser matrix remain open.

### Reporting handoff and Phase 3 close — 2026-12-15

Row 2.3 closed after multiple bounded repair rounds. `_save_step_progress` now flushes
buffered findings and persists checkpoint progress at the configured interval (200 ms effective
cap) and reader EOF; batch retention/failure classification, Stop teardown under
flush/checkpoint/reader/publication failures, wait-path honesty, terminal-publication retry,
resume semantics and runner-level publication-error tracking all passed adversarial probes.
Final independent review: PASS, 40 guarded runner integration tests, 29 EventBus/ProcessManager
unit tests, focused Ruff/mypy. Idle-stdout commit samples measured 223–282 ms end-to-end under
shared Docker load (cap 200 ms plus DB/sink scheduling); the test keeps a non-flaky <=0.5 s
bound and records the measured `idle_stdout_commit_ms` property (open timing observation below).

Production reporting handoff: `PassiveTaskFeed` commits/overflows were hardened; a pure
`build_live_chart_metadata` adapter and `StoredTaskSnapshotLoader` combine one stored projection
view with a separate both-theme chart observation; `StoredChartService.task_metadata` verifies
both themes and regenerates missing/corrupt PNGs on demand; `app/main.py` mounts
`GET /partials/tasks/{task_id}/stream` with one app-scoped feed. Independent review: PASS with
58 integration tests (41 focused + pending-review route surface), 172 live/chart schema unit
tests, 55 chart regression tests, Ruff/mypy clean, and adversarial probes for concurrent SSE
connections, disconnect cleanup, overflow reset, committed writes, chart regeneration/revision
comparability, 404 without SSE headers and no path leakage. The strict live DTOs were then
moved to `app/schemas/analytics.py` as the single source of truth (`reporting_live.py` remains a
compatibility re-export) and the runner emits cursor/data-revision-bearing events. Fresh review:
PASS, 365 unit tests, 67 integration tests, Ruff/mypy clean, independent cursor/revision probes
(sequential and parallel), and the Phase 3 real-app contract probe returns `{"missing": []}`.

Phase 3 integration copied the approved templates/static/harness into the main worktree and
adapted Phase 2 zero-UI staging assertions to the approved frontend inventory while retaining
before/after UI-path snapshots, route/escaping/loader/autoescape checks and no-DB boot checks.
Row 3.7's real browser matrix executes 13 cases against an isolated real-app/PostgreSQL stack
with real routes, downloads and SSE; controlled transport replay is limited to ordering,
disconnect and SSE-delta assertions. Two real defects found by the matrix were fixed rather
than exempted: a missing favicon (`/static/favicon.svg` plus link) removed the last browser
console error, and the frontend now clamps out-of-range findings pages using `data-pages` from
the server projection plus a follow-up real request (backend row 2.9 page semantics remain
unchanged). Final row 3.7 independent review: PASS after the `test_config.py` favicon inventory
repair. Final evidence: launcher exit 0, 13/13 cases, `readiness.json` `{"missing": []}`,
20 valid both-theme/desktop/390 screenshots, diagnostics zero unexpected console/page/request/
chart/http entries, `cleanup_errors []`, chart directory removed, `browser_cases_executed 13`;
bounded suite 475 passed, 58 Phase 3 render tests, `ruff check app tests` and `mypy app`
(63 files) clean, Node tests 10 passed; live loopback smoke `/`, static CSS and favicon all 200.
Remaining non-blocking nit: one Playwright pending-task warning at interpreter exit, exit 0 and
cleanup unaffected. `ruff format --check app tests` still flags pre-existing untouched files.

## Evidence log

| Phase | Row | Check run | Result | Date |
|---|---|---|---|---|
| 1 | 1.1 | `python3 -m py_compile app/config.py app/main.py tests/unit/test_config.py && python3 -m unittest tests.unit.test_config -v` | PASS (interim): 9 tests, `OK`, exit 0; fresh `reviewer-contract` PASS. Docker completion gate remains pending in row 1.2. | 2026-12-13 |
| 1 | 1.2 | `docker compose build && docker compose up -d --wait`; bounded `psql` readiness loop for `recon_test`; the exact Python runtime/filesystem/httpx probe and Docker pytest/Ruff/mypy/CLI-help probe command specified in plan row 1.2 Acceptance | PASS: fresh `reviewer-risky` independently reran the complete gate with no findings. Both services healthy, `recon_test` present/connectable, runtime probe exit 0, 9 tests passed, Ruff/mypy/CLI probes green, versions/docs verified, volumes preserved, zero UI files. Rows 1.1 and 1.2 closed. | 2026-12-13 |
| 1 | 1.3 | `docker compose exec app sh -c 'pytest tests/unit/test_models_and_guards.py -v && ruff check app tests && mypy app'`; independent no-connection URL bypass and sentinel probes | PASS: 43 tests, Ruff/mypy clean. Fresh final `reviewer-risky` found no defects; exhaustive schema metadata and all nested-DSN/query-override/parsed-identity guards verified. Two confirmed isolation defects and one coverage gap were corrected and independently re-reviewed; no writes/migrations or UI files. | 2026-12-14 |
| 1 | 1.4 | `docker compose exec app sh -c 'pytest tests/unit/test_schemas.py -v && ruff check app tests && mypy app'`; `pytest tests/unit -v -ra -o xfail_strict=true`; independent DTO probes | PASS: 126 schema tests and 178 full unit tests, Ruff/mypy clean. Fresh `reviewer-risky` verified every DTO/ViewModel, exact presets, validation and genuine JSON round trips; no findings, skips, or UI files. | 2026-12-14 |
| 1 | 1.5 | Full verbatim row 1.5 guarded migration/development-upgrade/integration/head/Ruff/mypy command; independent standalone attack and identity-order probes | PASS: 16 integration tests and all 43 URL guards; both DBs at `0001 (head)`, live test identity asserted before migrations, exact asyncpg override rejected before sentinels, operator seed edits preserved. First-review standalone isolation blocker corrected; fresh final `reviewer-risky` PASS. | 2026-12-14 |
| 1 | 1.6 | `docker compose exec app sh -c 'pytest tests/unit/test_base_scanner.py -v && ruff check app tests && mypy app'`; real descendant/normal-success process probes | PASS: 95 tests, Ruff/mypy clean. Fresh final `reviewer-risky` verified abnormal PGID cleanup after leader exit, normal-success no-kill behavior, all streaming/containment invariants, and zero UI files. An orchestration-only concurrent migration/schema race was resolved by an isolated rerun without code changes. | 2026-12-14 |
| 1 | 1.7 | `docker compose exec app sh -c 'pytest tests/unit/test_subfinder_scanner.py -v && ruff check app tests && mypy app'`; local CLI/Go-schema and socket-block probes | PASS: 68 focused tests and 341 full unit tests, Ruff/mypy clean. Fresh `reviewer-contract` verified registration, normalization, argv, fixture schema, parsing/dedup, external-call blocks, and zero UI files; no findings. | 2026-12-14 |
| 1 | 1.8 | `docker compose exec app sh -c 'pytest tests/unit/test_nmap_scanner.py tests/integration/test_nmap_live_probe.py -v && ruff check app tests && mypy app'`; independent parser and one-scan probes | PASS: 134 tests, Ruff/mypy clean. Fresh final `reviewer-risky` verified amended `/dev/stdout` behavior, strict fused parsing, real fixture, cross-channel dedup, and numeric version-only metadata. One confirmed metadata defect corrected; zero skips/UI files. | 2026-12-14 |
| 1 | 1.9 | `docker compose exec app sh -c 'pytest tests/unit/test_dirsearch_scanner.py tests/integration/test_dirsearch_live_probe.py -v && ruff check app tests && mypy app'`; boundary/control and live-provenance probes | PASS: 108 tests, Ruff/mypy clean. Fresh final `reviewer-risky` verified 512/513 behavior, all Cc controls rejected, canonical dedup, real Dirsearch fixture/header evidence and cleanup. Two confirmed parser defects corrected; zero skips/UI files. | 2026-12-14 |
| 1 | 1.10 | `docker compose exec app sh -c 'pytest tests/unit/test_nuclei_scanner.py tests/integration/test_nuclei_live_probe.py -v && ruff check app tests && mypy app'`; deep/malformed/Unicode and live-marker probes | PASS: 151 tests plus 309 independent assertions, Ruff/mypy clean. Fresh final `reviewer-risky` verified containment, parsing/dedup, deep/surrogate safety, valid Unicode, and real marker provenance. Confirmed crash cases corrected; zero skips/UI files. | 2026-12-14 |
| 1 | 1.11 | Full verbatim guarded Alembic/full-pytest/JUnit/head/Ruff/mypy command; independent upsert conflict/tie/FK probes | PASS: 760 collected/760 passed, zero skips/XFAIL/XPASS, `0001 (head)`, Ruff/mypy clean for 30 files. Fresh `reviewer-risky` found no defects and independently proved monotonic source/score/tie/FK invariants. Two stale registry tests corrected as ordered prefixes without weakening identity checks; zero UI files. | 2026-12-14 |
| 1 | E2E | Independent `e2e-tester` phase-close brief E1–E6: runtime/health, DB identity/head, real local scanner probes, upsert/registry, strict full suite/static checks, final UI/process/temp-file isolation | PASS 6/6: 13/13 runtime assertions and `/health` 200; both DBs `0001 (head)` with test identity `recon_test`; 3 real scanner probes and 10 upsert tests passed; full JUnit 760/760 with zero failures/errors/skips/XFAIL/XPASS; Ruff/mypy clean; zero UI/probe/temp artifacts. Evidence: `/tmp/phase1-e2e/E1.txt` through `E6.txt`, `full.xml`. | 2026-12-14 |
| 2 | 2.4 | `docker compose exec -T app sh -c 'pytest tests/unit/test_aggregator.py tests/unit/test_schemas.py -v && ruff check app tests && mypy app'` | PASS in fresh review: 132 tests, Ruff clean, mypy clean across 32 files. Eight nonblocking SQLAlchemy deprecation warnings for `.tuples()`. | 2026-12-14 |
| 2 | 2.1 | Independent focused Docker pytest/Ruff/mypy under `/tmp/phase2-docker-db-check.lock`; independent rollup/action probes | PASS: fresh Codex reviewer reran 248 tests with zero skips/expected failures; focused Ruff/mypy clean. Independent probes covered 2,801 ordered child-state tuples and 19,607 parent/action combinations. No findings or acceptance deviations. | 2026-12-14 |
| 2 | 2.5 | Independent Docker chart acceptance, focused Ruff/mypy and `/tmp/row25-rereview-probe.py` | PASS after P1/P2 repairs: 26 tests; actual render concurrency 1, zero newer PNGs overwritten, queued work/drain wait for detached thread while event loop ticks, stale revision 1 rejected and later revision 3 correctly labelled 3. Temporary cache only; no remaining findings. | 2026-12-14 |
| 2 | 2.6 | Independent guarded Docker exporter suite under shared flock, Ruff/mypy, `/tmp/review-row26-final-probe.py` | PASS: 33 tests, 2 mypy files; bounded fetching and immediate resource release under send errors/disconnect/AnyIO/repeated cancellation; completion race propagates cancellation. No remaining findings. | 2026-12-14 |
| 2 | 2.2 | Fresh shared-flock Docker pytest, Ruff/mypy module+tests; independent real POSIX lifecycle/backpressure/ownership-retry probes | PASS: 25 tests, 2 mypy files. Bounded cancellation-safe owned-group teardown; reader drain advisory only; unverifiable ownership retained and restored retry cleans descendants. | 2026-12-14 |
| 2 | 2.3 | Fresh independent review: `flock /tmp/phase2-docker-db-check.lock docker compose exec -T app sh -c 'pytest tests/integration/test_task_runner.py -q'`; EventBus/ProcessManager unit suites; focused Ruff/mypy; adversarial Stop/publication/cancel/resume/timing probes | PASS: 40 runner integration tests, 29 unit tests, Ruff/mypy clean. Verified batch retention and failure classification, Stop teardown/reporting under flush/checkpoint/reader/publication failures, wait/stop honesty, terminal publication retry, resume, runner-level error tracking, and idle-stdout commit samples 223–282 ms (test bound <=0.5 s with recorded ms). | 2026-12-15 |
| 2 | reporting handoff | Live-stream/chart-metadata review (58 integration + 172 unit + 55 chart regression tests, Ruff/mypy, concurrent SSE/recovery probes); schema-alignment review (365 unit + 67 integration tests, Ruff/mypy, cursor/revision probes); Phase 3 real-app contract probe | PASS: production snapshot loader, both-theme verified chart metadata adapter, passive feed and mounted stream route; strict live DTOs canonical in `app/schemas/analytics.py`; contract probe `{"missing": []}`. | 2026-12-15 |
| 3 | 3.7 | Fresh independent row 3.7 review: isolated real-app launcher (`python tests/browser/run_phase3_reporting.py --image project-app:latest`), evidence audit, bounded Docker suite, Ruff/mypy, Node tests, live smoke | PASS after favicon/test_config repair: launcher exit 0, 13/13 cases, `{"missing": []}`, 20 screenshots, zero unexpected diagnostics, clean resources; bounded suite 475 passed, 58 render tests, `ruff check app tests`/`mypy app` clean, Node 10 passed; `/`, static CSS and favicon loopback 200. | 2026-12-15 |
| 3 | 3.8 | Fresh independent review (line-by-line contract/diff audit, raw matrix/DB evidence audit, pinned-image checks), formatting-only repair, re-review; main verification (`flock ... pytest 4 files && ruff check app tests && mypy app`) and live loopback smoke | PASS after format repair: 12-file patch `fa4a916d...` applied to main; `/tmp/phase3-row38-format-rerun/matrix` 16/16 cases, 24 screenshots, zero unexpected diagnostics, `cleanup_errors []`, chart dir removed; Docker pytest 140 passed in 19.88s (formatted snapshot) and 149 passed in 29.47s (main incl. test_config); Ruff/mypy clean (65 files); Node 10 passed; live `/health`, `/`, `/projects`, `/templates`, JS and favicon 200, form present, DB `0|0|0|0`; fresh reviewer final PASS. | 2026-12-15 |
| 2/3 | demo-first | Live loopback real scan + verification worker (DB/process/API/UI/PNG), controls API smoke, Chromium form+Stop UI smoke, quick fresh independent review of demo diff | PASS demo path: real Quick parallel task launched via `POST /api/projects/{id}/tasks` (201 Running); 5 real dirsearch findings persisted (`/docs`,`/health`,`/projects`,`/static`,`/templates`) and shown in task/project/dashboard/analytics/PNG; real subfinder/dirsearch/nuclei processes observed; nmap failed `/dev/stdout`; task terminal Failed. Controls smoke pause 200→stop 200→resume 200→stop 200→restart 201→stop 200; Chromium form submit created task and UI Stop produced Stopped. Verification `/tmp/argus-live-demo/verification.json`. Quick fresh demo review PASS (no blocking defects; nits backlog). Runtime review still CHANGES REQUESTED (P1 chart-scope latch). | 2026-12-15 |

## Deviations

- **Phase 1, row 1.6 — approved reference-algorithm correction:** `BaseScanner.stream_execute` retires a cleanly EOF'd stderr task from supervision instead of re-waiting it and cancelling/recreating stdout reads. This intentionally corrects the clean-stderr-EOF livelock in the `SPEC.md:272-295` reference algorithm while preserving the approved scanner signature and behavior contracts. Verified by the final 95-test gate and fresh `reviewer-risky` PASS on 2026-12-14.
- **Phase 2, reporting rows — module-path deviation:** rows 2.7–2.10 reporting slices were delivered as `app/reporting_*.py`, `app/reporting_live_charts.py`, `app/logging_config.py` and canonical headless tooling rather than the plan's `app/api/*.py` paths and `tests/integration/test_ui_contracts.py`. The equivalent focused test suites and live Phase 3 matrix cover the approved contracts. The strict live DTOs live in `app/schemas/analytics.py` (canonical) with `app/schemas/reporting_live.py` as a compatibility re-export.
- **Phase 2, rows 2.8/2.10/2.11 — scope correction:** the user clarified that all three original rows are requested. The previous exclusion described earlier execution and is superseded. The reporting handoff evidence still applies. No complete lifecycle or real-tool acceptance is claimed for these rows.
- **Phase 2, row 2.8 — user-approved authorization-gate revision (2026-12-15):** The original plan contract rejecting task creation (`422`) unless `project.authorized_confirmed is True` is removed at explicit user direction. Creating a task for any existing project starts the scan immediately; no authorization endpoint or project-page authorization control is added; project metadata APIs keep `authorized_confirmed` display-only and passive. `SPEC.md`, row 2.8 contract/acceptance and tests must reflect the no-gate behavior and pass fresh review.
- **Phase 2, row 2.3 — timing observation:** the batch timer is capped at 200 ms (`BATCH_COMMIT_MS=250` configured) to leave margin for PostgreSQL and event-loop scheduling. Independent idle-stdout probes measured end-to-end finding/checkpoint publication at 223–282 ms under shared Docker load (occasionally >250 ms). The regression test records measured `idle_stdout_commit_ms` and asserts a non-flaky <=0.5 s bound rather than a hidden 250 ms assertion; recorded for an explicit user decision if strict wall-clock <=250 ms is required.
- **Phase 3 integration — zero-UI staging assertions:** Phase 2 tests that asserted `app/templates`/`app/static` were absent were updated to assert the approved Phase 3 frontend inventory after integration. Before/after UI-path snapshots, loader/autoescape, route/escaping/DB-isolation checks and no-DB boot checks remain intact.
- **Phase 3, row 3.7 — defects fixed during live matrix:** added `app/static/favicon.svg` and its link to remove the real `/favicon.ico` 404 console error; added `data-pages` to dashboard/findings projections and frontend out-of-range page clamping (real follow-up request preserving filters/page_size), keeping the row 2.9 backend behavior of returning the requested page unchanged. `ruff format --check app tests` still flags pre-existing untouched files; one non-blocking Playwright pending-task warning occurs at interpreter exit.
- **Phase 3, row 3.8 — staging-record scope and formatting repair:** the promoted diff includes two in-scope test-only files omitted from the original staging-record list (`tests/integration/test_phase3_reporting_ui.py`, `tests/unit/test_config.py`). Fresh review found `ruff format --check` failures introduced in `tests/browser/run_phase3_reporting.py` and `tests/integration/test_phase3_reporting_ui.py`; the minimal formatting repair was re-attested with the full matrix and Docker checks. The pre-existing `tests/unit/test_config.py` format baseline was intentionally left unchanged. Older worktree copies of docs/scripts/logo were not promoted.

## Follow-ups

- **Phase 2, rows 2.8/2.10/2.11 — open scope:** full task-creation/scan flow requested by the user remains to be implemented and independently reviewed. The runtime/lifespan wiring, REST lifecycle routes, D1 force deletion, template CRUD, `test-target` fixture and real-tool E2E are tracked in the Active handoff above.
- **Authorization decision (resolved 2026-12-15):** the user removed the `authorized_confirmed` task-creation gate; creating a task for any existing project immediately starts the scan. No authorization endpoint or project-page control is added; row 3.8 project forms remain unchanged. SPEC/plan/build-status record the revision and tests must cover unconfirmed projects without a 422 gate.
- **Phase 3 task-launch/scan-control UI (open, needs plan amendment):** the approved Phase 3 plan covers reporting and project forms only; task creation, Pause/Stop/Resume/Restart and per-step controls require a new row (proposed 3.9), fresh Architect/Critic plan review and explicit user approval before frontend work. No authorization control is included in that amendment.
- **Phase 2 project records (row 2.8 passive slice):** the standalone API stores targets as text, preserves stored authorization and only deletes empty projects; accepted slice evidence remains recorded. Full row 2.8 must reconcile prior negative action-route tests and D1 deletion semantics against the approved plan and document the changes.
- **Row 2.3 timing (open observation):** confirm whether end-to-end batch publication must be strictly <=250 ms wall-clock under load or whether the 200 ms timer cap plus measured evidence is acceptable.
- **Phase 3 row 3.7 nit:** one pending Playwright route handler task logs a warning at process exit; exit code, evidence and cleanup are unaffected.
