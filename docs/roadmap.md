# Roadmap

Near-term phases are task-exact; far-term phases are outlined and refined just before they start.
Each phase gets a plan in `docs/plans/phase-<N>.md` in the task-row format.

| Phase | Goal | Plan | Status |
|---|---|---|---|
| Phase 1 | Docker runtime (`kalilinux/kali-rolling` + `postgres:16`), ORM + Alembic migrations, preset templates, and OOP streaming CLI scanners (`subfinder`, `nmap`, `dirsearch`, `nuclei`) | [phase-1.md](plans/phase-1.md) | `approved` (Claude Code execution) |
| Phase 2 | ARTEX lifecycle state machine, POSIX `Pause`/`Stop`/`Resume` + checkpoints, Sequential/Parallel runner, live incremental `pandas`/`numpy`/`matplotlib` charts, JSON/CSV export, typed REST/HTMX/SSE/Page contracts, and real-tool Docker E2E | [phase-2.md](plans/phase-2.md) | `reporting handoff complete`; demo-first emergency slice of rows 2.8/2.10 live (real task creation/launch + basic task controls, real scan findings displayed); **rows 2.8/2.10/2.11 PARTIAL** — runtime review fixes, template CRUD, D1 delete, full tests, real-tool E2E deferred |
| Phase 3 | ARTEX Frontend UI (`app/templates/**`, `app/static/**`, Jinja2 pages, HTMX/SSE live wiring, persisted Dark/Light mode) via `impeccable` UI skill | [phase-3.md](plans/phase-3.md) | rows 3.1–3.8 `done`; **row 3.9 demo MVP PARTIAL** (minimal task-create form + basic task Pause/Stop/Resume/Restart buttons live under urgent demo-first directive; full plan amendment round 2/review/per-step/error-focus/browser matrix deferred; row 3.10 template CRUD UI deferred to backlog) |

## Phase notes

- **Backend vs. UI Hard Boundary:** The backend phases cover 100% of the backend runtime, CLI tool orchestration, database checkpoints, analytics/chart generation, exports, and typed Jinja2/HTMX/SSE/REST contracts. Claude Code (which took over Codex's roles on 2026-12-15) orchestrates remaining backend work with the DeepSeek V4.1 Flash 1017 worker. Backend work must not create or edit files under `app/templates/**` or `app/static/**`; approved Phase 3 UI changes are developed in the separate Phase 3 worktree, independently reviewed, and promoted by scoped diff (row 3.8 was promoted 2026-12-15).
- **Phase 3 Ownership (Claude Code UI/UX after takeover):** Codex drafted the Phase 3 plan; Claude Code now owns its execution after the 2026-12-15 routing change. Implementation starts after the reporting handoff is verified and the user explicitly authorizes frontend work.

### Phase 3 Outline (ARTEX Frontend UI — UI/UX owned by Claude Code after takeover)

- **Scope:** Author `app/templates/base.html`, `app/templates/pages/{dashboard,projects,project_detail,task_detail,templates}.html`, `app/templates/partials/{task_controls,findings_table,charts_panel}.html`, and `app/static/{css,js}/` using the `impeccable` UI skill.
- **Requirements:** ARTEX-inspired security dashboard (sidebar navigation, sharp cards, 7-state status badges, dense filterable findings tables), persisted Dark/Light theme toggle synced with theme-aware `matplotlib` chart URLs (`?theme=dark|light`), and live HTMX + SSE updates (`GET /partials/tasks/{task_id}/stream`) for Pause/Stop/Resume per tool and per task.
- **Contract Dependencies:** Consumes only the routes, Pydantic view-model contexts (`app/schemas/ui.py`), HTMX partials, SSE events, and REST/export endpoints shipped in Phase 2.
