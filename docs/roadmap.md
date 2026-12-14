# Roadmap

Near-term phases are task-exact; far-term phases are outlined and refined just before they start.
Each phase gets a plan in `docs/plans/phase-<N>.md` in the task-row format.

| Phase | Goal | Plan | Status |
|---|---|---|---|
| Phase 1 | Docker runtime (`kalilinux/kali-rolling` + `postgres:16`), ORM + Alembic migrations, preset templates, and OOP streaming CLI scanners (`subfinder`, `nmap`, `dirsearch`, `nuclei`) | [phase-1.md](plans/phase-1.md) | `approved` (Claude Code execution) |
| Phase 2 | ARTEX lifecycle state machine, POSIX `Pause`/`Stop`/`Resume` + checkpoints, Sequential/Parallel runner, live incremental `pandas`/`numpy`/`matplotlib` charts, JSON/CSV export, typed REST/HTMX/SSE/Page contracts, and real-tool Docker E2E | [phase-2.md](plans/phase-2.md) | `approved` (Wave A, row 2.4 only) |
| Phase 3 | ARTEX Frontend UI (`app/templates/**`, `app/static/**`, Jinja2 pages, HTMX/SSE live wiring, persisted Dark/Light mode) via `impeccable` UI skill | Outlined below — refined to `docs/plans/phase-3.md` before start | `pending Phase 2` (**Codex-owned UI/UX**) |

## Phase notes

- **Backend vs. UI Hard Boundary:** The backend phases cover 100% of the backend runtime, CLI tool orchestration, database checkpoints, analytics/chart generation, exports, and typed Jinja2/HTMX/SSE/REST contracts. Codex orchestrates remaining backend work with the DeepSeek V4.1 Flash 1017 worker. Backend execution must **never** create or edit files under `app/templates/**` or `app/static/**` (including placeholders).
- **Phase 3 Ownership (Codex-owned UI/UX):** Once Phase 2 ships and is verified in `docs/build-status.md`, Codex refines Phase 3 with `$ralplan` into `docs/plans/phase-3.md`, and the UI templates/CSS/theme JS are built exclusively by Codex using the `impeccable` UI skill with explicit opt-in recorded in `docs/build-status.md`.

### Phase 3 Outline (ARTEX Frontend UI — Codex-owned UI/UX)

- **Scope:** Author `app/templates/base.html`, `app/templates/pages/{dashboard,projects,project_detail,task_detail,templates}.html`, `app/templates/partials/{task_controls,findings_table,charts_panel}.html`, and `app/static/{css,js}/` using the `impeccable` UI skill.
- **Requirements:** ARTEX-inspired security dashboard (sidebar navigation, sharp cards, 7-state status badges, dense filterable findings tables), persisted Dark/Light theme toggle synced with theme-aware `matplotlib` chart URLs (`?theme=dark|light`), and live HTMX + SSE updates (`GET /partials/tasks/{task_id}/stream`) for Pause/Stop/Resume per tool and per task.
- **Contract Dependencies:** Consumes only the routes, Pydantic view-model contexts (`app/schemas/ui.py`), HTMX partials, SSE events, and REST/export endpoints shipped in Phase 2.
