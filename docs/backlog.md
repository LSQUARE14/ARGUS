# Backlog

Unscheduled items. Each carries a why and a depends-on. Nothing here is in scope until it is promoted
into a plan.

| Item | Why | Depends on |
|---|---|---|
| Complete row 2.8 REST lifecycle: templates CRUD API, `GET /api/tasks/{id}` and project task list, create config validation/overrides and outcome/atomicity coverage, D1 project force-delete with chart invalidation, task/step control full contract and tests | Only the demo-first minimal task-create and task-level control routes are live; pinned contract in `docs/plans/phase-2.md` "Row 2.8 REST lifecycle contract" remains partially unimplemented | Demo-first priority; fresh review |
| Full row 2.11 real-tool E2E suite (`tests/e2e/test_recon_e2e.py`) and Compose `--profile test` end-to-end run | Only the `test-target` fixture, Compose profile service and runtime source gate are delivered and reviewed; real subfinder/nmap/dirsearch/nuclei lifecycle matrix is deferred | Row 2.8 complete; demo-first priority |
| Full row 3.9 task UI acceptance: client control coordinator ownership (pending mask, generation/stale partial rejection, focus preservation across partial/SSE swaps), per-step controls, full error coverage, browser matrix cases and round-2 plan approval | Emergency minimal form + task-level Pause/Stop/Resume/Restart shipped for demo; known polish: async button refresh lag, 409 error text wiped by status partial swap, API accepts whitespace name/empty targets | Revised row 3.9 plan review/approval; demo-first priority |
| Row 3.10 custom template CRUD UI (create/edit/delete forms with full `ToolExecutionConfig` fields) | User explicitly selected this scope earlier; deferred under the demo-first priority update and not yet implemented | Row 2.8 template CRUD API; row 3.9 plan amendment review |
| Align remaining full REST/route-surface tests and run full browser matrix/E2E | Demo-first gate only ran essential Docker/Node smoke tests (169 tests + runtime recheck 400); full suites and 16-case browser matrix with new cases were not rerun on final tree | Deferred items above |
| Investigate failed task top-level `error_message` NULL and per-step control error semantics | Demo task `d7819d52...` failed with NULL parent error while step error is recorded; per-step controls deferred | Demo-first priority |
| Row 2.3 strict <=250 ms timing observation and pre-existing `ruff format --check` baseline files | Recorded earlier; no user decision yet | User acceptance decision |

## Promotion rule

To schedule an item, add a row to the current phase plan with a Risk tag, a contract, and concrete
acceptance. Delete it from here. Do not silently pull backlog work into a wave.
