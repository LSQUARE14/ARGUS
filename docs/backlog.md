# Backlog

Unscheduled items. Each carries a why and a depends-on. Nothing here is in scope until it is promoted
into a plan.

| Item | Why | Depends on |
|---|---|---|
| Full row 2.11 real-tool E2E suite (`tests/e2e/test_recon_e2e.py`) and Compose `--profile test` end-to-end run | `test-target` fixture, Compose profile service and runtime source gate are delivered/reviewed, but the full real subfinder/nmap/dirsearch/nuclei lifecycle matrix was deferred | Row 2.8/2.10 final acceptance; fresh independent review |
| Per-step control API/UI and remaining row 3.9 full acceptance: client coordinator stale-partial/generation/focus edge matrix, full CRUD browser cases in launcher and round-2 plan review/approval | Task-level Pause/Stop/Resume/Restart reliability, task/project/template CRUD UI are live and browser-smoke verified; per-step controls and full matrix acceptance were outside the latest directive | Plan review/approval; user priority |
| Run full 16-case browser matrix plus new CRUD/template browser cases on final tree; full Docker suite/JUnit zero-skip gate | Latest checks ran focused Docker suites (191 + broader regression) and live browser smoke (21 checks), not the full matrix/full suite | CRUD diff review; full test window |
| Failed task top-level `error_message` NULL and strict API whitespace/empty-target validation | Demo failed task has step error but NULL parent error; create/update payload validation could trim/reject whitespace-only names and empty target entries | Non-blocking polish |
| Template payload minimization and 409 UI wording polish | Full template configs (including custom headers) are embedded in page HTML for every card; project/task 409 messages repeat "Project has active work" after count text; both non-blocking | Non-blocking polish |
| Row 3.9/3.10 plan amendment formal status and As Built cleanup; docs update after final CRUD review | Implementation delivered under user directive and independent review findings fixed; formal round-2 plan closure still pending | Independent reviewer recheck |
| Row 2.3 strict <=250 ms timing observation and pre-existing `ruff format --check` baseline files | Recorded earlier; no user decision yet | User acceptance decision |

## Promotion rule

To schedule an item, add a row to the current phase plan with a Risk tag, a contract, and concrete
acceptance. Delete it from here. Do not silently pull backlog work into a wave.
