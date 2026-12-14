# Build status

Reality, not intent. When this file and the plan disagree about current state, this file wins.

## Phases

| Phase | Status | Plan | Shipped | Deviations |
|---|---|---|---|---|
| 1 | done | [phase-1.md](plans/phase-1.md) | Rows 1.1–1.11 complete; 760 tests passed; phase-close E2E 6/6 PASS | Row 1.6 approved stderr-EOF correction; row 1.8 Option A incorporated |
| 2 | Wave A complete | [phase-2.md](plans/phase-2.md) | Row 2.4 delivered and independently verified | Row 2.4 used the previously approved `gpt-6.2-sol` worker at medium effort |

## Agent routing

On 2026-12-14, the user consolidated delegated work onto DeepSeek V4.1 Flash 1017 at max effort.
Codex now owns planning, orchestration, independent review and UI/UX. This applies to future work.
Phase 1 evidence records the agents used at the time.

For Phase 2, the user authorized `gpt-6.2-sol` at medium effort as a Codex worker fallback
after DeepSeek reached its limit. The user approved and confirmed Wave A (row 2.4 only)
following the final independent Architect and Critic review. Row 2.4 ran on that authorized fallback.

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

## Deviations

- **Phase 1, row 1.6 — approved reference-algorithm correction:** `BaseScanner.stream_execute` retires a cleanly EOF'd stderr task from supervision instead of re-waiting it and cancelling/recreating stdout reads. This intentionally corrects the clean-stderr-EOF livelock in the `SPEC.md:272-295` reference algorithm while preserving the approved scanner signature and behavior contracts. Verified by the final 95-test gate and fresh `reviewer-risky` PASS on 2026-12-14.

## Follow-ups

None. The row 1.8 blocker was resolved by the user-approved Option A amendment and verified through row 1.11 and phase-close E2E.
