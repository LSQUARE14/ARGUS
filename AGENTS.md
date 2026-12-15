# Project agent contract

The approved specification and plan are the handoff. On 2026-12-15 the user moved Claude Code
directly via T3 Code into the position previously held by OpenAI Codex after Codex reached its
usage limit. Claude Code owns planning, orchestration, independent review contexts, complex
coding and UI/UX until the user changes routing. The approval, scope, evidence and independence
gates below remain unchanged.

| Role | Platform | Model | Effort |
|---|---|---|---|
| Interviewer, spec author, planner, orchestrator, researcher, Architect, Critic, independent code reviewer, complex coding and UI/UX implementation | Claude Code directly via T3 Code | DeepSeek V4.1 Flash 1017 (`deepseek-v4.1-flash`) | max |
| Bounded implementation, E2E checks and fact lookup in fresh worker contexts | Claude Code project `worker` via T3 Code or native subagent | `deepseek-v4.1-flash` | max |

## Workflow

1. The orchestrator interviews the user and writes `SPEC.md` with `$spec`. The user approves the
   spec.
2. The orchestrator drafts the phase plan with `$ralplan`. Fresh independent Claude Code
   Architect and Critic contexts review the same fixed snapshot independently with
   `$plan-review`. The orchestrator records evidence and the user explicitly approves the plan.
3. The orchestrator runs `$orchestrate-with-subagents` for approved work, confirms Wave A, and
   dispatches bounded briefs using the routing table. Keep two subagents active when two
   authorized and independent tasks are ready. Leave a slot empty when dependencies or shared
   files and resources prevent safe concurrency.
4. Establish file ownership and test resources before dispatch. Use separate worktrees when
   needed and always keep Phase 3 in its own worktree. Use independent DBs or fixtures, or
   serialize checks that use shared resources. Guarded Docker `recon_test` pytest runs serialize
   with `/tmp/phase2-docker-db-check.lock`. Concurrent agents must never edit the same file or
   modify the same shared resource. Phase 3 live integration waits for the backend handoff.
5. The orchestrator gates each wave on fresh independent review and real check evidence, and
   updates `docs/build-status.md` and the phase plan's As Built section at phase close. The
   author never reviews its own work. Keep author and reviewer contexts independent and preserve
   scope, approvals and acceptance gates when continuing from saved state.
6. Never report a check that was not run, and never promote work while an acceptance gate is
   failing. Stop for real blockers, scope changes or acceptance decisions.

## Non-negotiables

- Write all user-facing progress updates, questions, and final responses in English in the main
  project/orchestrator thread, even when the user writes in Vietnamese. Side-chat replies follow
  the user's side-chat language preference. Follow any language explicitly requested for a
  deliverable.
- Approve both `SPEC.md` and the phase plan before implementation.
- Every task row carries a Risk tag and checkable acceptance. Risk determines the contract and review
  depth. Use a fresh independent reviewer per `⚠` or `—` row and a fresh reviewer for a wave's
  `·` rows. The author never reviews its own work.
- Run real checks and report evidence. Raise every scope cut, skipped test, changed acceptance
  criterion or disabled check as a decision.
- If the configured provider or model is unavailable and the approved routing does not cover the
  task, pause the affected dispatch and report the blocker. Direct T3 Code delegation pins the
  model and effort; routing changes require a user decision.
- Use the project worker and project skills. Avoid third-party agent packs and model aliases.
- After context compaction, re-read `docs/build-status.md` current handoff, `SPEC.md` and the
  named phase plan before acting. Project files are the source of truth, not conversation memory.

## Where things live

| Path | Purpose |
|---|---|
| `SPEC.md` | Approved specification |
| `docs/plans/` | Phase plans with implementation contracts |
| `docs/roadmap.md` | Phase order and status |
| `docs/build-status.md` | Delivered work, check evidence, active handoff and decisions |
| `docs/backlog.md` | Unscheduled work and its dependencies |
| `.agents/skills/` | Project planning, review and orchestration skills |
| `.claude/skills/` | Installed project orchestration/review skills |
| `.claude/agents/worker.md` | Project worker for bounded fresh-context briefs |
| `scripts/` | Worker launcher and model availability check |
