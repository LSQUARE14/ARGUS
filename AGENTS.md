# Project agent contract

Codex owns the workflow. The approved specification and plan are the handoff to the worker.

| Role | Platform | Model | Effort |
|---|---|---|---|
| Interviewer, spec author, planner, orchestrator, researcher, UI/UX designer and implementer | OpenAI Codex | Active Codex model | high/xhigh |
| Architect, Critic, independent code reviewer | Fresh OpenAI Codex contexts | Active Codex model | high/xhigh |
| Delegated implementation, E2E checks and fact lookup | Claude Code worker | DeepSeek V4.1 Flash 1017 (`deepseek-v4.1-flash`) | max |

## Workflow

1. Codex interviews the user and writes `SPEC.md` with `$spec`. The user approves the spec.
2. Codex drafts the phase plan with `$ralplan`. Fresh Codex Architect and Critic contexts review
   the same fixed snapshot independently with `$plan-review`. Codex records evidence and the
   user explicitly approves the plan.
3. Codex orchestrates approved work, confirms Wave A, and sends bounded briefs to the DeepSeek worker
   via `./scripts/claude-exec.sh` on stdin. Every delegated worker uses this model at max effort.
4. Codex owns UI/UX design and implementation in the approved frontend phase. For direct
   implementation or test execution in Codex, keep the explicit "run it here" approval and record
   the approved routing decision in `docs/build-status.md`.
5. Codex gates each wave on independent review and check evidence, and updates
   `docs/build-status.md` and the phase plan's As Built section at phase close.

This contract and [the handoff guide](docs/README.md) supersede any conflicting model or
platform routing in older skill files or plan records.

## Non-negotiables

- Approve both `SPEC.md` and the phase plan before implementation.
- Every task row carries a Risk tag and checkable acceptance. Risk determines the contract and review
  depth. Use a fresh independent reviewer per `⚠` or `—` row and a fresh reviewer for a wave's
  `·` rows. The author never reviews its own work.
- Run real checks and report evidence. Raise every scope cut, skipped test, changed acceptance
  criterion or disabled check as a decision.
- If the configured worker is unavailable, pause worker dispatch and report the blocker. The
  launcher pins the worker model and effort and clears `CLAUDE_CODE_EFFORT_LEVEL`.
- Use the project worker and project skills. Avoid third-party agent packs and model aliases.

## Where things live

| Path | Purpose |
|---|---|
| `SPEC.md` | Approved specification |
| `docs/plans/` | Phase plans with implementation contracts |
| `docs/roadmap.md` | Phase order and status |
| `docs/build-status.md` | Delivered work, check evidence and decisions |
| `docs/backlog.md` | Unscheduled work and its dependencies |
| `.agents/skills/` | Codex planning, review and orchestration skills |
| `.claude/agents/worker.md` | Single project worker |
| `scripts/` | Worker launcher and model availability check |
