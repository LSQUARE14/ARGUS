@AGENTS.md

# Claude Code orchestrator and worker

On 2026-12-15 the user moved Claude Code directly via T3 Code into the Codex position after
OpenAI Codex reached its usage limit. Claude Code now owns planning, architecture, critique,
UI/UX, approval, dispatch and review gates, and also runs bounded worker subagents.

- **Orchestrator context:** read `docs/build-status.md`, `SPEC.md` and the named approved plan
  before acting. Apply the project skills (`orchestrate-with-subagents`, `plan-review`) and work
  through approved waves continuously. Use fresh independent Claude Code contexts for Architect,
  Critic and code review; the author never reviews its own work. Dispatch bounded briefs with
  explicit file ownership, dependencies, checks and resources. Gate on real check evidence and
  update `docs/build-status.md` and the plan's As Built section. Stop only for real blockers,
  scope changes or acceptance decisions.
- **Worker context:** the project `worker` agent (launched via T3 Code or through
  `./scripts/claude-exec.sh` on stdin) receives one bounded brief at `deepseek-v4.1-flash` /
  `max` effort. Read the brief and referenced files, make only the assigned changes, run the
  named checks, and report changed files, exact evidence and blockers. Escalate design, scope or
  destructive decisions to the orchestrator.

Implementation requires an approved `SPEC.md`, approved phase plan and confirmed wave. Each
dispatch has a fresh context; use project files as the handoff and re-read the active handoff in
`docs/build-status.md` after compaction.
