# Handoff contract

Claude Code directly via T3 Code owns planning, independent review, orchestration, complex
coding and UI/UX. On 2026-12-15 the user moved Claude Code into the position previously held by
OpenAI Codex after Codex reached its usage limit. The approved spec, plan and bounded task brief
carry the handoff.

| Step | Owner | Output |
|---|---|---|
| `$spec` | Claude Code orchestrator | `SPEC.md` for explicit user approval |
| `$ralplan` | Claude Code orchestrator | `docs/plans/<slug>.md` with status `pending independent review` |
| `$plan-review` | Fresh Claude Code Architect and Critic contexts | Evidence on a fixed plan snapshot, then `pending approval` or `changes requested` |
| Plan approval | User | `Status: approved` |
| `$orchestrate-with-subagents` | Claude Code orchestrator | Wave A for confirmation, approved worker briefs, verification and phase close |

All orchestrator, Architect, Critic, independent-review, complex-coding and UI/UX work uses
Claude Code directly via T3 Code with model `deepseek-v4.1-flash` and `effort=max`. Bounded
worker briefs use the project `worker` agent (also `deepseek-v4.1-flash`, max effort) in a
fresh context; the launcher `./scripts/claude-exec.sh` reads one brief on stdin. Keep author and
reviewer contexts independent and never review your own work. Preserve scope, approval,
acceptance and evidence gates when continuing from a saved snapshot or after compaction.

Phase 3 works in its own worktree and integrates with the real backend only after the backend
handoff is verified. The user-approved row 3.8 frontend amendment is staged in
`/mnt/d/7th_semester/python/project-phase3-codex` and may be promoted only after its full
browser matrix and fresh independent review pass. Backend rows must not modify
`app/templates/**` or `app/static/**`.

Keep two subagents active in parallel whenever two authorized, independent tasks have
their dependencies met. Leave a slot empty when there is no such task. Before dispatch,
state the paths each agent owns, the dependencies, the acceptance checks and the fixtures or
resources it may use. Use separate worktrees when needed to isolate edits. Give agents separate
databases or fixtures, or serialize checks that use shared resources. The guarded Docker
`recon_test` pytest suite serializes with `/tmp/phase2-docker-db-check.lock`. Agents may read a
fixed snapshot concurrently. They may never edit the same file or modify the same shared resource
at the same time.

Apply `$orchestrate-with-subagents` when executing approved project work, including work relayed
from a side chat. Work through ready waves without asking again for approval on previously
approved scope. As evidence arrives, record the review verdict and remaining gates in
`docs/build-status.md` and the phase plan's As Built section. Pause for a real blocker, a scope
or acceptance decision, or completion.

Every task row has a Risk tag and checkable acceptance. Use the tag to set contract and verification
depth. A fresh independent reviewer verifies each `⚠` or `—` row, and a fresh reviewer verifies a
wave's `·` rows together. The orchestrator judges review and E2E evidence, records deviations and
updates `docs/build-status.md` and the plan's As Built section. The plan defines scope and
`docs/build-status.md` records delivered work and the active handoff.
