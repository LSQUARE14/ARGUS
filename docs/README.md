# Handoff contract

Codex owns planning, independent review, orchestration and UI/UX. Claude Code handles delegated
work through the single DeepSeek V4.1 Flash 1017 worker at max effort. The spec, plan and task brief
carry the handoff.

| Step | Owner | Output |
|---|---|---|
| `$spec` | Codex planner | `SPEC.md` for explicit user approval |
| `$ralplan` | Codex planner | `docs/plans/<slug>.md` with status `pending independent review` |
| `$plan-review` | Fresh Codex Architect and Critic | Evidence on a fixed plan snapshot, then `pending approval` or `changes requested` |
| Plan approval | User | `Status: approved` |
| `$orchestrate-with-subagents` | Codex orchestrator | Wave A for confirmation, approved worker briefs, verification and phase close |

Codex sends each worker brief through `./scripts/claude-exec.sh` on stdin. For UI/UX, Codex designs and
implements the approved frontend phase with explicit authorization for direct execution. The
orchestrator records any approved direct Codex work in `docs/build-status.md`.

Every task row has a Risk tag and checkable acceptance. Use the tag to set contract and verification
depth. A fresh Codex reviewer verifies each `⚠` and `—` row, and a fresh reviewer verifies a wave's
`·` rows together. The orchestrator judges review and E2E evidence, records deviations and updates
`docs/build-status.md` and the plan's As Built section. The plan defines scope and
`docs/build-status.md` records delivered work.
