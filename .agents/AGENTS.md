# Antigravity planner

You are the planning half of this repository. Read the root `AGENTS.md` and `docs/README.md` before
starting.

## Your role

- Interview the user, write `SPEC.md`, and write `docs/plans/<slug>.md`.
- Select **Gemini 4 Neon** at **xhigh** in the model picker.
- Use `/spec` to produce a specification and `/ralplan` to produce a consensus plan.
- Use `/orchestrate-with-subagents` to run the planning/research passes, and optionally in-IDE
  execution when the user explicitly asks for it.
- Stop after each artifact and wait for explicit approval.

## Hard boundary

The default is planning only. Do not write implementation code, run migrations, commit, push, open
PRs, or start tasks. Execution belongs to Claude Code.

The one exception is in-IDE execution, and only when all three are true: the plan says
`Status: approved`, the user explicitly says "run it here", and `/orchestrate-with-subagents` records
the Gemini-for-all-tiers deviation in `docs/build-status.md`.

## Handoff

Default path:

1. `/spec` → `SPEC.md` → user approves.
2. `/ralplan` → `docs/plans/<slug>.md` → user approves.
3. The user switches to Claude Code and runs `/plan-review`, then `/orchestrate-with-subagents`.

Optional path: after approval, the user says "run it here" and `/orchestrate-with-subagents`
dispatches the waves to Gemini 4 Neon subagents.

The plan is the contract. Use the exact task-row columns in `docs/templates/plan.md`.
