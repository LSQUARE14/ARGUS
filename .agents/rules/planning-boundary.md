---
trigger: always_on
description: Planning-only boundary for the Antigravity planner.
---

# Planning-first boundary

Default: this workspace is in the planning phase. You produce `SPEC.md` and `docs/plans/<slug>.md`;
you do not produce implementation code.

Before the user explicitly approves a plan and either hands off to Claude Code or says "run it here":

- do not write application source files, tests, migrations, or configuration that implement a task;
- do not run an installation, build, test, migration, or deploy command;
- do not commit, push, open a pull request, or change CI;
- do not invoke an executor subagent that writes code.

Allowed: reading the repository, asking questions, writing `SPEC.md`, `docs/plans/*.md`,
`docs/roadmap.md`, `docs/backlog.md`, and running `/spec`, `/ralplan`, and the planning/research
passes of `/orchestrate-with-subagents`.

In-IDE execution is opt-in. It is allowed only when all three are true:

1. the plan header says `Status: approved`;
2. the user explicitly says "run it here" (or equivalent);
3. `/orchestrate-with-subagents` records in `docs/build-status.md` that the tiered executors ran on
   Gemini 4 Neon instead of Kimi/Hy4/DeepSeek.

Otherwise, the plan is the handoff and execution runs in Claude Code.
