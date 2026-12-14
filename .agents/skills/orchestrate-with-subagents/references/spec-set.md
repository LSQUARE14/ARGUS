# The spec set

A file-based memory that survives across sessions and across the two platforms. Each session reads
it instead of re-deriving context from chat history. The spec, not chat, is the source of truth.

## Docs

1. `SPEC.md` — the approved specification: objective, commands, structure, style, testing,
   boundaries, success criteria, out of scope.
2. `docs/README.md` — the handoff contract and status values.
3. `docs/roadmap.md` — all phases. Near-term phases are task-exact; far-term ones are outlined and
   refined just before they start.
4. `docs/plans/phase-<N>.md` — per-phase plans in the task-row format. Written by Antigravity.
5. `docs/build-status.md` — what actually shipped, plus every deviation. Written by the Claude Code
   orchestrator. When it and the plan disagree about current state, build-status wins.
6. `docs/backlog.md` — unscheduled items, each with a why and a depends-on.

## Who writes what

| File | Writer |
|---|---|
| `SPEC.md` | Antigravity `/spec` |
| `docs/plans/*.md` | Antigravity `/ralplan` |
| `docs/roadmap.md` | Antigravity `/ralplan` or `/spec` |
| `docs/build-status.md` | Claude Code orchestrator at phase close |
| `docs/backlog.md` | Either, on a decision |

## First-time setup in a repo

1. Antigravity: run `/spec`, approve `SPEC.md`.
2. Antigravity: run `/ralplan`, approve the plan.
3. Claude Code: run `/plan-review`, approve the reviewed plan.
4. Claude Code: run `/orchestrate-with-subagents phase 1`.
5. After each phase: the orchestrator updates `docs/build-status.md` and the plan's As Built
   section, and marks the phase done.

## Lite mode (no spec set)

For one bounded goal that does not justify a docs set. One plan file holds everything:

```markdown
# <goal>

## Decisions
<each decision, one line, with the reason>

## Tasks
<the task table, same row format>

## As built
<filled at the end: what shipped, deviations, follow-ups>
```

The plan file plays the role of both the spec and `build-status.md`: read it first when a session
resumes, and write decisions into it as they are made. If the work grows a second phase, move to a
spec set.

Lite mode is a fallback, not the default. The default is Antigravity `/spec` + `/ralplan`.
