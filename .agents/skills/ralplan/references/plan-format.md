# Plan format

The executor reads this file structure. Keep the columns and headings exact.

## Header

```markdown
# Plan: <Phase or Goal>

Status: pending independent review | pending approval | changes requested | approved
Spec: `SPEC.md`
Phase: <N>
```

## RALPLAN-DR

```markdown
## RALPLAN-DR

### Principles
1. ...

### Decision Drivers
1. ...

### Viable Options
| Option | Pros | Cons | Verdict |
|---|---|---|---|
| A | | | Chosen |
| B | | | Rejected — <why> |

### Pre-mortem (high-risk only)
1. <scenario> — likelihood — mitigation
```

## ADR

```markdown
## ADR
- Decision:
- Drivers:
- Alternatives considered:
- Why chosen:
- Consequences:
- Follow-ups:
```

## Task rows

```markdown
## Task Rows

| ID | Repo | Deps | Risk | Task | Contract | Acceptance |
|----|------|------|------|------|----------|------------|
```

Risk tags:

| Tag | Meaning | Examples |
|---|---|---|
| `⚠` | A wrong-but-plausible version would pass tests | auth/permissions, migrations, money, concurrency, cache/pagination invariants, cross-cutting refactors |
| `—` | Contract-driven; signatures and acceptance pin it down | CRUD, forms, UI components, tests |
| `·` | Mechanical; exact files, exact change, check command | renames, scaffolds, doc/changelog edits |

## Open decisions

```markdown
## Open Decisions
- [ ] <decision the user must make before this row runs>
```

Decision-gated rows are not dispatched until the user answers.

## As built

```markdown
## As Built
<Filled by the Claude Code orchestrator at phase close: what shipped, deviations, follow-ups.>
```

## Status rules

- `pending independent review` — planner finished; Claude Code has not reviewed it.
- `pending approval` — reviewed; waiting for the user.
- `changes requested` — reviewer found blockers; planner revises.
- `approved` — the only status the executor may run.
