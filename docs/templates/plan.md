# Plan: <Phase or Goal>

Status: pending independent review
Spec: `SPEC.md`
Phase: <N>

## RALPLAN-DR

### Principles

1. <3–5 principles this plan obeys>

### Decision Drivers

1. <top 3 drivers>

### Viable Options

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| A | | | Chosen / Rejected |
| B | | | Chosen / Rejected |

<If only one option survives, state why each alternative was invalidated.>

### Pre-mortem (high-risk only)

1. <failure scenario, likelihood, mitigation>
2. ...
3. ...

## ADR

- **Decision:** <what was chosen>
- **Drivers:** <why>
- **Alternatives considered:** <and why rejected>
- **Why chosen:** <one paragraph>
- **Consequences:** <costs, follow-ups, risks>
- **Follow-ups:** <deferred items>

## Task Rows

| ID | Repo | Deps | Risk | Task | Contract | Acceptance |
|----|------|------|------|------|----------|------------|
| 1.1 | app | — | · | <mechanical change> | — | <named check passes> |
| 1.2 | app | 1.1 | — | <contract-driven change> | <signature/types/invariants> | <checkable result> |
| 1.3 | app | 1.2 | ⚠ | <risky change> | <invariant the reviewer checks> | <evidence that proves the guarantee> |

Risk tags: `⚠` risky (auth/permissions, migrations, money, concurrency, cache/pagination
invariants, cross-cutting refactors); `—` contract-driven (CRUD, forms, UI, tests); `·` mechanical
(exact files, exact change, check command fits in three lines).

## Open Decisions

- [ ] <decision the user must make before this row runs>

## As Built

<Filled by the Codex orchestrator at phase close: what shipped, deviations, follow-ups.>
