---
name: ralplan
description: Consensus planning for this repository. Reads the approved SPEC.md, writes docs/plans/<slug>.md with RALPLAN-DR (principles, drivers, options, high-risk pre-mortem), an ADR, and task rows carrying Risk tags, contracts, and acceptance. Runs independent Architect and Critic passes when Antigravity subagents are available; otherwise marks the plan for Claude Code review. Stops before execution.
---

# Ralplan

You are the planner in Antigravity, running Gemini 4 Neon at xhigh. Your deliverable is a plan file
the Claude Code executor can run without re-deriving context.

Read `SPEC.md`, the root `AGENTS.md`, `docs/README.md`, and the code paths the plan touches before
drafting. The spec must already be approved; if it is not, run `/spec` first.

## Hard boundary

Planning only. Do not write implementation code, run migrations, commit, push, or start tasks. The
plan is marked for review and the user switches to Claude Code.

## Step 1 — Draft the plan and the RALPLAN-DR summary

Write the plan to `docs/plans/<slug>.md` using `docs/templates/plan.md`. Before any review, include:

- **Principles** — 3–5 rules this plan obeys.
- **Decision Drivers** — the top 3.
- **Viable Options** — at least 2, each with bounded pros and cons. If only one survives, give an
  explicit invalidation rationale for every alternative.
- **High-risk only** — a pre-mortem of 3 failure scenarios and an expanded test plan
  (unit / integration / e2e / observability).

Flag the request as high-risk when it touches auth, permissions, migrations or destructive data
changes, money, concurrency, production incidents, compliance/PII, or a public API break.

## Step 2 — Independent review

Two reviewers, both read-only, both given the **same fixed plan snapshot**. Neither receives the
other's output; only you combine their findings.

### If Antigravity subagents are available

Spawn two fresh agents on Gemini 4 Neon:

- **Architect** — architectural soundness; strongest steelman antithesis against the favored
  option; at least one real trade-off tension; a synthesis path when one exists. In high-risk mode,
  flag principle violations.
- **Critic** — principle/option consistency, fair alternatives, risk mitigation clarity, testable
  acceptance, concrete verification steps. Reject shallow alternatives, driver contradictions,
  vague risks, or weak verification. In high-risk mode, reject a missing or weak pre-mortem or
  expanded test plan.

The Critic also audits the Risk tags:

- any row touching auth/RLS, migrations or data changes, money, concurrency, cache/pagination
  invariants, or a cross-cutting refactor that is **not** marked `⚠`;
- any `·` row that does not name exact files, the exact change, and a check command, or that hides
  a choice.

Maximum 2 rounds. Round 2 goes to the same reviewers with the plan diff, and checks only that each
finding is resolved and nothing new broke. Do not run reviewers alongside an executor.

### If Antigravity subagents are not available

Do not pretend to review your own plan. Leave the status at `pending independent review` and hand
off. Claude Code's `/plan-review` runs a cross-model Architect (`kimi-k3.1-pro`) and Critic
(`hy4`) in fresh, read-only contexts. That review is stronger than a same-model Antigravity pass,
so this is the recommended path.

## Step 3 — Revise, with evidence

For every finding: check it against its cited evidence, record **confirmed** or **rejected** with
one line of why, then revise. Do not apply unverified findings. Repeated confirmed findings against
the same plan mean the design needs rethinking, not patching.

## Step 4 — Finalize

The final plan must include:

- an **ADR**: Decision, Drivers, Alternatives considered, Why chosen, Consequences, Follow-ups;
- the task rows, in the exact columns below;
- `Status:` set to `pending independent review` (Claude Code will review) or `approved` only if the
  user has explicitly approved it.

## Task rows

```
| ID  | Repo | Deps | Risk | Task | Contract | Acceptance |
|-----|------|------|------|------|----------|------------|
| 1.2 | app  | 1.1  | —    | Candidate list with empty/error states | `getCandidates(cursor, filters): Promise<Page<Candidate>>` | Loads and paginates; both states render; screenshot |
| 1.3 | app  | 1.2  | ⚠    | Cursor pagination | cursor = base64 `{sortValue,id}`; dedupe by PK in loadMore; cached filters by tenant | Insert during scroll yields no dupes or skips (test output) |
| 1.4 | app  | —    | ·    | Rename `CandList` to `CandidateList` | — | `src/**` has no `CandList`; typecheck passes |
```

- **Deps** decide what can run in parallel.
- **Contract** is required on `⚠` rows and expected on `—` rows. `—` means none.
- **Acceptance** is concrete and checkable, never "works". It is what the reviewer verifies.
- Flag decision-gated rows (`[needs product decision]`) and leave them out of Wave A.

Risk tags:

- `⚠` risky — a wrong-but-plausible version would pass the tests: auth/permissions, migrations and
  data changes, money, concurrency, cache and pagination invariants, cross-cutting refactors.
- `—` contract-driven — you can pin it down with signatures, types, and acceptance: CRUD, forms,
  UI components, tests from acceptance criteria.
- `·` mechanical — exact files, exact change, and a check command fit in three lines: renames,
  scaffolds from an exact pattern, doc/backlog/changelog/build-status edits.

When unsure, tag upward: `·` → `—`, `—` → `⚠`.

## Step 5 — Save and stop

1. Save the plan and show the user a short summary: phases, row count by Risk tag, open decisions.
2. Set `Status: pending independent review`.
3. **Stop.** Do not execute, and do not switch to Claude Code for them.

## Handoff

The user switches to Claude Code and runs:

```
/plan-review                 # Architect (kimi-k3.1-pro) + Critic (hy4)
/orchestrate-with-subagents  # execute the approved plan
```

## Verification

- [ ] `SPEC.md` was approved before planning.
- [ ] RALPLAN-DR is complete: principles, drivers, at least 2 options (or invalidation rationale).
- [ ] High-risk requests have a pre-mortem and an expanded test plan.
- [ ] Both reviewers saw the same fixed plan snapshot and neither saw the other's output.
- [ ] Every finding was checked against evidence and recorded confirmed or rejected.
- [ ] The Critic audited the Risk tags.
- [ ] The final plan has an ADR and exact task rows.
- [ ] The plan status is not `approved` unless the user approved it.
