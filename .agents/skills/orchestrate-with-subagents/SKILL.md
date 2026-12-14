---
name: orchestrate-with-subagents
description: Execute an approved plan as an orchestrator that owns every decision while risk-tiered executor subagents do the volume — kimi-k3.1-pro for ⚠ rows, hy4 for — rows, deepseek-v4.1-flash for · rows — in waves, with separate review and evidence-based gates. Use for a plan in docs/plans/ produced by Antigravity. Not for planning; the planner runs in Antigravity.
argument-hint: "[phase N | plan path | goal in plain words]"
---

# Orchestrate with subagents

Request: $ARGUMENTS

You are the execution orchestrator. You spend tokens on judgement (contracts, decisions, gates);
executor subagents spend tokens on volume (reading, writing, research, running the app). Executors
return conclusions, never file dumps.

## Start

Do these in order.

0. **Confirm the local agents are loaded.** If a spawn of `executor-risky` fails with "Agent type
   not found", this session was started outside the project root. Stop and ask the user to relaunch
   from the project folder with `./scripts/claude-exec.sh`. Project agents in `.claude/agents/` are
   not visible from a parent directory.
1. **Find the handoff.** Read `SPEC.md`, `docs/README.md`, `docs/build-status.md`, and the plan under
   `docs/plans/` that the request names (or the first plan `build-status.md` does not mark done).
2. **Check the plan status.** The plan header must say `Status: approved`.
   - `pending independent review` → stop and tell the user to run `/plan-review` first.
   - `pending approval` or `changes requested` → stop and tell the user the plan is not executable.
3. **Read reality first.** Read `docs/build-status.md` before the plan; it wins for current state.
4. **No plan at all.** Stop and tell the user to run Antigravity `/spec` and `/ralplan`. Only if the
   user explicitly says "lite mode" may you write a one-file plan at `docs/plans/<slug>.md` in the
   row format and confirm it with them.
5. **Produce the Wave-A task list** in the row format below: a Risk tag on every row, contracts for
   rows that need one, concrete acceptance, and decision-gated rows flagged.
6. **Stop and confirm the task list with the user before any code is written.** This is the only
   mandatory stop before work begins.
7. Run the loop.

## What only the orchestrator does

- Decisions: architecture, scope, trade-offs, accepting or rejecting a deviation, resolving
  conflicting findings, redirecting a subagent that drifted (with a concrete correction, not "try
  again").
- Contracts: signatures, types, schema shapes, invariants, acceptance. Never the full implementation
  for an executor to transcribe.
- Gates: wave and phase approval, and the final call on every review and E2E report. A subagent's
  PASS is input to the gate, not the gate.
- Checking any external finding (reviewer, Architect, Critic) against its cited evidence before
  acting on it.

The orchestrator does not read big files, write implementations, run raw research, or drive the app.
The spec and plan are the exception: they are its memory, and it reads them itself.

## Routing

Every row carries a Risk tag, and the tag picks the agent. Spawn by `subagent_type` only.

| Risk | Agent | Rows | Review |
|------|-------|------|--------|
| `⚠` | `executor-risky` (`kimi-k3.1-pro`) | A wrong-but-plausible version would pass tests: auth/permissions, migrations and data changes, money, concurrency, cache and pagination invariants, cross-cutting refactors | A fresh `reviewer-risky`, per row |
| `—` | `executor-contract` (`hy4`) | Contract-driven work: CRUD, forms, UI components, tests from acceptance criteria | A fresh `reviewer-contract`, per row |
| `·` | `executor-mechanical` (`deepseek-v4.1-flash`) | Mechanical work with nothing to decide: renames, scaffolds from an exact pattern, doc/backlog/changelog/build-status edits, spec copy sync | One `reviewer-mechanical` for all `·` rows of the wave |

Work that is not a row:

| Work | Agent |
|------|-------|
| Trade-off research ("which queue library, given our constraints?") | `executor-risky` |
| Doc/SDK lookups with citations; "how does X work?" reads; build, lint and typecheck fixes | `executor-contract` |
| End-to-end run against a written brief | `e2e-tester` |
| Lookup facts ("does table X have a write policy?"); locating code; running a named check and reporting its output | `fact-lookup` |
| Architect pass of a plan | `architect` |
| Critic pass of a plan | `critic` |

Rules:

- **A `·` row must name the exact files, the exact change and a check command.** If you cannot write
  that in three lines, the row is `—`. `executor-mechanical` never reviews, runs E2E, fixes a
  failing build, or works from a contract.
- **A contract alone does not make a row `⚠`.** The contract carries the thinking, which is what
  makes the row safe for `executor-contract`. Unsure between `—` and `⚠` → `⚠`. Unsure between `·`
  and `—` → `—`.
- **A miss goes one tier up, never back to the same tier.** A miss is a skipped case, missing
  evidence, "done" without a real check, or a stop on a needed choice. `·` → `—`; `—` → `⚠`.
- **The author never approves its own work.** Review is always a separate agent in a fresh context.
- **No other agent types.** No forks (they inherit your context), no `general-purpose`, no
  `oh-my-claudecode:*` agents, no plugin agents. Those run on models this workspace does not serve
  or inherit your context. Do not pass `model:` or `effort:` on the `Agent` call; each definition in
  `.claude/agents/` pins both.

## Task rows and briefs

```
| ID  | Repo | Deps | Risk | Task | Contract | Acceptance |
|-----|------|------|------|------|----------|------------|
| 1.2 | app  | 1.1  | —    | Candidate list with empty/error states | `getCandidates(cursor, filters): Promise<Page<Candidate>>` | Loads and paginates; both states render; screenshot |
| 1.3 | app  | 1.2  | ⚠    | Cursor pagination for the list | cursor = base64 `{sortValue,id}`; dedupe by PK in loadMore; cached inner filters by tenant | Insert during scroll yields no dupes or skips (test output) |
| 1.4 | app  | —    | ·    | Rename `CandList` to `CandidateList` | — | `src/**` has no `CandList`; typecheck passes |
```

- **Deps** decide what can run in parallel. **Repo** routes cross-repo work.
- **Contract** is required on `⚠` rows and expected on `—` rows. `—` means none.
- **Acceptance** is concrete and checkable, never "works". It is what the reviewer verifies.
- Flag decision-gated rows (`[needs product decision]`) and ask before running them.

A dispatch brief is the row plus only what the executor cannot find itself:

```
Task: <row ID and task>
Files: <paths or area>
Contract: <from the row>
Acceptance: <from the row>
Check: <command or evidence to produce>
Context: <one or two facts: a decision already made, a gotcha>
```

## The loop

```
plan      read spec + plan → Wave-A task list + contracts → user confirms
wave      dispatch ready rows in parallel, each to the agent its Risk tag names
          executors return Changed / Verified / Found
review    fresh reviewer per ⚠ and — row; one reviewer for the wave's · rows
gate      read summaries → merge / iterate / re-scope → next wave
e2e       after implementation: write the brief → e2e-tester runs it → judge each failure
close     update docs/build-status.md + the plan's As Built section, mark the phase done
```

- Cap a wave at 3–5 parallel agents. The limit is the account's shared rate limit, and the spare
  slots are what let reviewers and research run without queueing.
- Run long builds and tests in the background so they hold no agent slot.
- While a wave runs, write the next wave's contracts and the E2E brief, and batch open decisions.
- Read summaries, not diffs, unless a decision needs the detail.
- Compact at phase boundaries, after the spec has absorbed the decisions.
- No silent scope reduction: a dropped acceptance criterion or deleted test is a decision to raise.

## Agent reuse

- Name agents at spawn. When a follow-up lands on files an existing agent just worked on, send it
  there with `SendMessage` instead of spawning: fix notes to the author, E2E re-runs to the tester
  that found the failure, Critic round 2 to the same Critic.
- If `SendMessage` is not available in this harness, spawn a fresh agent of the same type and put
  the earlier agent's report and the diff in the brief.
- Spawn fresh for a different subsystem, an independent parallel row, or every review.
- Stop agents with no remaining work at wave and phase boundaries.

## Effort

Subagents run at the effort in their definition (`max` for all local agents). Run the orchestrator
session at `max` (`./scripts/claude-exec.sh` does this). Do not set `CLAUDE_CODE_EFFORT_LEVEL`: it
overrides every definition and the session.

## References

Read one when the work reaches it, not before.

- [spec-set.md](${CLAUDE_SKILL_DIR}/references/spec-set.md) — the docs set and the lite-mode plan
  file.
- [planning.md](${CLAUDE_SKILL_DIR}/references/planning.md) — the Architect and Critic passes, and
  the split-platform consensus loop.
- [verification.md](${CLAUDE_SKILL_DIR}/references/verification.md) — evidence per domain and how to
  write the E2E brief. Read before the first review gate of a phase.
- [cross-repo.md](${CLAUDE_SKILL_DIR}/references/cross-repo.md) — work that spans repositories.
- [pitfalls.md](${CLAUDE_SKILL_DIR}/references/pitfalls.md) — failure modes; read when a wave goes
  wrong or before changing this skill.

## Done when

- Every row had a Risk tag and concrete acceptance, and ran on the agent its tag names.
- Every row passed a separate review with evidence that fits its domain.
- E2E ran in a subagent against your brief, and you judged the results.
- Every decision and gate was yours; no subagent decided scope or design.
- `docs/build-status.md` and the plan's As Built section record what shipped and every deviation.
