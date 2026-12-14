# Guide: orchestrate-with-subagents

A guide for the person running the skill. `SKILL.md` is what the orchestrator reads; this explains
the same system for you.

## 1. The idea in one paragraph

One session (the Claude Code orchestrator) plans the waves, decides, and approves. It never does the
bulk work. Three risk-tiered executors do the volume and send back short reports. Every row carries a
Risk tag, and the tag alone picks the executor. Every row is reviewed by a different agent than the
one that wrote it. Planning happened earlier, in Antigravity.

## 2. How to start

```
/orchestrate-with-subagents phase 1
/orchestrate-with-subagents add CSV export to the students table
/orchestrate-with-subagents
```

| You type | What happens |
|---|---|
| A phase | Reads `docs/build-status.md`, that phase's plan and `SPEC.md`, then drafts Wave A |
| A goal, no spec set | Lite mode: one plan file holds tasks, decisions and as-built notes |
| Nothing, a spec set exists | Picks the first phase `build-status.md` does not mark done and tells you |
| Nothing, and no plan | Stops and tells you to run Antigravity `/spec` + `/ralplan` |

The orchestrator shows you the Wave-A task list and **stops for your confirmation**. No code is
written before you say yes. After that it comes back to you for decision-gated rows, cuts in scope,
and phase gates.

## 3. Who does what

| Agent | Model | Runs | Never |
|---|---|---|---|
| Orchestrator | `kimi-k3.1-pro` (recommended) | Wave plans, contracts, decisions, gates, E2E briefs, build-status | Reads big files, writes implementations, drives the app |
| `executor-risky` | `kimi-k3.1-pro` | `⚠` rows, review of `⚠` rows, trade-off research, work re-sent after a contract miss | Decides design or scope |
| `executor-contract` | `hy4` | `—` rows and their review, tests, build/lint/typecheck fixes, doc lookups, "how does X work" reads | Decides design or scope |
| `executor-mechanical` | `deepseek-v4.1-flash` | `·` rows, lookup facts, locating code, running a named check | Reviews, E2E, build fixes, anything with a choice |
| `reviewer-risky` | `kimi-k3.1-pro` | Fresh review of `⚠` rows | Edits the work |
| `reviewer-contract` | `hy4` | Fresh review of `—` rows and batched review of `·` rows | Edits the work |
| `e2e-tester` | `hy4` | E2E against a written brief | Judges whether a failure matters |
| `architect` | `kimi-k3.1-pro`, read-only | Architect pass of a plan | Edits files or sees the planner's reasoning |
| `critic` | `hy4`, read-only | Critic pass of a plan | Edits files or sees the Architect's output |

All local agents run at `max` effort, set in their files under `.claude/agents/`.

## 4. The Risk tag

| Tag | Meaning | Test |
|---|---|---|
| `⚠` | Risky | Could a wrong-but-plausible version pass the tests? Auth/RLS, migrations, money, concurrency, cache/pagination invariants, cross-cutting refactors |
| `—` | Contract-driven | You can pin it down with signatures, types and acceptance: CRUD, forms, UI, tests |
| `·` | Mechanical | Exact files, exact change and a check command fit in three lines |

When unsure, tag upward: `·` becomes `—`, `—` becomes `⚠`.

## 5. The run, step by step

```
1 Plan      orchestrator reads spec + plan → task rows + contracts → YOU confirm
2 Dispatch  ready rows go out in parallel (3–5 at a time), each to its tag's agent
3 Execute   each executor works alone and returns Changed / Verified / Found
4 Review    a different, fresh agent checks each row against its acceptance
5 Gate      the orchestrator reads the reports → accept, send back, or re-scope
6 Repeat    steps 2–5 for the next wave
7 E2E       the orchestrator writes a brief → e2e-tester drives the real app
8 Close     build-status and the plan's As-built updated, phase marked done
```

While a wave runs, the orchestrator prepares the next wave's contracts and the E2E brief.

## 6. The brief

Every executor receives a brief in this shape and nothing more:

```
Task:        row ID and what to do
Files:       paths or area
Contract:    signatures, types, invariants
Acceptance:  the checkable result
Check:       command or evidence to produce
Context:     one or two facts it could not find itself
```

## 7. When something goes wrong

| Situation | What the orchestrator does |
|---|---|
| A report skips a case, lacks evidence, or says "done" without a check | Re-sends that part one tier up: `·` → `—`, `—` → `⚠`. Never the same tier twice |
| Reviewer finds bugs | Checks the evidence, sends the fix to the author agent, then a fresh review |
| Executor reports an ambiguous contract | Decides, corrects the contract, sends the answer back |
| E2E case fails | Classifies it (real defect / environment / brief was wrong), routes the fix, re-runs with the same tester |
| A criterion must be dropped | Raises it to you as a decision; no silent cuts |

## 8. Model notes

- The workspace maps Claude aliases inverted: `opus`→deepseek, `sonnet`→hy4, `haiku`→Kimi. The
  agents pin full IDs so this cannot matter.
- The provider authenticates with `ANTHROPIC_AUTH_TOKEN` (Bearer), not `ANTHROPIC_API_KEY`.
- Run `./scripts/check-models.sh` before a phase; it fails loudly if a tier is unreachable.
- If Kimi is unavailable, do not silently downgrade a `⚠` row. Stop and ask, or record the approved
  fallback from `docs/models.md`.

## 9. Files

| File | Purpose |
|---|---|
| `SKILL.md` | The orchestrator's instructions: start, routing, loop |
| `references/spec-set.md` | The docs set and the lite-mode plan file |
| `references/planning.md` | Architect and Critic passes; split-platform consensus |
| `references/verification.md` | Evidence per domain; how to write an E2E brief |
| `references/cross-repo.md` | Work spanning repositories |
| `references/pitfalls.md` | Known failure modes |
| `.claude/agents/*.md` | Each subagent's model, effort and rules |
