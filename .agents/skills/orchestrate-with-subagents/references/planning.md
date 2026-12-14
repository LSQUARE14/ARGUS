# Consensus planning

The planner runs in Antigravity on Gemini 4 Neon. The independent cross-model review runs in Claude
Code. Both use the same fixed plan snapshot and the same rule: a reviewer never receives the other
reviewer's output.

## Planner pass — Antigravity

The planner holds what a subagent does not: owner decisions, rejected options, live facts, and the
approved spec. It writes the plan and the RALPLAN-DR summary. Subagents only fetch facts for it: a
lookup fact from `fact-lookup`, a how-does-it-work read from `executor-contract`.

## Architect pass — one fresh `architect`

The planner wrote the plan, so its own architecture critique would be self-approval. Use a fresh
`architect` (`kimi-k3.1-pro`, read-only).

- Give it only: the plan file, `SPEC.md`, the conventions, and the code paths the plan touches.
- Never give it a summary of the planner's reasoning ("we chose X because…"); that brings the bias
  back. If the Architect cannot follow the plan from those inputs, the plan is underspecified, and
  that is a finding.
- It returns: architectural soundness, the strongest steelman antithesis, at least one real
  trade-off tension, a synthesis path when one exists, findings with evidence, and a verdict.

## Critic pass — one fresh `critic`

Use a fresh `critic` (`hy4`, read-only) on the **same fixed plan snapshot**. It must not receive the
Architect's output.

It checks: correctness against live code, conventions, completeness (missing call sites, migrations,
cache invalidation, auth/tenant scoping, tests, rollback), acceptance quality, scope, risk ordering,
and the Risk tags.

- Risk-tag audit: any row touching auth/RLS, migrations or data changes, money, concurrency, cache
  or pagination invariants, or a cross-cutting refactor that is not marked `⚠`.
- `·` audit: any row marked mechanical that does not give exact files, the exact change, and a check
  command, or that needs a choice.

## Ordering

- With both reviewers on local Claude Code agents, they may run in parallel as background subagents.
  Both read the same fixed snapshot; neither sees the other.
- If either reviewer is an external provider (not the local agents), run them sequentially as
  separate, individually awaited calls.
- Never run a reviewer alongside an executor wave.
- Maximum 2 rounds. Round 2 goes to the same reviewers with the plan diff and checks only that each
  earlier finding is resolved and nothing new broke.

## The verdict stays with the orchestrator

For every finding: check it against its cited evidence, record **confirmed** or **rejected** with one
line of why, then revise the plan. Do not apply unverified findings. Repeated confirmed findings
against the same plan are a signal to rethink the design, not to patch.

## Error handling in Antigravity

If Antigravity subagents are unavailable, the Antigravity `/ralplan` does not fake a review. It
leaves the plan at `pending independent review` and hands off. The Claude Code `/plan-review` is the
real independent pass: a different model (Kimi) as Architect, a different model (hy4) as Critic, both
in fresh read-only contexts.
