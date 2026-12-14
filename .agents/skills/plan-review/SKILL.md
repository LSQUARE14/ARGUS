---
name: plan-review
description: Independent Architect and Critic review of an Antigravity plan before code is written. Reads SPEC.md and the plan, dispatches architect (kimi-k3.1-pro) and critic (hy4) on the same fixed plan snapshot in fresh read-only contexts, verifies each finding, records confirmed or rejected, and stops for user approval. Use when a plan says pending independent review. Not for reviewing code or running the plan.
argument-hint: "[plan path]"
---

# Plan review

Request: $ARGUMENTS

You are the reviewer of record for the plan, not its author. The planner ran in Antigravity on Gemini
4 Neon; the two reviewers below run on different models in Claude Code. This is the cross-model
independent pass.

## Start

0. **Confirm `architect` and `critic` are available.** If a spawn fails with "Agent type not found",
   this session was started outside the project root. Stop and ask the user to relaunch from the
   project folder with `./scripts/claude-exec.sh`.
1. Find the plan: the path in the request, else the newest `docs/plans/*.md` whose header says
   `Status: pending independent review`. If every plan is already `approved`, say so and stop.
2. Read `SPEC.md`, `docs/README.md`, and the plan. Do not read the planner's chat; you do not have
   it, and that is deliberate.
3. Note the code paths the plan touches.

## Dispatch the two reviewers

Spawn both in parallel, each with only the fixed plan snapshot and its mandate. Neither brief
contains the other reviewer's name, output, or your own reasoning.

```
Plan: <path>
Spec: SPEC.md
Conventions: AGENTS.md, docs/README.md
Code paths: <paths>
<the architect or critic mandate>
```

- `architect` — `kimi-k3.1-pro`, read-only. Architectural soundness, strongest steelman antithesis,
  a real trade-off tension, synthesis, findings with evidence, verdict.
- `critic` — `hy4`, read-only. Correctness against live code, conventions, completeness, acceptance
  quality, scope, risk ordering, Risk tags, findings with evidence, verdict.

Do not pass the Architect's output to the Critic, or the reverse. They review the same fixed
snapshot. Only you combine the findings.

## Verify each finding

For every finding from either reviewer:

1. Check it against its cited evidence (file:line, schema fact, doc quote, failing output).
2. Record **confirmed** or **rejected** with one line of why.
3. Only then revise the plan.

Do not apply unverified findings. Drop anything neither reviewer could back with evidence, or mark
it UNVERIFIED in the plan.

## Revise

- Fix confirmed findings in the plan. If a finding requires a design or scope decision, stop and ask
  the user; do not decide it yourself.
- Maximum 2 rounds. Round 2 sends the same reviewers the plan diff and checks only that each earlier
  finding is resolved and nothing new broke.
- If the design needs rethinking rather than patching (repeated confirmed findings), send the plan
  back to Antigravity with the findings; do not rewrite the design here.

## Stop

1. Write a short review record into the plan: `## Review` with each finding, its verdict, and the
   round.
2. Set `Status: pending approval` (or `changes requested` if blockers remain).
3. Show the user: findings by severity, what you confirmed, what you rejected, and the verdict.
4. **Stop.** Do not execute, do not write code, and do not run `/orchestrate-with-subagents` in this
   turn.

On the user's explicit approval in a later turn, set `Status: approved`, then hand off to
`/orchestrate-with-subagents`.

## Rules

- Never run this review alongside an executor wave.
- Never let a reviewer edit the plan or the code.
- Never approve a plan you wrote.
- A plan is executable only when its status is `approved`.
