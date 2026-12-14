# Pitfalls

## Routing and models

- **A `⚠` row or its review on `executor-contract` or `executor-mechanical`** → the invariant is
  implemented or checked without the judgement it needs.
- **Under-tagging `⚠`** (auth, migration, money or concurrency marked `—` to save the strong model) →
  risky work runs on a cheaper tier unnoticed. When unsure, tag `⚠`; the Critic checks the tagging.
- **Every contract row on `executor-risky`** → Kimi does most of the phase and the rate limit drains.
  A signatures/types contract is what makes a row safe for `executor-contract`.
- **A `·` row that hides a choice** ("tidy the imports", "update the docs to match") →
  `executor-mechanical` guesses or stalls. A `·` row names exact files, the exact change and a check;
  otherwise it is `—`.
- **`executor-mechanical` on review, E2E or a failing build** → shallow passes that look like
  evidence. Those are `executor-contract` work at minimum.
- **Asking `executor-mechanical` how something works** → a confident summary of a partial read. It
  answers lookup facts with file:line; explanations go to `executor-contract`.
- **Retrying a miss on the same tier** → the same gap twice. Go one tier up.
- **Spawning `general-purpose`, a plugin agent, an `oh-my-claudecode:*` agent, or a fork, or passing
  `model:` / `effort:`** → the agent runs without the executor rules, at the wrong effort, on a
  model this workspace does not serve, or with the orchestrator's whole context.
- **Using a Claude model alias** → this workspace maps `opus` to deepseek, `sonnet` to hy4, and
  `haiku` to Kimi. The `haiku` alias is the strongest model here. Pin full model IDs.
- **Assuming `ANTHROPIC_API_KEY`** → the provider authenticates with `ANTHROPIC_AUTH_TOKEN` as a
  Bearer token. A probe that sends `x-api-key` gets 401.
- **Setting `CLAUDE_CODE_EFFORT_LEVEL`** → it overrides every subagent's own `effort: max`.

## Judgement

- **Delegating the Architect pass** → design reasoning from a context that lacks the owner decisions
  and rejected options.
- **Critiquing your own plan** → your blind spots are the plan's blind spots. Use a fresh `architect`
  and a fresh `critic`.
- **Feeding the Critic the Architect's output** → the bias comes back. Plan file, spec and code paths
  only.
- **Applying findings unverified** → check the evidence, record the verdict, then edit.
- **Letting a subagent decide** scope, design, or whether a failure is acceptable → silent drift.
  Subagents report options; the orchestrator decides.
- **Auto-running a decision-gated row** → ask first.
- **Self-approval** → bugs sail through. Review is always a separate agent in a fresh context.
- **Re-planning an approved plan in Claude Code** → the planner owns the plan. Execute it, or send
  it back to Antigravity for a revised plan.

## Context and cost

- **Reading big files or running E2E in the orchestrator** → the context and the session limit drain.
  Delegate the read; write the brief and dispatch `e2e-tester`.
- **Writing full code for an executor to transcribe** → the orchestrator must read the files to get
  it right, the executor's tokens stack on top, and the transcriber cannot verify what it did not
  reason about. Write the contract.
- **A vague E2E brief** ("test the feature") → the tester guesses, misses negative cases, or does
  something unsafe.
- **Maxing parallelism** → no headroom for reviewers and research. Cap at 3–5.
- **One reviewer per `·` row** → the review costs more than the work. Batch them per wave.
- **Blocking on long builds** → background them.
- **Idling while a wave runs** → draft the next contracts.
- **A fresh agent for every follow-up** when a running agent holds the context → repeated
  re-derivation. Plan reuse into the dispatch.
- **Leaving finished agents idle** → stop them at wave and phase boundaries.

## Spec and handoff

- **Trusting a stale spec** → build against reality. Keep `docs/build-status.md` current and let it
  win for current state.
- **Editing the coupling doc in one repo only** → the surface desyncs.
- **Silent scope reduction, or deleting tests to go green** → surface every cut as a decision.
- **Starting execution on a plan whose status is not `approved`** → the review gate was skipped.
- **Antigravity writing code** → the planning boundary was crossed. It writes `SPEC.md` and plans
  only.
