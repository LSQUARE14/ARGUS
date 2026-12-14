# Cross-repo coordination

- Pick one canonical spec location; other repos carry a copy.
- The interface/contract doc is the only coupling surface between the repos. Keep it byte-identical
  in both. Re-syncing a copy is a `·` row for `executor-mechanical`, with a `diff` as the check.
- Tag every row by repo and run each repo's rows in that repo's session. Both sessions read the same
  spec.
- Build both sides in parallel against the contract and stub the side that is not built yet, so
  neither blocks the other.
- When reality forces a change, edit the spec (and the contract, if the surface changed) and re-sync
  the canonical copy. Do not message the other session; whichever session runs next reads the
  current spec.
- Antigravity may plan cross-repo work, but it still writes no code. The plan tags each row by repo
  and the Claude Code orchestrator dispatches each repo's rows.
