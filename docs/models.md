# Model routing

| Work | Platform | Model | Effort |
|---|---|---|---|
| Planning, orchestration, UI/UX, Architect, Critic and independent code review | Codex | Active Codex model | high/xhigh |
| Delegated implementation, E2E and fact lookup | Claude Code | DeepSeek V4.1 Flash 1017 | max |

[OpenCode Go's model catalog](https://models.opencode.ai/providers/opencode-go/) lists
`deepseek-v4.1-flash` as the provider model ID for the 1017 checkpoint. The launcher and the
project worker definition both pin that ID. Every Risk tag uses the same worker.

```bash
./scripts/check-models.sh
./scripts/claude-exec.sh < /path/to/approved-worker-brief.md
```

The availability check uses the configured Anthropic-compatible endpoint in
`~/.claude/settings.json` or the environment. It prefers `ANTHROPIC_AUTH_TOKEN` and uses
`ANTHROPIC_API_KEY` when only the API key is set. A successful probe shows provider availability
for the configured ID. If the worker is unavailable, pause worker dispatch and report the blocker.

The launcher accepts the brief on stdin. It clears `CLAUDE_CODE_EFFORT_LEVEL` and passes the worker
model and `--effort max` explicitly.
