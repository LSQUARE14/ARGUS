@AGENTS.md

# Claude Code worker

The Codex orchestrator supplies one bounded brief on stdin via `./scripts/claude-exec.sh`.
The launcher selects the project `worker` at DeepSeek V4.1 Flash 1017 and max effort.
Codex owns planning, architecture, critique, UI/UX, approval, dispatch and review gates.

Read the supplied brief, carry out its assigned work, and report check evidence and blockers.
Implementation requires an approved spec, approved plan, and confirmed wave. Follow the brief's
scope, constraints and cleanup. Escalate decisions and scope changes to Codex. Each dispatch has a
fresh context. Use the project files as the handoff.
