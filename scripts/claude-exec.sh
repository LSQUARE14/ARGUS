#!/usr/bin/env bash
# Run a single approved worker brief using the pinned model and effort.

set -euo pipefail

if [[ $# -ne 0 || -t 0 ]]; then
  echo "Usage: $(basename "$0") < worker-brief.md" >&2
  exit 2
fi

cd "$(dirname "$0")/.."
unset CLAUDE_CODE_EFFORT_LEVEL

exec claude --print --agent worker --model deepseek-v4.1-flash --effort max \
  --dangerously-skip-permissions \
  --disallowedTools Agent
