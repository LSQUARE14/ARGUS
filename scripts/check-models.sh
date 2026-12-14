#!/usr/bin/env bash
# Probe the single worker model through the configured Anthropic-compatible provider.
# Sends ANTHROPIC_AUTH_TOKEN as a Bearer token (this workspace's mode), falling back to
# ANTHROPIC_API_KEY as x-api-key. Never prints the credential.

set -uo pipefail

read_setting() {
  python3 - "$1" <<'PY' 2>/dev/null
import json, os, sys
key = sys.argv[1]
try:
    d = json.load(open(os.path.expanduser('~/.claude/settings.json')))
    print(d.get('env', {}).get(key, ''))
except Exception:
    print('')
PY
}

BASE="${ANTHROPIC_BASE_URL:-$(read_setting ANTHROPIC_BASE_URL)}"
TOKEN="${ANTHROPIC_AUTH_TOKEN:-$(read_setting ANTHROPIC_AUTH_TOKEN)}"
APIKEY="${ANTHROPIC_API_KEY:-$(read_setting ANTHROPIC_API_KEY)}"

if [ -z "$BASE" ]; then
  echo "error: ANTHROPIC_BASE_URL is not set" >&2
  exit 2
fi
if [ -z "$TOKEN" ] && [ -z "$APIKEY" ]; then
  echo "error: no ANTHROPIC_AUTH_TOKEN or ANTHROPIC_API_KEY found" >&2
  exit 2
fi

SESSION="${OPENCODE_SESSION_ID:-$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || echo 00000000-0000-4000-8000-000000000000)}"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

MODEL=deepseek-v4.1-flash
printf '%-24s %-6s %s\n' "MODEL" "HTTP" "RESULT"

if [ -n "$TOKEN" ]; then
  auth=(-H "Authorization: Bearer $TOKEN")
else
  auth=(-H "x-api-key: $APIKEY")
fi

code=$(curl -sS --max-time 45 -o "$TMP" -w '%{http_code}' \
  "$BASE/v1/messages" \
  "${auth[@]}" \
  -H "anthropic-version: 2023-06-01" \
  -H "content-type: application/json" \
  -H "x-opencode-session: $SESSION" \
  -d "{\"model\":\"$MODEL\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}" \
  2>/dev/null)

if [ "$code" = "200" ]; then
  printf '%-24s %-6s %s\n' "$MODEL" "$code" "OK"
else
  msg=$(python3 - "$TMP" <<'PY' 2>/dev/null
import json, sys
try:
  d = json.load(open(sys.argv[1]))
  print(d.get('error', {}).get('message', 'unknown error'))
except Exception:
  print('unreadable response')
PY
)
  printf '%-24s %-6s %s\n' "$MODEL" "$code" "$msg"
  exit 1
fi
