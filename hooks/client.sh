#!/bin/sh
# agent-firewall hook client (D38).
# Fast path: send the hook event to the resident process with curl (no Python start-up).
# Slow path: run the full hook in Python (same decision) and start the resident process for next time.
# Either way the decision comes from the same code, and the Python hook blocks on internal errors.
# Only shell built-ins are used besides curl: starting processes is slow under Git Bash on Windows.

input=
while IFS= read -r line || [ -n "$line" ]; do
  input="$input$line
"
done

info="$HOME/.agent-firewall/daemon.json"
if [ -f "$info" ] && command -v curl >/dev/null 2>&1; then
  port=
  token=
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      *'"port":'*) port=${line#*: }; port=${port%,} ;;
      *'"token":'*) token=${line#*: \"}; token=${token%\",} ;;
    esac
  done < "$info"
  # curl -f prints nothing on failure, so a failed fast path leaves no partial output before the slow path.
  if [ -n "$port" ] && [ -n "$token" ] && curl -s -f -m 60 -H "X-Agent-Firewall-Token: $token" --data-binary @- "http://127.0.0.1:$port/hook" <<EOF
$input
EOF
  then
    exit 0
  fi
fi

root=${CLAUDE_PLUGIN_ROOT:-${0%/*}/..}
AGENT_FIREWALL_SPAWN_DAEMON=1 uv run --quiet --project "$root" agent-firewall hook <<EOF
$input
EOF
