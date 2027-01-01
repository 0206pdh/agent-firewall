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

root=${CLAUDE_PLUGIN_ROOT:-${0%/*}/..}
info="$HOME/.agent-firewall/daemon.json"
AGENT_FIREWALL_SPAWN_DAEMON=1
if [ "${AGENT_FIREWALL_DISABLE_DAEMON:-}" = 1 ]; then
  AGENT_FIREWALL_SPAWN_DAEMON=0
elif [ -f "$info" ] && command -v curl >/dev/null 2>&1; then
  # Match the same config lookup as resolve_config_path() in the Python CLI.
  config=${AGENT_FIREWALL_CONFIG:-}
  if [ -z "$config" ]; then
    config="$HOME/.agent-firewall/config.yaml"
    [ -f "$config" ] || config="$root/src/agent_firewall/defaults/config.yaml"
  fi
  version=
  if [ -r "$root/.claude-plugin/plugin.json" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      case $line in
        *'"version": "'*) version=${line#*: \"}; version=${version%\",}; break ;;
      esac
    done < "$root/.claude-plugin/plugin.json"
  fi
  port=
  token=
  daemon_version=
  daemon_root=
  daemon_config=
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in
      *'"port":'*) port=${line#*: }; port=${port%,} ;;
      *'"token":'*) token=${line#*: \"}; token=${token%\",} ;;
      *'"version":'*) daemon_version=${line#*: \"}; daemon_version=${daemon_version%\",} ;;
      *'"root":'*) daemon_root=${line#*: \"}; daemon_root=${daemon_root%\",} ;;
      *'"config":'*) daemon_config=${line#*: \"}; daemon_config=${daemon_config%\"} ;;
    esac
  done < "$info"
  # -ef compares files even when Git Bash and Python spell a Windows path differently.
  case $port in *[!0-9]*) port= ;; esac
  if [ -n "$port" ] && [ -n "$token" ] &&
     [ -n "$version" ] && [ "$version" = "$daemon_version" ] &&
     [ "$root" -ef "$daemon_root" ] && [ "$config" -ef "$daemon_config" ] &&
     curl -q --noproxy '*' -s -f -m 60 -H "X-Agent-Firewall-Token: $token" --data-binary @- "http://127.0.0.1:$port/hook" <<EOF
$input
EOF
  then
    exit 0
  fi
fi

# Benchmarks require an actual resident-process response.
[ "${AGENT_FIREWALL_REQUIRE_DAEMON:-}" != 1 ] || exit 1
export AGENT_FIREWALL_SPAWN_DAEMON
uv run --quiet --project "$root" agent-firewall hook <<EOF
$input
EOF
