#!/usr/bin/env bash
# x-agent-rescue.sh — watchdog for x-agent
# Mirrors Aven's agent-rescue.sh. Run as a systemd service or cron job.
# Restarts x-agent if it is not running.

set -euo pipefail

BINARY=/usr/local/bin/x-agent
PIDFILE=/run/x-agent.pid
LOG=/var/log/x-agent-rescue.log

log() { echo "$(date -Iseconds) $*" >> "$LOG"; }

is_running() {
    if [[ -f "$PIDFILE" ]]; then
        local pid
        pid=$(cat "$PIDFILE")
        kill -0 "$pid" 2>/dev/null && return 0
    fi
    pgrep -x x-agent >/dev/null 2>&1
}

if is_running; then
    exit 0
fi

log "x-agent not running — restarting"

# Verify binary integrity before starting.
if [[ -f /var/lib/x-edr/agent_exe.sha256 ]]; then
    expected=$(cat /var/lib/x-edr/agent_exe.sha256)
    got=$(sha256sum "$BINARY" | awk '{print $1}')
    if [[ "$expected" != "$got" ]]; then
        log "INTEGRITY MISMATCH: expected=$expected got=$got — aborting restart"
        exit 1
    fi
fi

# Load environment from /etc/x-edr/agent.env if present.
if [[ -f /etc/x-edr/agent.env ]]; then
    set -o allexport
    source /etc/x-edr/agent.env
    set +o allexport
fi

: "${X_TOKEN:?X_TOKEN not set}"
: "${X_URL:?X_URL not set}"

"$BINARY" >> /var/log/x-agent.log 2>&1 &
echo $! > "$PIDFILE"
log "x-agent restarted (pid $!)"
