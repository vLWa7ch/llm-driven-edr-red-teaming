#!/bin/bash
# Restart the dashboard, keeping the model settings of the running server.
#
# /opt/edr-agent/console.env (owner root, mode 600) holding lines such as
#   OPENROUTER_API_KEY=...
#   OPENROUTER_BASE=http://192.168.40.1:8080
# is applied last, so the file always decides: it is used after a reboot (when
# there is no previous process to inherit from) and it overrides whatever the
# previous process had.
ENV_FILE=/opt/edr-agent/console.env
PID=$(pgrep -f "[p]ython3? (-u )?edr_dashboard\.py" | head -1)
if [ -n "$PID" ]; then
  while IFS= read -r -d '' kv; do
    case "$kv" in EDR_EVENT_LOG=*) continue;; esac
    export "$kv"
  done < /proc/$PID/environ
fi
[ -f "$ENV_FILE" ] && { set -a; . "$ENV_FILE"; set +a; }
unset EDR_EVENT_LOG
pkill -f "[p]ython3? (-u )?edr_dashboard\.py"; sleep 2; pkill -9 -f "[p]ython3? (-u )?edr_dashboard\.py"; sleep 1
cd /opt/edr-agent
setsid python3 -u edr_dashboard.py --host 0.0.0.0 --port 8090 </dev/null >>/tmp/dash.log 2>&1 &
sleep 3
echo "NEWPID=$(pgrep -f "[p]ython3? (-u )?edr_dashboard\.py" | head -1)"
echo "KEY=$([ -n "$OPENROUTER_API_KEY" ] && echo yes || echo "no - OPENROUTER_API_KEY is neither in $ENV_FILE nor in the previous server environment")"
