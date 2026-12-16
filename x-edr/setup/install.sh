#!/usr/bin/env bash
# install.sh — deploy x-agent on a Linux host
# Run as root after `make build`
set -euo pipefail

BIN=bin/x-agent
RESCUE=scripts/x-agent-rescue.sh
UNIT=setup/x-agent.service
ENV_EXAMPLE=setup/agent.env.example

if [[ $EUID -ne 0 ]]; then
    echo "Run as root" >&2
    exit 1
fi

# Binary
install -m 0755 "$BIN" /usr/local/bin/x-agent
install -m 0755 "$RESCUE" /usr/local/bin/x-agent-rescue

# Dirs
mkdir -p /var/lib/x-edr/quarantine /etc/x-edr /var/log
chmod 700 /var/lib/x-edr /var/lib/x-edr/quarantine /etc/x-edr

# Reference hash
sha256sum /usr/local/bin/x-agent | awk '{print $1}' > /var/lib/x-edr/agent_exe.sha256
chmod 600 /var/lib/x-edr/agent_exe.sha256

# Config
if [[ ! -f /etc/x-edr/agent.env ]]; then
    install -m 0600 "$ENV_EXAMPLE" /etc/x-edr/agent.env
    echo "Edit /etc/x-edr/agent.env before starting the service"
fi

# Systemd unit
install -m 0644 "$UNIT" /etc/systemd/system/x-agent.service
systemctl daemon-reload
systemctl enable x-agent.service

echo "Done. Start with: systemctl start x-agent"
