#!/usr/bin/env bash
# agw gateway start (PROJECT_SPEC.md Phase 3 task 5). Sysctls come from the topology, never here.
set -euo pipefail
log() { echo "[agw] $*"; }

mkdir -p /run/agw /var/lib/agw/state /var/log/agw

# Containerlab adds eth1..eth8 after the container starts; net apply waits for them.
agwctl net apply --wait 60
mode=$(cat /var/lib/agw/state/mode 2>/dev/null || echo bypass)
agwctl nft apply --mode "$mode"

# dnsmasq binds the lab addresses at start (bind-interfaces), so it starts after net apply.
agwctl render dns
dnsmasq --conf-file=/etc/agw/dnsmasq.conf
log "dnsmasq started"

touch /run/agw/ready
log "ready, mode=$mode"

# Bash as PID 1 with a trap, so docker stop (and containerlab destroy) ends the node at once.
trap 'exit 0' TERM INT
sleep infinity &
wait $!
