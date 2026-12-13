#!/usr/bin/env bash
# Lab node start (PROJECT_SPEC.md Phase 3 task 4). Sysctls come from the topology, never here.
set -euo pipefail
log() { echo "[${AGW_ROLE:-node}] $*"; }
: "${AGW_ROLE:?AGW_ROLE is required}" "${AGW_ADDR:?AGW_ADDR is required}" "${AGW_GW:?AGW_GW is required}"

# network-mode none: eth1 appears only after containerlab wires the link.
for _ in $(seq 1 120); do
  ip link show eth1 >/dev/null 2>&1 && break
  sleep 0.5
done
ip link show eth1 >/dev/null 2>&1 || { log "eth1 never appeared"; exit 1; }

ip addr replace "$AGW_ADDR" dev eth1
ip link set eth1 up
ip route replace default via "$AGW_GW"

# /etc/resolv.conf is a bind mount: truncate and write in place (mv and sed -i fail).
printf 'nameserver %s\n' "$AGW_GW" > /etc/resolv.conf

cp /etc/agw/tls/root.crt /usr/local/share/ca-certificates/agw-lab-root.crt
update-ca-certificates >/dev/null
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

mkdir -p /run/agw
touch /run/agw/ready
log "ready: $AGW_ADDR via $AGW_GW"

case "$AGW_ROLE" in
  mcp-tickets) cmd=(agw-svc serve tickets) ;;
  mcp-kb) cmd=(agw-svc serve kb) ;;
  mcp-weather) cmd=(agw-svc serve weather) ;;
  shadow-mcp) cmd=(agw-svc serve shadow) ;;
  collector) cmd=(agw-svc serve collector) ;;
  partner-agent) cmd=(agw-svc serve partner) ;;
  agent1) cmd=(agw-agent serve) ;;
  *) cmd=(sleep infinity) ;;  # agent2: actor only, driven by docker exec
esac

# Run the role as a child and forward TERM: as PID 1, a process without its own handler
# would ignore docker stop for 10 s.
"${cmd[@]}" &
child=$!
trap 'kill -TERM "$child" 2>/dev/null' TERM INT
wait "$child"
