#!/usr/bin/env bash
# agw gateway start (PROJECT_SPEC.md Phase 3 task 5, Phase 6 task 1). Sysctls come from the
# topology, never here.
set -euo pipefail
log() { echo "[agw] $*"; }

mkdir -p /run/agw /var/lib/agw/state /var/log/agw

# mitmproxy writes mitmproxy-dhparam.pem into its confdir on first start: it must be writable.
install -d -m 0700 /var/lib/agw/mitmproxy
install -m 0600 /etc/agw/pki/mitmproxy-ca.pem /var/lib/agw/mitmproxy/mitmproxy-ca.pem

# Containerlab adds eth1..eth8 after the container starts; net apply waits for them.
agwctl net apply --wait 60
# The mode survives lab-down/lab-up (run/state/gateway); a fresh lab starts in the policy's
# mode_default, and in bypass if the policy cannot be read.
if [ ! -s /var/lib/agw/state/mode ]; then
  agwctl policy show --key mode_default > /var/lib/agw/state/mode 2>/dev/null \
    || echo bypass > /var/lib/agw/state/mode
fi
mode=$(cat /var/lib/agw/state/mode)
agwctl policy validate || log "policy invalid: mitmdump will not become ready"
agwctl nft apply --mode "$mode"

# dnsmasq binds the lab addresses at start (bind-interfaces), so it starts after net apply.
agwctl render dns
dnsmasq --conf-file=/etc/agw/dnsmasq.conf
log "dnsmasq started, starting mitmdump, mode=$mode"

# The addon touches /run/agw/ready once mitmdump runs. Options: PROJECT_SPEC.md 3.9, exactly.
# Never add stream_large_bodies: streamed bodies skip the response hook and so skip policy.
exec mitmdump \
  --mode transparent@8080 \
  --set confdir=/var/lib/agw/mitmproxy \
  --set connection_strategy=lazy \
  --set upstream_cert=false \
  --set block_global=false \
  --set http3=false \
  --set ssl_verify_upstream_trusted_ca=/etc/agw/pki/root.crt \
  --set certs=agent1.corp.internal=/etc/agw/pki/agent1-inbound.pem \
  --set body_size_limit=8m \
  --set termlog_verbosity=warn \
  --set flow_detail=0 \
  -s /opt/agw/addon_entry.py
