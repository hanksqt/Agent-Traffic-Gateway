#!/usr/bin/env bash
# Phase 0 preflight: can this WSL2 host run the agw lab? One PASS/WARN/FAIL/INFO line per item.
# Exits non-zero if any item FAILs. Read-only except a throwaway nft table that it removes.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

fails=0
report() { # level item detail
  printf '%-4s  %-14s %s\n' "$1" "$2" "$3"
  if [[ $1 == FAIL ]]; then fails=$((fails + 1)); fi
  return 0
}

# --- Kernel: any 6.x passes (WSL ships 6.6 and newer 6.x lines; nft redirect/ct exist in all).
k=$(uname -r)
if [[ $k == 6.* ]]; then report PASS kernel "$k"; else report WARN kernel "$k (expected 6.x)"; fi

# --- systemd as PID 1
p1=$(ps -p 1 -o comm= | tr -d ' ')
if [[ $p1 == systemd ]]; then report PASS systemd "PID 1 is systemd"
else report FAIL systemd "PID 1 is '$p1'; set [boot] systemd=true in /etc/wsl.conf, wsl --shutdown"; fi

# --- Docker: native engine, server answers
if os=$(docker info --format '{{.OperatingSystem}}' 2>/dev/null) && [[ -n $os ]]; then
  if [[ $os == *"Docker Desktop"* ]]; then report FAIL docker "server is Docker Desktop; use native Docker Engine"
  else report PASS docker "$os, server $(docker info --format '{{.ServerVersion}}')"; fi
else
  report FAIL docker "server did not answer (engine running? user in docker group?)"
fi

# --- Containerlab v0.83.0
if clv=$(containerlab version 2>/dev/null | awk '$1 == "version:" {print $2}') && [[ $clv == 0.83.0 ]]; then
  report PASS containerlab "v$clv"
else
  report FAIL containerlab "want 0.83.0, got '${clv:-not installed}'"
fi

# --- Kernel modules (loaded, or built in)
builtin="/lib/modules/$k/modules.builtin"
missing=()
for m in nft_redir nft_ct; do
  if lsmod | awk '{print $1}' | grep -qx "$m"; then continue; fi
  if [[ -r $builtin ]] && grep -q "/$m.ko" "$builtin"; then continue; fi
  missing+=("$m")
done
if ((${#missing[@]} == 0)); then report PASS modules "nft_redir nft_ct"
else report FAIL modules "missing ${missing[*]}: sudo modprobe -a nft_redir nft_ct"; fi

# --- nft redirect smoke test in a throwaway table.
# As root: on the host, as the spec says. Otherwise: inside a fresh user+net namespace, which runs
# the same kernel code without root and cannot touch the host ruleset.
nft_test='nft add table inet agw_preflight &&
  nft "add chain inet agw_preflight pre { type nat hook prerouting priority dstnat; }" &&
  nft add rule inet agw_preflight pre tcp dport 9443 ct state new redirect to :9080 &&
  nft delete table inet agw_preflight &&
  ! nft list table inet agw_preflight >/dev/null 2>&1'
if ((EUID == 0)); then
  if sh -c "$nft_test" 2>/dev/null; then report PASS nft-redirect "host table added, rule loaded, table gone"
  else
    nft delete table inet agw_preflight 2>/dev/null || true
    report FAIL nft-redirect "redirect rule rejected on host"
  fi
elif unshare -rn true 2>/dev/null; then
  if unshare -rn sh -c "$nft_test" 2>/dev/null; then
    report PASS nft-redirect "rule loaded in throwaway user+net namespace, table gone"
  else report FAIL nft-redirect "redirect rule rejected (kernel modules?)"; fi
else
  report FAIL nft-redirect "no root and no user namespaces: run sudo bash scripts/preflight.sh"
fi

# --- Subnet overlap with the lab ranges
ip2int() { local IFS=.; read -r a b c d <<<"$1"; echo $(((a << 24) | (b << 16) | (c << 8) | d)); }
overlaps() { # cidr cidr
  local n1=${1%/*} p1=${1#*/} n2=${2%/*} p2=${2#*/}
  [[ $1 == */* ]] || p1=32
  [[ $2 == */* ]] || p2=32
  local p=$((p1 < p2 ? p1 : p2))
  local mask=$(((0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF))
  (($(($(ip2int "$n1") & mask)) == $(($(ip2int "$n2") & mask))))
}
lab_ranges=(172.20.99.0/24 10.10.0.0/16 10.20.0.0/16 203.0.113.0/24)
# The lab's own mgmt network (agw-mgmt) exists while the lab is up: it is not a clash.
lab_net=$(docker network ls -q --filter name='^agw-mgmt$' 2>/dev/null)
lab_bridge=${lab_net:+br-${lab_net:0:12}}
mapfile -t host_nets < <(
  ip -4 route | awk -v br="${lab_bridge:-none}" '$1 != "default" && $3 != br {print $1}'
  docker network ls -q 2>/dev/null | grep -vx "${lab_net:-none}" | xargs -r docker network inspect \
    --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | tr ' ' '\n'
)
clash=()
for h in "${host_nets[@]}"; do
  [[ $h =~ ^[0-9]+(\.[0-9]+){3}(/[0-9]+)?$ ]] || continue # skip blanks and IPv6
  for l in "${lab_ranges[@]}"; do
    if overlaps "$h" "$l"; then clash+=("$h~$l"); fi
  done
done
if ((${#clash[@]} == 0)); then report PASS subnets "no overlap with ${lab_ranges[*]}"
else report FAIL subnets "overlap: ${clash[*]} (change lab/addressing.yaml)"; fi

# --- Resources
mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
mem_gib=$(awk -v k="$mem_kb" 'BEGIN {printf "%.1f", k / 1048576}')
if ((mem_kb >= 7864320)); then report PASS ram "$mem_gib GiB"
else report FAIL ram "$mem_gib GiB < 7.5 GiB: raise memory= in %UserProfile%\\.wslconfig"; fi
cpus=$(nproc)
if ((cpus >= 4)); then report PASS cpus "$cpus"; else report WARN cpus "$cpus < 4"; fi
free_kb=$(df -Pk "$HOME" | awk 'NR == 2 {print $4}')
free_gb=$((free_kb / 1000000))
if ((free_kb >= 15000000)); then report PASS disk "$free_gb GB free in $HOME"
else report FAIL disk "$free_gb GB free < 15 GB"; fi

# --- uv 0.13.15 and Python 3.14
uvv=$(uv --version 2>/dev/null | awk '{print $2}' || true)
if [[ $uvv == 0.13.15 ]] && py=$(uv python find 3.14 2>/dev/null); then
  report PASS uv-python "uv $uvv, $("$py" -V 2>&1)"
else
  report FAIL uv-python "want uv 0.13.15 (got '${uvv:-none}') and uv python find 3.14"
fi

# --- Git hygiene: local-only files are ignored
if git check-ignore -q CLAUDE.md && git check-ignore -q .secrets/anthropic_api_key; then
  report PASS git-hygiene "CLAUDE.md and .secrets/anthropic_api_key ignored"
else
  report FAIL git-hygiene "CLAUDE.md or .secrets/anthropic_api_key not ignored"
fi

# --- Secret file: present, private. Contents are never read or printed.
sf=.secrets/anthropic_api_key
if [[ ! -e $sf ]]; then report WARN secret-file "$sf missing (Phase 0 task 11)"
else
  mode=$(stat -c %a "$sf")
  if (((8#$mode & 8#077) != 0)); then report FAIL secret-file "mode $mode: chmod 600 $sf"
  elif [[ ! -s $sf ]]; then report WARN secret-file "mode $mode but empty (Phase 0 task 11)"
  else report PASS secret-file "mode $mode, non-empty"; fi
fi

# --- DNS (a Windows VPN can break it inside WSL)
if getent hosts api.anthropic.com >/dev/null; then report PASS dns "api.anthropic.com resolves"
else report WARN dns "api.anthropic.com does not resolve (VPN?)"; fi

# --- Ollama (optional)
if ov=$(curl -s -m 3 localhost:11434/api/version 2>/dev/null) && [[ -n $ov ]]; then
  report INFO ollama "$ov"
else
  report INFO ollama "not running (optional)"
fi

echo
if ((fails > 0)); then echo "preflight: $fails FAIL"; exit 1; fi
echo "preflight: OK"
