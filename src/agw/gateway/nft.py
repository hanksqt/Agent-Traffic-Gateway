"""Render and apply table inet agw (PROJECT_SPEC.md Section 3.8) for a mode.

The file declares, deletes and redefines the table in one transaction, so `nft -f` swaps the whole
ruleset atomically and never touches any other table (Docker's DNS NAT rules live in this netns).
"""

import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

from agw.addressing import Lab

MODES = ("bypass", "monitor", "enforce")
TABLE = "inet agw"
PROXY_PORT = 8080
# Until the policy (Phase 8) lists local_agents with inbound certificates, agent1 is the only
# A2A server reachable from the internet zone.
DEFAULT_A2A_INBOUND = ("agent1",)


@dataclass(frozen=True)
class Ollama:
    host: IPv4Address
    port: int
    sources: tuple[IPv4Address, ...]


def _set(name: str, kind: str, elements: Iterable[str]) -> str:
    quoted = ", ".join(f'"{e}"' if kind == "ifname" else e for e in elements)
    return f"\tset {name} {{\n\t\ttype {kind}\n\t\telements = {{ {quoted} }}\n\t}}\n"


def render(
    lab: Lab,
    mode: str,
    a2a_inbound: Iterable[str] = DEFAULT_A2A_INBOUND,
    ollama: Ollama | None = None,
) -> str:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}, want one of {', '.join(MODES)}")
    zone_ifs = {
        z: [n.gateway_if for n in lab.nodes if n.zone == z]
        for z in ("corp-agents", "corp-tools", "internet")
    }
    agw_self = [str(n.gateway.ip) for n in lab.nodes] + [str(lab.gateway_mgmt_address.ip)]
    inbound = [str(lab.node(name).address.ip) for name in a2a_inbound]
    redirect = mode != "bypass"

    out = [
        f"# table {TABLE}, mode={mode}. Rendered by agwctl from addressing.yaml. Do not edit.\n",
        f"table {TABLE}\n",
        f"delete table {TABLE}\n",
        f"table {TABLE} {{\n",
        f'\tcomment "agw mode={mode}"\n\n',
        _set("lab_ifs", "ifname", [n.gateway_if for n in lab.nodes]),
        _set("agents_ifs", "ifname", zone_ifs["corp-agents"]),
        _set("tools_ifs", "ifname", zone_ifs["corp-tools"]),
        _set("inet_ifs", "ifname", zone_ifs["internet"]),
        _set("agw_self", "ipv4_addr", agw_self),
        _set("a2a_inbound", "ipv4_addr", inbound),
        "\n",
    ]
    for c in ("redir_agents", "redir_tools", "redir_inbound", "drop_input", "drop_forward"):
        out.append(f"\tcounter {c} {{\n\t}}\n")

    pre = []
    if redirect:
        pre = [
            f'iifname @agents_ifs tcp dport 443 ip daddr != @agw_self counter name "redir_agents" '
            f"redirect to :{PROXY_PORT}",
            f'iifname @tools_ifs tcp dport 443 ip daddr != @agw_self counter name "redir_tools" '
            f"redirect to :{PROXY_PORT}",
            f'iifname @inet_ifs tcp dport 443 ip daddr @a2a_inbound counter name "redir_inbound" '
            f"redirect to :{PROXY_PORT}",
        ]
    inp = [
        'iif "lo" accept',
        "ct state established,related accept",
        "ct state invalid drop",
        "iifname @lab_ifs meta l4proto { tcp, udp } th dport 53 accept",
    ]
    if redirect:
        # Only redirected connections reach the proxy; a direct connection to :8080 is dropped.
        inp.append(f"iifname @lab_ifs tcp dport {PROXY_PORT} ct status dnat accept")
    inp += ["iifname @lab_ifs icmp type echo-request accept", 'counter name "drop_input" drop']
    fwd = ["ct state established,related accept", "ct state invalid drop"]
    if not redirect:
        fwd += [
            "iifname @agents_ifs tcp dport 443 accept",
            "iifname @tools_ifs tcp dport 443 accept",
            "iifname @inet_ifs ip daddr @a2a_inbound tcp dport 443 accept",
        ]
    if ollama:
        sources = ", ".join(str(s) for s in ollama.sources)
        fwd.append(
            f"ip saddr {{ {sources} }} ip daddr {ollama.host} tcp dport {ollama.port} accept"
        )
    fwd.append('counter name "drop_forward" drop')
    post = [f'oifname "{lab.gateway_mgmt_if}" masquerade']

    for name, hook, prio, policy, rules in (
        ("pre_nat", "nat prerouting", "dstnat", "accept", pre),
        ("input", "filter input", "filter", "drop", inp),
        ("forward", "filter forward", "filter", "drop", fwd),
        ("post_nat", "nat postrouting", "srcnat", "accept", post),
    ):
        kind, hook_name = hook.split()
        out.append(f"\n\tchain {name} {{\n")
        out.append(f"\t\ttype {kind} hook {hook_name} priority {prio}; policy {policy};\n")
        out.extend(f"\t\t{r}\n" for r in rules)
        out.append("\t}\n")
    out.append("}\n")
    return "".join(out)


def apply(text: str) -> None:
    """Load a rendered ruleset with nft -f (needs CAP_NET_ADMIN in the gateway's netns)."""
    exe = shutil.which("nft")
    if exe is None:
        raise RuntimeError("nft not found on PATH")
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(text)
        path = Path(f.name)
    try:
        proc = subprocess.run([exe, "-f", str(path)], capture_output=True, text=True, check=False)  # noqa: S603
    finally:
        path.unlink(missing_ok=True)
    if proc.returncode != 0:
        raise RuntimeError(f"nft -f failed: {proc.stderr.strip()}")


def active_mode() -> str | None:
    """The mode recorded in the loaded table's comment, or None when the table is absent."""
    exe = shutil.which("nft")
    if exe is None:
        return None
    proc = subprocess.run(  # noqa: S603
        [exe, "list", "table", "inet", "agw"], capture_output=True, text=True, check=False
    )
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith('comment "agw mode='):
            return line.removeprefix('comment "agw mode=').rstrip('"')
    return None
