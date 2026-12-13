"""Who is talking to whom: source identity and zone, destination service and zone, TLS mode.

Phase 6 builds the registry from the addressing data plus the lab values of PROJECT_SPEC.md 3.12.
Phase 8 builds the same Registry from policy/policy.yaml instead.
"""

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network

from agw.addressing import Lab

# PROJECT_SPEC.md 3.12 zones: longest prefix wins, 0.0.0.0/0 is the internet.
LAB_ZONES: dict[str, tuple[str, ...]] = {
    "corp-tools": ("10.20.0.0/16",),
    "corp-agents": ("10.10.0.0/16",),
    "internet": ("203.0.113.0/24", "0.0.0.0/0"),
}
LAB_AGENTS = ("agent1",)  # registered agents (policy `agents`)
LAB_PASSTHROUGH = {"api.anthropic.com": ("agent1",)}  # policy `tls.passthrough`: sni -> sources
LAB_LOCAL_AGENTS = ("agent1",)  # served with their real certificate (`certs` option)
# Lab DNS name -> service id (policy mcp_servers, a2a_peers, local_agents).
LAB_SERVICES = {
    "tickets.corp.internal": "tickets",
    "kb.corp.internal": "kb",
    "weather.mcp.example": "weather",
    "fieldops.partner.example": "fieldops",
    "agent1.corp.internal": "agent1",
}
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Peer:
    identity: str
    zone: str
    registered: bool


@dataclass(frozen=True)
class Registry:
    zones: tuple[tuple[IPv4Network, str], ...]  # most specific first
    nodes_by_ip: Mapping[IPv4Address, str]
    services_by_host: Mapping[str, str]
    host_by_node: Mapping[str, str]
    agents: frozenset[str]
    passthrough: Mapping[str, frozenset[str]]
    local_agent_hosts: frozenset[str] = field(default_factory=frozenset)

    def zone(self, ip: str | None) -> str:
        addr = _ip(ip)
        if addr is None:
            return UNKNOWN
        return next((z for net, z in self.zones if addr in net), UNKNOWN)

    def source(self, ip: str | None) -> Peer:
        """Policy id when the node is a known service or peer (partner-agent is fieldops),
        else the node name, else the bare address."""
        addr = _ip(ip)
        node = self.nodes_by_ip.get(addr) if addr is not None else None
        if node is None:
            return Peer(str(addr) if addr is not None else UNKNOWN, self.zone(ip), False)
        identity = self.services_by_host.get(self.host_by_node.get(node, ""), node)
        return Peer(identity, self.zone(ip), identity in self.agents)

    def service(self, host: str | None, ip: str | None = None) -> str:
        """By name first (SNI or Host); by address for a known node without a name match."""
        if host and (svc := self.services_by_host.get(host.lower().rstrip("."))):
            return svc
        addr = _ip(ip)
        node = self.nodes_by_ip.get(addr) if addr is not None else None
        if node and (svc := self.services_by_host.get(self.host_by_node.get(node, ""))):
            return svc
        return UNKNOWN

    def may_passthrough(self, sni: str | None, source_identity: str) -> bool:
        return bool(sni) and source_identity in self.passthrough.get(sni.lower(), frozenset())

    def tls_mode(self, sni: str | None) -> str:
        return "inbound" if sni and sni.lower() in self.local_agent_hosts else "decrypt"


def _ip(value: str | None) -> IPv4Address | None:
    try:
        addr = ipaddress.ip_address(value or "")
    except ValueError:
        return None
    # transparent mode may report IPv4-mapped IPv6 peers
    if addr.version == 6:
        return addr.ipv4_mapped  # type: ignore[union-attr]
    return addr  # type: ignore[return-value]


def zone_table(zones: Mapping[str, Iterable[str]]) -> tuple[tuple[IPv4Network, str], ...]:
    pairs = [(IPv4Network(c), z) for z, cidrs in zones.items() for c in cidrs]
    return tuple(sorted(pairs, key=lambda p: -p[0].prefixlen))


def lab_registry(lab: Lab) -> Registry:
    nodes = {n.address.ip: n.name for n in lab.nodes}
    hosts = {n.name: n.dns for n in lab.nodes if n.dns}
    return Registry(
        zones=zone_table(LAB_ZONES),
        nodes_by_ip=nodes,
        services_by_host=dict(LAB_SERVICES),
        host_by_node=hosts,
        agents=frozenset(LAB_AGENTS),
        passthrough={k: frozenset(v) for k, v in LAB_PASSTHROUGH.items()},
        local_agent_hosts=frozenset(hosts[a] for a in LAB_LOCAL_AGENTS if a in hosts),
    )
