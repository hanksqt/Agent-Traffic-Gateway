"""Who is talking to whom: source identity and zone, destination service and zone, TLS mode.

Built from the policy (registries, zones, egress, passthrough) plus the lab addressing data, which
names unregistered nodes (agent2, collector) and maps every lab DNS name to its address for the
SNI and IP consistency check (AGW-TLS-002).
"""

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import TYPE_CHECKING

from agw.addressing import Lab

if TYPE_CHECKING:
    from agw.gateway.policy.model import Egress, Policy

UNKNOWN = "unknown"
UNREGISTERED = "unregistered"


@dataclass(frozen=True)
class Peer:
    identity: str
    zone: str
    kind: str  # agent, server, peer, unregistered

    @property
    def registered(self) -> bool:
        return self.kind != UNREGISTERED


@dataclass(frozen=True)
class Service:
    id: str  # UNKNOWN when no registry knows the host
    kind: str | None  # mcp, a2a, local, llm


NO_SERVICE = Service(UNKNOWN, None)


def _ip(value: str | None) -> IPv4Address | None:
    try:
        addr = ipaddress.ip_address(value or "")
    except ValueError:
        return None
    # transparent mode may report IPv4-mapped IPv6 peers
    if addr.version == 6:
        return addr.ipv4_mapped  # type: ignore[union-attr]
    return addr  # type: ignore[return-value]


def host_of(value: str | None) -> str | None:
    """Lowercased host without a port or trailing dot."""
    if not value:
        return None
    h = value.strip().lower()
    if h.startswith("["):
        return h.split("]", 1)[0] + "]"
    return h.rsplit(":", 1)[0].rstrip(".") if h.count(":") == 1 else h.rstrip(".")


def zone_table(zones: Mapping[str, Iterable[str]]) -> tuple[tuple[IPv4Network, str], ...]:
    pairs = [(IPv4Network(c), z) for z, cidrs in zones.items() for c in cidrs]
    return tuple(sorted(pairs, key=lambda p: -p[0].prefixlen))


@dataclass(frozen=True)
class Registry:
    zones: tuple[tuple[IPv4Network, str], ...]  # most specific first
    by_ip: Mapping[IPv4Address, tuple[str, str]]  # identity, kind
    by_user: Mapping[str, tuple[str, str]]
    nodes_by_ip: Mapping[IPv4Address, str]
    services: Mapping[str, Service]  # host -> service
    host_ips: Mapping[str, frozenset[IPv4Address]]
    named_ips: Mapping[str, IPv4Address]  # identity or lab node name -> its lab address
    passthrough: Mapping[str, frozenset[str]]
    local_hosts: frozenset[str]
    egress: tuple[Egress, ...]
    agent_zones: frozenset[str] = frozenset()  # where registered agents live

    def zone(self, ip: str | None) -> str:
        addr = _ip(ip)
        if addr is None:
            return UNKNOWN
        return next((z for net, z in self.zones if addr in net), UNKNOWN)

    def source(self, ip: str | None) -> Peer:
        """Policy identity first (partner-agent is fieldops), then the lab node name, then the
        bare address."""
        addr = _ip(ip)
        zone = self.zone(ip)
        if addr is not None and addr in self.by_ip:
            identity, kind = self.by_ip[addr]
            return Peer(identity, zone, kind)
        if addr is not None and addr in self.nodes_by_ip:
            return Peer(self.nodes_by_ip[addr], zone, UNREGISTERED)
        return Peer(str(addr) if addr is not None else UNKNOWN, zone, UNREGISTERED)

    def source_user(self, user: str, ip: str | None) -> Peer:
        """Explicit mode: the proxy username names the source. On the local stack every
        process connects from 127.0.0.1, so the zone comes from the named node's lab address."""
        identity, kind = self.by_user.get(user, (user, UNREGISTERED))
        zone = self.zone(ip)
        addr = _ip(ip)
        if addr is None or addr.is_loopback:
            lab = self.named_ips.get(identity) or self.named_ips.get(user)
            zone = self.zone(str(lab)) if lab is not None else zone
        return Peer(identity, zone, kind)

    def lab_ip(self, host: str | None) -> str | None:
        """The lab address registered for a name, when there is one."""
        ips = self.host_ips.get(host_of(host) or "")
        return str(min(ips)) if ips else None

    def service(self, host: str | None, ip: str | None = None) -> Service:
        h = host_of(host)
        if h and h in self.services:
            return self.services[h]
        if h is None and (addr := _ip(ip)) is not None:
            for name, ips in self.host_ips.items():
                if addr in ips and name in self.services:
                    return self.services[name]
        return NO_SERVICE

    def ip_registered(self, host: str | None, ip: str | None) -> bool | None:
        """True or False when the host is known, None when nothing registers it."""
        h = host_of(host)
        if not h or h not in self.host_ips:
            return None
        addr = _ip(ip)
        return addr is not None and addr in self.host_ips[h]

    def may_passthrough(self, sni: str | None, source_identity: str) -> bool:
        h = host_of(sni)
        return bool(h) and source_identity in self.passthrough.get(h or "", frozenset())

    def is_passthrough_sni(self, sni: str | None) -> bool:
        return (host_of(sni) or "") in self.passthrough

    def tls_mode(self, sni: str | None) -> str:
        return "inbound" if (host_of(sni) or "") in self.local_hosts else "decrypt"

    def egress_allowed(self, src: Peer, service_id: str) -> bool:
        for e in self.egress:
            matches = e.source in (src.identity, src.zone) or (
                # "unregistered" means an unknown agent beside the registered ones (agent2),
                # never an unknown internet host (collector)
                e.source == UNREGISTERED
                and src.kind == UNREGISTERED
                and src.zone in self.agent_zones
            )
            if matches and service_id in e.to:
                return True
        return False


def build(policy: Policy, lab: Lab | None = None) -> Registry:
    by_ip: dict[IPv4Address, tuple[str, str]] = {}
    by_user: dict[str, tuple[str, str]] = {}
    host_ips: dict[str, set[IPv4Address]] = {}
    services: dict[str, Service] = {}

    def add(identity: str, kind: str, ips: Iterable[str], user: str | None) -> None:
        for ip in ips:
            by_ip.setdefault(IPv4Address(ip), (identity, kind))  # first registry wins
        if user:
            by_user.setdefault(user, (identity, kind))

    for a in policy.agents.values():
        add(a.id, "agent", [a.ip], a.proxy_user)
    for s in policy.mcp_servers.values():
        add(s.id, "server", s.ips, s.proxy_user)
        services[s.host] = Service(s.id, "mcp")
        host_ips.setdefault(s.host, set()).update(map(IPv4Address, s.ips))
    for p in policy.a2a_peers.values():
        add(p.id, "peer", p.ips, p.proxy_user)
        services[p.host] = Service(p.id, "a2a")
        host_ips.setdefault(p.host, set()).update(map(IPv4Address, p.ips))
    for la in policy.local_agents.values():
        add(la.id, "agent", la.ips, None)
        services[la.host] = Service(la.id, "local")
        host_ips.setdefault(la.host, set()).update(map(IPv4Address, la.ips))
    for host in policy.llm_hosts():
        services.setdefault(host, Service(host, "llm"))
    nodes: dict[IPv4Address, str] = {}
    if lab is not None:
        for n in lab.nodes:
            nodes[n.address.ip] = n.name
            if n.dns:
                host_ips.setdefault(n.dns, set()).add(n.address.ip)
    zones = zone_table({z.name: z.cidrs for z in policy.zones.values()})
    named: dict[str, IPv4Address] = {}
    for ip, (identity, _) in by_ip.items():
        named.setdefault(identity, ip)
    for ip, name in nodes.items():
        named.setdefault(name, ip)
    return Registry(
        zones=zones,
        by_ip=by_ip,
        by_user=by_user,
        nodes_by_ip=nodes,
        services=services,
        host_ips={h: frozenset(v) for h, v in host_ips.items()},
        named_ips=named,
        passthrough=dict(policy.passthrough),
        local_hosts=frozenset(la.host for la in policy.local_agents.values()),
        egress=policy.egress,
        # longest match per agent: the internet zone also holds 0.0.0.0/0
        agent_zones=frozenset(
            next((z for net, z in zones if IPv4Address(a.ip) in net), UNKNOWN)
            for a in policy.agents.values()
        ),
    )
