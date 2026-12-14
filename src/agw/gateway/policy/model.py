"""The validated policy as typed, immutable objects (PROJECT_SPEC.md 3.12).

`build` runs after the JSON Schema check and adds what a schema cannot say: every name a section
refers to (a zone, a server, a peer, an agent) must exist.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agw.gateway.dlp.detectors import DlpConfig

ACTIONS = ("allow", "alert", "remove", "quarantine", "redact", "withhold", "block")
SEVERITIES = ("low", "medium", "high", "critical")
UNREGISTERED = "unregistered"

# id -> (name, severity, enforce action) from Section 3.11, used when policy.yaml omits a rule.
RULES: dict[str, tuple[str, str, str | dict[str, str]]] = {
    "AGW-EGR-001": ("Egress not allowed", "medium", "block"),
    "AGW-MCP-001": ("Unknown MCP server", "high", "block"),
    "AGW-MCP-002": ("Tool not allowed", "medium", "block"),
    "AGW-MCP-003": ("Tool definition changed", "high", "quarantine"),
    "AGW-MCP-004": ("Poisoned tool metadata", "high", "quarantine"),
    "AGW-MCP-005": ("Header and body mismatch", "medium", "block"),
    "AGW-MCP-006": (
        "Legacy or unversioned MCP",
        "low",
        {"to_lower_trust": "block", "otherwise": "alert"},
    ),
    "AGW-A2A-001": ("Unknown A2A peer", "high", "block"),
    "AGW-A2A-002": ("Agent Card changed", "high", "block"),
    "AGW-A2A-003": ("Injection markers in an A2A message", "medium", "block"),
    "AGW-A2A-004": ("Unsupported A2A binding or version", "low", "block"),
    "AGW-DLP-001": ("Secret in outbound data", "high", "block"),
    "AGW-DLP-002": ("Tainted data egress", "critical", "redact"),
    "AGW-FLOW-001": ("Confidential data in an externally started task", "critical", "withhold"),
    "AGW-TLS-001": ("Client rejected inspection", "medium", "block"),
    "AGW-TLS-002": ("SNI, Host or IP mismatch", "medium", "block"),
    "AGW-SYS-001": ("Parse failure or limit hit", "medium", "alert"),
    "AGW-DSC-001": ("Unregistered agent", "low", "alert"),
}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class ActionSpec:
    to_lower_trust: str
    otherwise: str

    def pick(self, lower: bool) -> str:
        return self.to_lower_trust if lower else self.otherwise

    @staticmethod
    def parse(value: Any) -> ActionSpec:
        if isinstance(value, str):
            return ActionSpec(value, value)
        return ActionSpec(value["to_lower_trust"], value["otherwise"])


@dataclass(frozen=True)
class Zone:
    name: str
    trust: int
    cidrs: tuple[str, ...]


@dataclass(frozen=True)
class Agent:
    id: str
    ip: str
    proxy_user: str | None
    llm: frozenset[str]
    tools: Mapping[str, frozenset[str]]
    a2a_out: frozenset[str]


@dataclass(frozen=True)
class Unregistered:
    tools: Mapping[str, frozenset[str]]
    action: str


@dataclass(frozen=True)
class McpServer:
    id: str
    host: str
    ips: tuple[str, ...]
    port: int
    path: str
    zone: str
    proxy_user: str | None


@dataclass(frozen=True)
class A2aPeer:
    id: str
    host: str
    ips: tuple[str, ...]
    proxy_user: str | None
    zone: str
    inbound_to: frozenset[str]
    outbound_from: frozenset[str]


@dataclass(frozen=True)
class LocalAgent:
    id: str
    host: str
    ips: tuple[str, ...]
    inbound_cert: str | None


@dataclass(frozen=True)
class Egress:
    source: str  # an identity, a zone or "unregistered"
    to: frozenset[str]


@dataclass(frozen=True)
class RuleConfig:
    id: str
    name: str
    enabled: bool
    severity: str
    enforce: ActionSpec
    monitor: ActionSpec | None


@dataclass(frozen=True)
class Ollama:
    enabled: bool
    host: str | None
    port: int | None
    sources: frozenset[str]


@dataclass(frozen=True)
class Policy:
    raw: Mapping[str, Any]
    mode_default: str
    identity_mode: str
    zones: Mapping[str, Zone]
    agents: Mapping[str, Agent]
    unregistered: Unregistered
    mcp_servers: Mapping[str, McpServer]
    a2a_peers: Mapping[str, A2aPeer]
    local_agents: Mapping[str, LocalAgent]
    egress: tuple[Egress, ...]
    passthrough: Mapping[str, frozenset[str]]
    on_client_reject: str
    passthrough_minutes: int
    dlp: DlpConfig
    markers: tuple[str, ...]
    taint: Mapping[str, Any]
    correlation: Mapping[str, Any]
    heuristics_file: str
    tool_threshold: int
    message_threshold: int
    rules: Mapping[str, RuleConfig]
    on_parse_failure: ActionSpec
    ollama: Ollama | None
    address_map: Mapping[str, str] = field(default_factory=dict)

    def trust(self, zone: str) -> int:
        z = self.zones.get(zone)
        return z.trust if z else 0

    def lower(self, from_zone: str, to_zone: str) -> bool:
        """Data moving from `from_zone` to `to_zone` goes to lower trust."""
        return self.trust(to_zone) < self.trust(from_zone)

    def tools_for(self, identity: str) -> Mapping[str, frozenset[str]]:
        agent = self.agents.get(identity)
        return agent.tools if agent else self.unregistered.tools

    def llm_hosts(self) -> frozenset[str]:
        return frozenset(h for a in self.agents.values() for h in a.llm) | frozenset(
            self.passthrough
        )


def _tools(raw: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    return {server: frozenset(names) for server, names in raw.items()}


def build(raw: Mapping[str, Any]) -> Policy:
    """A schema-valid dict to a Policy, or PolicyError listing every dangling reference."""
    zones = {n: Zone(n, z["trust"], tuple(z["cidrs"])) for n, z in raw["zones"].items()}
    agents = {
        i: Agent(
            i,
            a["ip"],
            a.get("proxy_user"),
            frozenset(a.get("llm", [])),
            _tools(a["tools"]),
            frozenset(a.get("a2a_out", [])),
        )
        for i, a in raw["agents"].items()
    }
    unreg = Unregistered(_tools(raw["unregistered"]["tools"]), raw["unregistered"]["action"])
    servers = {
        i: McpServer(
            i,
            s["host"],
            tuple(s["ips"]),
            s.get("port", 443),
            s.get("path", "/mcp"),
            s["zone"],
            s.get("proxy_user"),
        )
        for i, s in raw["mcp_servers"].items()
    }
    peers = {
        i: A2aPeer(
            i,
            p["host"],
            tuple(p["ips"]),
            p.get("proxy_user"),
            p["zone"],
            frozenset(p.get("inbound_to", [])),
            frozenset(p.get("outbound_from", [])),
        )
        for i, p in raw["a2a_peers"].items()
    }
    local = {
        i: LocalAgent(i, a["host"], tuple(a["ips"]), a.get("inbound_cert"))
        for i, a in raw["local_agents"].items()
    }
    tls = raw["tls"]
    passthrough = {p["sni"]: frozenset(p["sources"]) for p in tls["passthrough"]}
    d = raw["dlp"]
    det = d.get("detectors", {})
    ent = det.get("entropy", {})
    lab = det.get("lab_key", {})
    defaults = DlpConfig()
    dlp = DlpConfig(
        canary_regex=d["canary_regex"],
        canary=det.get("canary", {}).get("enabled", True),
        private_key=det.get("private_key", {}).get("enabled", True),
        lab_key=lab.get("enabled", True),
        lab_key_regex=lab.get("regex", defaults.lab_key_regex),
        entropy=ent.get("enabled", True),
        entropy_min_length=ent.get("min_length", defaults.entropy_min_length),
        entropy_min_bits=float(ent.get("min_bits_per_char", defaults.entropy_min_bits)),
        decoders=tuple(d["decoders"]),
        max_decode_depth=d.get("max_decode_depth", defaults.max_decode_depth),
        max_scan_bytes=d["max_scan_bytes"],
    )
    rules = {}
    for rid, (name, severity, action) in RULES.items():
        cfg = raw["rules"].get(rid, {})
        monitor = cfg.get("monitor")
        rules[rid] = RuleConfig(
            rid,
            name,
            cfg.get("enabled", True),
            cfg.get("severity", severity),
            ActionSpec.parse(cfg.get("enforce", action)),
            ActionSpec.parse(monitor) if monitor is not None else None,
        )
    ol = raw.get("ollama")
    ollama = (
        Ollama(ol["enabled"], ol.get("host"), ol.get("port"), frozenset(ol.get("sources", [])))
        if ol
        else None
    )
    h = raw["heuristics"]
    policy = Policy(
        raw=raw,
        mode_default=raw["mode_default"],
        identity_mode=raw["identity"]["mode"],
        zones=zones,
        agents=agents,
        unregistered=unreg,
        mcp_servers=servers,
        a2a_peers=peers,
        local_agents=local,
        egress=tuple(Egress(e["from"], frozenset(e["to"])) for e in raw["egress"]),
        passthrough=passthrough,
        on_client_reject=tls["on_client_reject"],
        passthrough_minutes=tls.get("passthrough_minutes", 10),
        dlp=dlp,
        markers=tuple(raw["classification"]["markers"]),
        taint=dict(raw["taint"]),
        correlation=dict(raw["correlation"]),
        heuristics_file=h["file"],
        tool_threshold=h["tool_threshold"],
        message_threshold=h["message_threshold"],
        rules=rules,
        on_parse_failure=ActionSpec.parse(raw["sys"]["on_parse_failure"]),
        ollama=ollama,
        address_map=dict(raw.get("address_map") or {}),
    )
    problems = check(policy)
    if problems:
        raise PolicyError("; ".join(problems))
    return policy


def check(p: Policy) -> list[str]:
    out: list[str] = []
    unknown_rules = set(p.raw["rules"]) - set(RULES)
    out += [f"rules: unknown rule {r}" for r in sorted(unknown_rules)]
    for kind, items in (("mcp_servers", p.mcp_servers), ("a2a_peers", p.a2a_peers)):
        out += [
            f"{kind}.{i}: unknown zone {s.zone}" for i, s in items.items() if s.zone not in p.zones
        ]
    for a in p.agents.values():
        out += [
            f"agents.{a.id}.tools: unknown server {s}" for s in a.tools if s not in p.mcp_servers
        ]
        out += [
            f"agents.{a.id}.a2a_out: unknown peer {x}" for x in a.a2a_out if x not in p.a2a_peers
        ]
    out += [
        f"unregistered.tools: unknown server {s}"
        for s in p.unregistered.tools
        if s not in p.mcp_servers
    ]
    callers = set(p.agents) | set(p.local_agents)
    for peer in p.a2a_peers.values():
        out += [
            f"a2a_peers.{peer.id}.inbound_to: unknown local agent {x}"
            for x in peer.inbound_to
            if x not in p.local_agents
        ]
        out += [
            f"a2a_peers.{peer.id}.outbound_from: unknown agent {x}"
            for x in peer.outbound_from
            if x not in callers
        ]
    identities = callers | set(p.mcp_servers) | set(p.a2a_peers) | set(p.zones) | {UNREGISTERED}
    services = set(p.mcp_servers) | set(p.a2a_peers) | set(p.local_agents) | p.llm_hosts()
    for n, e in enumerate(p.egress):
        if e.source not in identities:
            out.append(f"egress[{n}].from: unknown identity or zone {e.source}")
        out += [f"egress[{n}].to: unknown service {s}" for s in sorted(e.to - services)]
    for sni, sources in p.passthrough.items():
        out += [
            f"tls.passthrough {sni}: unknown agent {s}" for s in sorted(sources - set(p.agents))
        ]
    if p.ollama:
        out += [
            f"ollama.sources: unknown agent {s}" for s in sorted(p.ollama.sources - set(p.agents))
        ]
    return out
