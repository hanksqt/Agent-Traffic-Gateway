"""Discovery inventory (PROJECT_SPEC.md Phase 10): agents, MCP servers, A2A peers and LLM API
use, built from what the gateway sees, with what nobody registered flagged.

Fed from exchanges (including MCP results that carry `serverInfo`), Agent Cards, TLS
passthrough, and the dnsmasq query log, which shows names looked up but never connected to.
Saved as JSON every 10 seconds and on shutdown; a restart picks it up again. `agwctl state
reset` leaves it alone: it is a record of what was seen, not policy state.
"""

import contextlib
import json
import logging
import os
import re
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agw.gateway.events import now_iso

log = logging.getLogger(__name__)

INVENTORY = "inventory.json"
SERVER_INFO = "io.modelcontextprotocol/serverInfo"
# dnsmasq log-queries: "Dec 14 01:51:36 dnsmasq[34]: query[A] kb.corp.internal from 10.10.1.2"
DNS_QUERY = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) dnsmasq\[\d+\]: "
    r"query\[(?P<qtype>[A-Z0-9]+)\] (?P<name>\S+) from (?P<src>\S+)$"
)
MAX_READ = 1 << 20  # dnsmasq log bytes read per tick


def _seen(d: dict[str, str], key: str, ts: str) -> None:
    d[key] = max(d.get(key, ts), ts)


@dataclass
class Agent:
    identity: str
    ip: str | None
    registered: bool
    first_seen: str
    last_seen: str
    protocols: set[str] = field(default_factory=set)
    llm_endpoints: dict[str, str] = field(default_factory=dict)  # SNI -> last seen
    servers: dict[str, str] = field(default_factory=dict)  # service id or host -> last seen
    hosts: dict[str, str] = field(default_factory=dict)  # names connected to
    dns: dict[str, str] = field(default_factory=dict)  # names looked up

    def public(self) -> dict[str, Any]:
        return {
            "identity": self.identity,
            "ip": self.ip,
            "registered": self.registered,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "protocols": sorted(self.protocols),
            "llm_endpoints": dict(sorted(self.llm_endpoints.items())),
            "servers": dict(sorted(self.servers.items())),
            "hosts": dict(sorted(self.hosts.items())),
            "dns": dict(sorted(self.dns.items())),
            "dns_only": sorted(set(self.dns) - set(self.hosts)),
        }


@dataclass
class McpServer:
    host: str
    service: str | None
    registered: bool
    first_seen: str
    last_seen: str
    server_name: str | None = None
    server_version: str | None = None
    supported_versions: list[str] = field(default_factory=list)
    tool_count: int | None = None
    pin_status: str = "unpinned"  # pinned, quarantined, unpinned
    clients: dict[str, str] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        out = dict(self.__dict__)
        out["clients"] = dict(sorted(self.clients.items()))
        return out


@dataclass
class Peer:
    peer: str
    host: str | None
    registered: bool
    first_seen: str
    last_seen: str
    direction: set[str] = field(default_factory=set)  # inbound, outbound
    card_name: str | None = None
    card_version: str | None = None
    skills: list[str] = field(default_factory=list)
    pinned: str = "unpinned"  # pinned, changed, unpinned

    def public(self) -> dict[str, Any]:
        out = dict(self.__dict__)
        out["direction"] = sorted(self.direction)
        return out


def _from(cls: type, rec: Mapping[str, Any], sets: Iterable[str] = ()) -> Any:
    """A record back from its saved JSON; unknown keys are ignored, derived ones dropped."""
    names = cls.__dataclass_fields__  # type: ignore[attr-defined]
    kw = {k: v for k, v in rec.items() if k in names}
    for s in sets:
        kw[s] = set(kw.get(s) or [])
    return cls(**kw)


class Inventory:
    def __init__(self, path: Path, clock: Callable[[], str] = now_iso) -> None:
        self.path = path
        self._now = clock
        self.agents: dict[str, Agent] = {}
        self.servers: dict[str, McpServer] = {}
        self.peers: dict[str, Peer] = {}
        self.dns_position: dict[str, int] | None = None  # where the DNS log reader stopped
        self.dirty = False

    # --- what the gateway saw ---------------------------------------------------------------

    def agent(
        self,
        identity: str,
        ip: str | None,
        registered: bool,
        protocol: str | None = None,
        server: str | None = None,
        host: str | None = None,
        llm: str | None = None,
        ts: str | None = None,
    ) -> Agent:
        ts = ts or self._now()
        a = self.agents.get(identity)
        if a is None:
            a = self.agents[identity] = Agent(identity, ip, registered, ts, ts)
        a.first_seen, a.last_seen = min(a.first_seen, ts), max(a.last_seen, ts)
        a.ip = ip or a.ip
        a.registered = registered
        if protocol:
            a.protocols.add(protocol)
        if server:
            _seen(a.servers, server, ts)
        if host:
            _seen(a.hosts, host, ts)
        if llm:
            _seen(a.llm_endpoints, llm, ts)
            a.protocols.add("llm")
        self.dirty = True
        return a

    def dns(self, identity: str, ip: str | None, registered: bool, q: DnsQuery) -> None:
        if q.qtype == "PTR" or "." not in q.name:
            return  # reverse lookups and a node's own bare hostname are not destinations
        a = self.agent(identity, ip, registered, protocol="dns", ts=q.ts)
        _seen(a.dns, q.name, q.ts)

    def mcp_server(
        self,
        host: str,
        service: str | None,
        registered: bool,
        client: str | None = None,
        pin_status: str | None = None,
    ) -> McpServer:
        ts = self._now()
        s = self.servers.get(host)
        if s is None:
            s = self.servers[host] = McpServer(host, service, registered, ts, ts)
        s.last_seen, s.service, s.registered = ts, service, registered
        if client:
            _seen(s.clients, client, ts)
        if pin_status:
            s.pin_status = pin_status
        self.dirty = True
        return s

    def mcp_result(self, host: str, method: str | None, result: Any) -> None:
        """What a server says about itself: `serverInfo` in any result's `_meta`, the
        versions from `server/discover`, the tool count from `tools/list`."""
        s = self.servers.get(host)
        if s is None or not isinstance(result, Mapping):
            return
        meta = result.get("_meta")
        info = meta.get(SERVER_INFO) if isinstance(meta, Mapping) else None
        if isinstance(info, Mapping):
            name, version = info.get("name"), info.get("version")
            s.server_name = name if isinstance(name, str) else s.server_name
            s.server_version = version if isinstance(version, str) else s.server_version
        versions = result.get("supportedVersions")
        if method == "server/discover" and isinstance(versions, list):
            s.supported_versions = [v for v in versions if isinstance(v, str)]
        tools = result.get("tools")
        if method == "tools/list" and isinstance(tools, list):
            s.tool_count = len(tools)
        self.dirty = True

    def peer(
        self,
        peer: str,
        host: str | None,
        registered: bool,
        direction: str,
    ) -> Peer:
        ts = self._now()
        p = self.peers.get(peer)
        if p is None:
            p = self.peers[peer] = Peer(peer, host, registered, ts, ts)
        p.last_seen, p.registered, p.host = ts, registered, host or p.host
        p.direction.add(direction)
        self.dirty = True
        return p

    def card(self, peer: str, card: Mapping[str, Any], pinned: str) -> None:
        p = self.peers.get(peer)
        if p is None:
            return
        name, version = card.get("name"), card.get("version")
        p.card_name = name if isinstance(name, str) else p.card_name
        p.card_version = version if isinstance(version, str) else p.card_version
        skills = card.get("skills")
        if isinstance(skills, list):
            p.skills = [str(s.get("id") or s.get("name")) for s in skills if isinstance(s, Mapping)]
        p.pinned = pinned
        self.dirty = True

    # --- saving -----------------------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return {
            "updated_at": self._now(),
            "agents": [a.public() for _, a in sorted(self.agents.items())],
            "mcp_servers": [s.public() for _, s in sorted(self.servers.items())],
            "a2a_peers": [p.public() for _, p in sorted(self.peers.items())],
            "dns_log": self.dns_position,
        }

    def save(self, force: bool = False) -> bool:
        if not (self.dirty or force):
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        tmp.write_text(json.dumps(self.snapshot(), indent=1) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
        self.dirty = False
        return True

    @classmethod
    def load(cls, path: Path, clock: Callable[[], str] = now_iso) -> Inventory:
        inv = cls(path, clock)
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except OSError, ValueError:
            return inv
        if not isinstance(doc, dict):
            return inv
        pos = doc.get("dns_log")
        if isinstance(pos, dict) and all(isinstance(pos.get(k), int) for k in ("inode", "offset")):
            inv.dns_position = {"inode": pos["inode"], "offset": pos["offset"]}
        try:
            for rec in doc.get("agents") or []:
                a = _from(Agent, rec, ("protocols",))
                inv.agents[a.identity] = a
            for rec in doc.get("mcp_servers") or []:
                s = _from(McpServer, rec)
                inv.servers[s.host] = s
            for rec in doc.get("a2a_peers") or []:
                p = _from(Peer, rec, ("direction",))
                inv.peers[p.peer] = p
        except TypeError, AttributeError:
            log.warning("inventory %s is damaged; starting a new one", path)
            return cls(path, clock)
        return inv


@dataclass(frozen=True)
class DnsQuery:
    ts: str
    qtype: str
    name: str
    src: str


def parse_dns_line(line: str, year: int) -> DnsQuery | None:
    m = DNS_QUERY.match(line.strip())
    if m is None:
        return None
    try:
        dt = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
        ts = now_iso(dt.timestamp())
    except ValueError:
        ts = now_iso()
    return DnsQuery(ts, m["qtype"], m["name"].rstrip(".").lower(), m["src"])


class DnsLog:
    """Reads the dnsmasq query log from where it stopped last time; a truncated or replaced
    file is read again from the start."""

    def __init__(
        self,
        path: Path,
        position: Mapping[str, int] | None = None,
        wall: Callable[[], float] = time.time,
    ) -> None:
        """Resume at a saved position; without one, start at the end of the log: lookups
        from before the inventory existed would all look like names never connected to."""
        self.path = path
        self._wall = wall
        self._offset = 0
        self._inode: int | None = None
        if position is not None:
            self._inode, self._offset = position["inode"], position["offset"]
        else:
            with contextlib.suppress(OSError):
                st = path.stat()
                self._inode, self._offset = st.st_ino, st.st_size

    @property
    def position(self) -> dict[str, int] | None:
        return None if self._inode is None else {"inode": self._inode, "offset": self._offset}

    def read(self) -> list[DnsQuery]:
        try:
            st = self.path.stat()
        except OSError:
            return []
        if st.st_ino != self._inode or st.st_size < self._offset:
            self._inode, self._offset = st.st_ino, 0
        if st.st_size == self._offset:
            return []
        with self.path.open("rb") as f:
            f.seek(self._offset)
            data = f.read(MAX_READ)
        end = data.rfind(b"\n") + 1  # whole lines only; the rest waits for the next read
        self._offset += end
        year = datetime.fromtimestamp(self._wall(), UTC).year
        lines = data[:end].decode("utf-8", "replace").splitlines()
        return [q for line in lines if (q := parse_dns_line(line, year)) is not None]
