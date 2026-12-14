"""The mitmproxy addon (PROJECT_SPEC.md 3.9): identify, classify, evaluate every rule, decide,
enforce, correlate, and write one event per exchange.

Requests are decided in the `request` hook, before anything goes upstream (lazy connection
strategy); inbound A2A tasks from lower trust get a trace id the gateway made. Buffered responses
are reviewed in `response`: tools/list pins and filtering, tools/call results (taint,
AGW-FLOW-001), Agent Cards, A2A replies. SSE responses are reviewed event by event by the
stream inspector. A failure inside the pipeline is AGW-SYS-001 and fails closed toward lower
trust. Every exchange feeds the incident tracker.
"""

import asyncio
import contextlib
import functools
import json
import logging
import os
import re
import time
import uuid
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mitmproxy import connection, http, tls
from mitmproxy.proxy import server_hooks

from agw import addressing
from agw.gateway import blocks, capture, context
from agw.gateway import state as statelib
from agw.gateway.context import Peer, Registry, host_of
from agw.gateway.correlate import trace
from agw.gateway.correlate.incidents import Incident, Incidents, Step
from agw.gateway.correlate.taint import TaintConfig, TaintStore
from agw.gateway.events import EventWriter, new_event, now_iso
from agw.gateway.inventory import INVENTORY, DnsLog, Inventory
from agw.gateway.parsers import a2a, jsonrpc, mcp, sse
from agw.gateway.parsers.classify import classify
from agw.gateway.parsers.headers import Headers
from agw.gateway.policy.actions import BLOCKING
from agw.gateway.policy.engine import Decision, Env, Exchange, Hit, Rule, decide, evaluate
from agw.gateway.policy.loader import Bundle, PolicyStore
from agw.gateway.rules import REQUEST_RULES, discovery
from agw.gateway.rules import a2a as a2a_rules
from agw.gateway.rules import dlp as dlp_rules
from agw.gateway.rules import flow as flow_rules
from agw.gateway.rules import mcp as mcp_rules
from agw.gateway.rules import tls as tls_rules
from agw.gateway.state import GatewayState
from agw.gateway.stream import CLEAN, SseInspector, Verdict
from agw.paths import CONTAINER_ADDRESSING, CONTAINER_POLICY_DIR, READY_FILE, STATE_DIR

log = logging.getLogger(__name__)

LOG_DIR = Path("/var/log/agw")
EVENTS_FILE = LOG_DIR / "events.jsonl"
INCIDENTS = "incidents.jsonl"  # beside the events file
DNS_LOG = "dnsmasq.log"  # dnsmasq's query log, in the same directory
SAVE_EVERY = 10.0  # seconds between inventory saves
QUIET_REJECT = 5.0  # a close this soon after the handshake, with no request, is a rejection
REJECT_AFTER_HANDSHAKE = "the client closed after the handshake without a request"
AGENT_KINDS = ("agent", "unregistered")
CAPTURE_DIR = LOG_DIR / "capture"
TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
JSONRPC_KINDS = frozenset({"mcp", "a2a-jsonrpc"})
SEVERITY = ("low", "medium", "high", "critical")


def addr(a: Any) -> tuple[str | None, int | None]:
    if not a:
        return None, None
    return str(a[0]), int(a[1])


def mime(content_type: str | None) -> str | None:
    return content_type.split(";", 1)[0].strip().lower() if content_type else None


def trace_fields(headers: Any) -> dict[str, str]:
    m = TRACEPARENT.match((headers.get("traceparent") or "").strip().lower())
    return {"trace.id": m.group(1), "span.id": m.group(2)} if m else {}


def event_action(x: Exchange | None) -> str:
    """mcp.tools/call, a2a.SendMessage, a2a.card, ... (PROJECT_SPEC.md 3.14)."""
    if x is None:
        return "http.request"
    kind = x.cls.kind
    method = out_method(x)
    if kind == "mcp":
        return f"mcp.{method or 'request'}"
    if kind == "a2a-jsonrpc":
        return f"a2a.{method or 'request'}"
    return {
        "a2a-card": "a2a.card",
        "a2a-http-json": "a2a.http-json",
        "grpc": "grpc.request",
    }.get(kind, "http.request")


def out_method(x: Exchange) -> str | None:
    return next((m.method for m in x.requests if m.method), None)


def rule_fields(hits: Iterable[Hit], d: Decision) -> dict[str, Any]:
    hits = list(hits)
    first = hits[0] if hits else None
    return {
        "event.kind": "alert" if hits else "event",
        "event.category": ["network", "intrusion_detection"] if hits else ["network"],
        "event.type": ["denied"] if d.enforced else ["allowed"],
        "rule.id": first.rule_id if first else None,
        "rule.name": first.name if first else None,
        "agw.decision": d.action,
        "agw.would_block": d.would_block,
        "agw.rules": [h.event() for h in hits],
    }


def guarded[F: Callable[..., Any]](hook: F) -> F:
    """An exception in a hook becomes an AGW-SYS-001 event, never a dead proxy."""

    @functools.wraps(hook)
    def wrapper(self: Gateway, *args: Any) -> Any:
        try:
            return hook(self, *args)
        except Exception as e:
            log.exception("hook %s failed", hook.__name__)
            self.emit(
                new_event(
                    "agw.error",
                    **{
                        "event.kind": "alert",
                        "event.outcome": "failure",
                        "rule.id": "AGW-SYS-001",
                        "error.message": f"{hook.__name__}: {type(e).__name__}: {e}",
                        "agw.mode": self.state.mode,
                    },
                )
            )
            return None

    return wrapper  # type: ignore[return-value]


class SseRecorder:
    """flow.response.stream callable: passes every chunk through unchanged, counts it, and keeps
    a copy while capture is on. Called once more with b"" at the end of the stream."""

    def __init__(self, keep: bool) -> None:
        self.bytes = 0
        self.chunks: list[bytes] | None = [] if keep else None

    def __call__(self, data: bytes) -> bytes:
        self.bytes += len(data)
        if self.chunks is not None and data:
            self.chunks.append(data)
        return data


def respond(flow: http.HTTPFlow, block: blocks.Block) -> None:
    flow.response = http.Response.make(block.status, block.body, block.all_headers())


def severity(hits: Iterable[Hit]) -> str | None:
    found = [h.severity for h in hits if h.severity in SEVERITY]
    return max(found, key=SEVERITY.index) if found else None


def trace_of(x: Exchange) -> trace.TraceParent | None:
    """The trace context of a request: the traceparent header, else MCP `_meta.traceparent`."""
    tp = trace.parse(x.headers.get("traceparent"))
    if tp is None and x.cls.kind == "mcp":
        tp = next((t for r in x.mcp_requests if (t := trace.parse(r.traceparent))), None)
    return tp


class ReplyReview:
    """What the response review of one JSON-RPC reply found, and what to send instead."""

    def __init__(self) -> None:
        self.hits: list[Hit] = []
        self.message: dict[str, Any] | None = None  # the replacement reply, same id
        self.filtered: list[str] | None = None


class Gateway:
    def __init__(
        self,
        policy_dir: Path = CONTAINER_POLICY_DIR,
        events_file: Path = EVENTS_FILE,
        state_dir: Path = STATE_DIR,
        incidents_file: Path | None = None,
        dns_log: Path | None = None,
        capture_dir: Path = CAPTURE_DIR,
        ready_file: Path | None = READY_FILE,
        addressing_file: Path = CONTAINER_ADDRESSING,
        rules: tuple[Rule, ...] = REQUEST_RULES,
        profile: str | None = None,
    ) -> None:
        self.store = PolicyStore(
            policy_dir, state_dir / statelib.OVERLAY, state_dir / statelib.RELOAD, base=profile
        )
        self.writer = EventWriter(events_file)
        self.state = GatewayState(state_dir)
        self.capture_dir = capture_dir
        self.ready_file = ready_file
        self.addressing_file = addressing_file
        self.rules = rules
        self._lab: addressing.Lab | None = None
        self._built: tuple[Bundle, Registry] | None = None
        self._denied: set[str] = set()  # client connections to kill at server_connect
        self._proxy_users: dict[str, str] = {}  # explicit mode: client id -> proxy username
        # decrypted client connections with no request yet: client id -> (handshake, server)
        self._quiet: dict[str, tuple[float, Any]] = {}
        # Correlation lives in memory and starts over on `agwctl state reset`
        self.incident_writer = EventWriter(incidents_file or events_file.with_name(INCIDENTS))
        self.origins = trace.Origins()
        self.tasks = trace.Tasks()
        self.incidents = Incidents(self._write_incident)
        self.taint: TaintStore | None = None
        self._generation: str | None = None
        # Discovery: kept across state resets, saved every 10 s and on shutdown
        self.inventory = Inventory.load(state_dir / INVENTORY)
        self.dns_log = DnsLog(
            dns_log or events_file.with_name(DNS_LOG), self.inventory.dns_position
        )
        self._saver: asyncio.Task[None] | None = None

    @classmethod
    def from_env(cls) -> Gateway:
        """The lab defaults, or the local stack's paths and base profile from AGW_* variables
        (PROJECT_SPEC.md Phase 12: the same addon, run as an explicit proxy without Docker)."""
        log_dir = Path(os.environ.get("AGW_LOG_DIR") or LOG_DIR)
        ready = os.environ.get("AGW_READY_FILE")
        return cls(
            policy_dir=Path(os.environ.get("AGW_POLICY_DIR") or CONTAINER_POLICY_DIR),
            events_file=log_dir / EVENTS_FILE.name,
            state_dir=Path(os.environ.get("AGW_STATE_DIR") or STATE_DIR),
            capture_dir=log_dir / CAPTURE_DIR.name,
            ready_file=Path(ready) if ready else READY_FILE,
            addressing_file=Path(os.environ.get("AGW_ADDRESSING") or CONTAINER_ADDRESSING),
            profile=os.environ.get("AGW_PROFILE") or None,
        )

    def env(self) -> Env:
        """The current policy and the registry built from it (rebuilt after a reload)."""
        bundle = self.store.current()
        if self._built is None or self._built[0] is not bundle:
            if self._lab is None:
                self._lab = addressing.load(self.addressing_file)
            self._built = (bundle, context.build(bundle.policy, self._lab))
            self._configure(bundle)
        self.state.default_mode = bundle.policy.mode_default
        if (gen := self.state.generation) != self._generation:
            self._generation = gen
            self.origins.clear()
            self.tasks.clear()
            self.incidents.clear()
            if self.taint is not None:
                self.taint.clear()
        return Env(bundle, self._built[1], self.state, taint=self.taint)

    def _configure(self, bundle: Bundle) -> None:
        """Windows and limits from the policy; taint records survive a reload."""
        policy = bundle.policy
        cfg = TaintConfig.of(policy.taint)
        window = float(policy.correlation["heuristic_window_seconds"])
        self.origins.ttl = cfg.ttl_seconds
        self.tasks.window = window
        self.incidents.window = window
        self.incidents.ttl = cfg.ttl_seconds
        detectors = dlp_rules.detectors(policy.dlp)
        if self.taint is None:
            self.taint = TaintStore(detectors, cfg)
        else:
            self.taint.detectors, self.taint.cfg = detectors, cfg

    def _write_incident(self, record: dict[str, Any]) -> None:
        try:
            self.incident_writer.write(record)
        except Exception:  # an incident line must never take the proxy down
            log.exception("cannot write incident %s", record.get("incident.id"))

    @property
    def registry(self) -> Registry:
        return self.env().registry

    def emit(self, flat: dict[str, Any]) -> None:
        try:
            self.writer.write(flat)
        except Exception:  # the event file must never take the proxy down
            log.exception("cannot write event %s", flat.get("event.action"))

    # --- lifecycle --------------------------------------------------------------------------

    def running(self) -> None:
        self.writer.open()
        self.incident_writer.open()
        # Fail at start, not on the first flow: a broken policy or addressing file leaves the
        # ready marker unset, so lab-up reports it.
        env = self.env()
        fields = {"agw.mode": self.state.mode, "agw.policy.overlay": env.bundle.overlay}
        self.emit(new_event("agw.start", **fields))
        if self.ready_file is not None:
            self.ready_file.parent.mkdir(parents=True, exist_ok=True)
            self.ready_file.touch()
        with contextlib.suppress(RuntimeError):  # no event loop: tests drive save_inventory
            self._saver = asyncio.get_running_loop().create_task(self._save_loop())

    def done(self) -> None:
        if self._saver is not None:
            self._saver.cancel()
        self.save_inventory()
        self.writer.close()
        self.incident_writer.close()

    async def _save_loop(self) -> None:
        while True:
            await asyncio.sleep(SAVE_EVERY)
            self.save_inventory()

    def save_inventory(self) -> None:
        """Read new dnsmasq queries, then write the inventory if anything changed."""
        try:
            reg = self.env().registry
            for q in self.dns_log.read():
                src = reg.source(q.src)
                if src.kind in AGENT_KINDS:
                    self.inventory.dns(src.identity, q.src, src.registered, q)
            if self.dns_log.position != self.inventory.dns_position:
                self.inventory.dns_position = self.dns_log.position
                self.inventory.dirty = True
            self.inventory.save()
        except Exception:  # discovery must never take the proxy down
            log.exception("inventory save failed")

    @guarded
    def client_disconnected(self, client: connection.Client) -> None:
        self._denied.discard(client.id)
        quiet = self._quiet.pop(client.id, None)
        try:
            # A client that verifies the certificate after the handshake (curl 8.18 does)
            # sends no alert: it completes the handshake and hangs up without a request.
            if quiet is not None and time.monotonic() - quiet[0] <= QUIET_REJECT:
                self._client_rejected(client, quiet[1], REJECT_AFTER_HANDSHAKE)
        finally:
            self._proxy_users.pop(client.id, None)

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """Explicit mode: remember who opened the tunnel, for the TLS hooks that have no flow.
        mitmproxy's proxyauth addon ran first and put the username in the metadata."""
        auth = flow.metadata.get("proxyauth")
        if auth:
            self._proxy_users[flow.client_conn.id] = str(auth[0])

    def _conn_source(self, env: Env, client: connection.Client) -> Peer:
        ip = addr(client.peername)[0]
        user = self._proxy_users.get(client.id)
        if user and env.bundle.policy.identity_mode == "proxy_user":
            return env.registry.source_user(user, ip)
        return env.registry.source(ip)

    @staticmethod
    def _dst(env: Env, server_addr: Any, name: str | None) -> tuple[str | None, int | None]:
        """With an address map (the local stack), the destination is the lab address of the
        name asked for, not the hostname or the 127.0.0.1 port it maps to."""
        dip, dport = addr(server_addr)
        if env.bundle.policy.address_map and (lab := env.registry.lab_ip(name)) is not None:
            return lab, 443
        return dip, dport

    # --- TLS --------------------------------------------------------------------------------

    def _endpoints(
        self,
        reg: Registry,
        src: Peer,
        client_addr: Any,
        server_addr: Any,
        sni: str | None,
        mapped: bool = False,
    ) -> dict[str, Any]:
        sip, sport = addr(client_addr)
        dip, dport = addr(server_addr)
        if mapped and (lab := reg.lab_ip(sni)) is not None:
            dip, dport = lab, 443  # see _dst
        return {
            "source.ip": sip,
            "source.port": sport,
            "destination.ip": dip,
            "destination.port": dport,
            "destination.domain": sni,
            "tls.client.server_name": sni,
            "agw.src.identity": src.identity,
            "agw.src.zone": src.zone,
            "agw.src.registered": src.registered,
            "agw.dst.service": reg.service(sni, dip).id,
            "agw.dst.zone": reg.zone(dip),
            "agw.mode": self.state.mode,
        }

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        try:
            self._clienthello(data)
        except Exception as e:
            # Without a policy the gateway cannot tell a passthrough-only name (the LLM API)
            # from any other: decrypt nothing, and in enforce mode relay nothing either.
            data.ignore_connection = True
            if self.state.mode == "enforce":
                self._denied.add(data.context.client.id)
            log.exception("tls_clienthello failed")
            self.emit(
                new_event(
                    "agw.error",
                    **{
                        "event.kind": "alert",
                        "event.outcome": "failure",
                        "rule.id": "AGW-SYS-001",
                        "error.message": f"tls_clienthello: {type(e).__name__}: {e}",
                        "agw.mode": self.state.mode,
                    },
                )
            )

    def _clienthello(self, data: tls.ClientHelloData) -> None:
        env = self.env()
        reg = env.registry
        sni = data.client_hello.sni
        client, server = data.context.client, data.context.server
        ip = addr(client.peername)[0]
        src = self._conn_source(env, client)
        allowed = reg.may_passthrough(sni, src.identity)
        if not allowed and not reg.is_passthrough_sni(sni):
            if not self.state.temp_passthrough(ip, sni):
                return  # decrypt (or inbound inspection)
            allowed = True
        # Decided before any HTTP: from here the gateway only relays bytes. A passthrough-only
        # name is never decrypted, whoever asks for it.
        data.ignore_connection = True
        if src.kind in AGENT_KINDS and reg.service(sni).kind == "llm" and sni:
            self._note(
                self.inventory.agent, src.identity, ip, src.registered, "https", None, sni, sni
            )
        hits: list[Hit | None] = []
        if not allowed:
            evidence = {
                "source": src.identity,
                "sni": sni,
                "reason": "not on tls.passthrough for this source",
            }
            hits.append(env.hit("AGW-EGR-001", evidence))
            hits.append(discovery.first_contact(env, src, "llm"))
        d = decide(hits, self.state.mode)
        if d.enforced:
            self._denied.add(client.id)
        mapped = bool(env.bundle.policy.address_map)
        fields = self._endpoints(reg, src, client.peername, server.address, sni, mapped)
        self.emit(
            new_event(
                "tls.passthrough",
                **fields,
                **rule_fields(d.hits, d),
                **{
                    "event.outcome": "failure" if d.enforced else "success",
                    "network.protocol": "https",
                    "agw.tls.mode": "passthrough",
                },
            )
        )

    @guarded
    def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        if data.client.id in self._denied:
            # Setting the error kills the connection before it is opened.
            data.server.error = "blocked by AGW policy"
            return
        try:
            amap = self.env().bundle.policy.address_map
        except Exception:  # no policy: keep the address; the request hooks fail closed
            log.exception("address map unavailable")
            return
        if amap and data.server.address:
            host, port = data.server.address[:2]
            if (target := amap.get(f"{host}:{port}")) is not None:
                ip, _, p = target.rpartition(":")
                # SNI and certificate checks keep the lab name; only the socket goes local
                data.server.address = (ip, int(p))

    @guarded
    def tls_failed_client(self, data: tls.TlsData) -> None:
        self._quiet.pop(data.context.client.id, None)
        self._client_rejected(data.context.client, data.context.server.address, data.conn.error)

    def tls_established_client(self, data: tls.TlsData) -> None:
        # Decrypted (passthrough never gets here): watch for a close with no request
        self._quiet[data.context.client.id] = (time.monotonic(), data.context.server.address)

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        self._quiet.pop(flow.client_conn.id, None)

    def _client_rejected(self, client: connection.Client, server: Any, error: str | None) -> None:
        env = self.env()
        ip = addr(client.peername)[0]
        src = self._conn_source(env, client)
        mode = self.state.mode
        hit = tls_rules.client_rejected(env, src, ip, client.sni, enforce=mode == "enforce")
        d = decide([hit], mode)
        mapped = bool(env.bundle.policy.address_map)
        fields = self._endpoints(env.registry, src, client.peername, server, client.sni, mapped)
        self.emit(
            new_event(
                "tls.failed",
                **fields,
                **rule_fields(d.hits, d)
                | {
                    "event.outcome": "failure",
                    "event.type": ["connection", "denied" if d.enforced else "allowed"],
                    "error.message": error,
                    "agw.tls.mode": env.registry.tls_mode(client.sni),
                },
            )
        )

    # --- requests ---------------------------------------------------------------------------

    def _source(self, env: Env, flow: http.HTTPFlow) -> tuple[Peer, str | None]:
        ip = addr(flow.client_conn.peername)[0]
        if env.bundle.policy.identity_mode == "proxy_user":
            auth = flow.metadata.get("proxyauth")
            if auth:
                return env.registry.source_user(str(auth[0]), ip), ip
        return env.registry.source(ip), ip

    def exchange(self, flow: http.HTTPFlow, env: Env) -> Exchange:
        req = flow.request
        reg = env.registry
        src, src_ip = self._source(env, flow)
        sni = flow.client_conn.sni
        host = host_of(req.host_header)
        dst_ip, dst_port = self._dst(env, flow.server_conn.address, sni or host)
        dst_zone = reg.zone(dst_ip)
        headers = Headers.of(req.headers.items(multi=True))
        body = req.get_content(strict=False)
        x = Exchange(
            mode=self.state.mode,
            src=src,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            sni=sni,
            host=host,
            service=reg.service(sni or host, dst_ip),
            dst_zone=dst_zone,
            lower=env.bundle.policy.lower(src.zone, dst_zone),
            reply_lower=env.bundle.policy.lower(dst_zone, src.zone),
            method=req.method,
            url=req.url,
            path=req.path,
            headers=headers,
            body=body,
            cls=classify(req.method, req.url, headers, body),
        )
        if (tp := trace_of(x)) is not None:
            x.trace_id = tp.trace_id
            x.notes["span_id"] = tp.parent_id
        return x

    @guarded
    def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None:
            return
        event_id = str(uuid.uuid7())
        flow.metadata["agw_event_id"] = event_id
        flow.metadata["agw_hits"] = []
        try:
            env = self.env()
            x = self.exchange(flow, env)
            flow.metadata["agw_x"] = x
            hits = evaluate(self.rules, x, env)
        except Exception as e:
            self._pipeline_failed(flow, "request", e, event_id)
            return
        self._note(self._discover, x, env)
        flow.metadata["agw_hits"] = hits
        flow.metadata["agw_request_hits"] = len(hits)
        d = decide(hits, x.mode)
        if d.enforced:
            flow.metadata["agw_blocked"] = True
            respond(flow, self.request_block(x, d, event_id))
            return
        self._inbound_task(flow, x, env, event_id)

    def _inbound_task(self, flow: http.HTTPFlow, x: Exchange, env: Env, event_id: str) -> None:
        """Boundary stamping (PROJECT_SPEC.md 2.8): an inbound A2A request from lower trust
        carries a trace id the gateway made, and the gateway remembers the trace started
        outside. Message requests are also recorded as tasks, for heuristic correlation."""
        if x.cls.protocol != "a2a" or not a2a_rules.inbound(x) or not x.reply_lower:
            return
        mode = env.policy.correlation["boundary_stamping"]
        tp, made = trace.stamp(mode, flow.request.headers.get("traceparent"))
        if made and tp is not None:
            flow.request.headers["traceparent"] = tp.header()
        x.trace_id = tp.trace_id if tp else None
        x.notes["span_id"] = tp.parent_id if tp else None
        origin = trace.Origin(x.src.zone, x.src.identity, x.service.id, time.monotonic(), event_id)
        if tp is not None and mode != "off":
            self.origins.record(tp.trace_id, origin)
        if out_method(x) in a2a_rules.MESSAGE_METHODS:
            self.tasks.record(origin)

    def _pipeline_failed(
        self, flow: http.HTTPFlow, where: str, e: Exception, event_id: str
    ) -> None:
        hit = self._failure_hit(flow, where, e)
        if hit is not None and self.state.mode == "enforce" and hit.action in BLOCKING:
            flow.metadata["agw_blocked"] = True
            respond(flow, blocks.http_blocked(hit.rule_id, event_id))

    def _failure_hit(self, flow: http.HTTPFlow, where: str, e: Exception) -> Hit | None:
        """AGW-SYS-001 for an inspection failure, handled by sys.on_parse_failure. When even the
        direction is unknown, treat it as lower trust: fail closed."""
        log.exception("%s inspection failed", where)
        x: Exchange | None = flow.metadata.get("agw_x")
        lower = True
        if x is not None:
            lower = x.lower if where == "request" else x.reply_lower
        evidence = {"reason": f"{where} inspection failed: {type(e).__name__}"}
        try:
            env = self.env()
            hit = env.hit(
                "AGW-SYS-001",
                evidence,
                lower=lower,
                action=env.bundle.policy.on_parse_failure.pick(lower),
            )
        except Exception:
            name = "Parse failure or limit hit"
            hit = Hit("AGW-SYS-001", name, "medium", "block", "alert", evidence)
        if hit is not None:
            flow.metadata.setdefault("agw_hits", []).append(hit)
        return hit

    @staticmethod
    def request_block(x: Exchange, d: Decision, event_id: str) -> blocks.Block:
        """The response shape comes from the first hit carrying the decided action."""
        hit = d.primary
        if hit is None:
            raise ValueError("request_block needs a blocking decision")
        ids = [h.rule_id for h in d.hits if h.action in BLOCKING]
        rpc = x.rpc if x.rpc_ok else None
        if hit.response == "mismatch" and rpc is not None:
            return blocks.mismatch(rpc, list(hit.evidence.get("mismatches", [])), event_id)
        if hit.response == "tool_error" and rpc is not None and not rpc.batch:
            reason = str(hit.evidence.get("reason") or hit.name)
            return blocks.tool_error(x.first_id, hit.rule_id, reason, event_id)
        if x.cls.kind in JSONRPC_KINDS:
            return blocks.denied(rpc, ids, event_id, x.trace_id)
        return blocks.http_blocked(hit.rule_id, event_id)

    # --- responses --------------------------------------------------------------------------

    @guarded
    def responseheaders(self, flow: http.HTTPFlow) -> None:
        resp = flow.response
        if resp is None or mime(resp.headers.get("content-type")) != "text/event-stream":
            return
        # Never buffer SSE: the client would stall until the stream ends, and a
        # subscriptions/listen stream never ends. Inspect it when its data moves to lower
        # trust, or when it carries MCP replies (pins, filtering, taint, AGW-FLOW-001).
        keep = self.state.capture
        x: Exchange | None = flow.metadata.get("agw_x")
        inspect = x is not None and (x.cls.kind == "mcp" or x.reply_lower)
        if x is None or not inspect or flow.metadata.get("agw_blocked"):
            recorder = SseRecorder(keep)
            flow.metadata["agw_sse"] = recorder
            resp.stream = recorder
            return
        inspector = SseInspector(
            lambda ev, le: self._sse_event(flow, x, ev, le),
            lambda: self._sse_limit(flow, x),
            keep,
        )
        flow.metadata["agw_sse"] = inspector
        resp.stream = inspector

    def _sse_event(self, flow: http.HTTPFlow, x: Exchange, ev: sse.Event, le: str) -> Verdict:
        """One complete SSE event: the same checks as a buffered reply."""
        try:
            return self._sse_check(flow, x, ev, le)
        except Exception as e:
            # Headers are gone already: a failure can only cut the stream, never replace it.
            hit = self._failure_hit(flow, "response", e)
            if hit is not None and self.state.mode == "enforce" and hit.action in BLOCKING:
                event_id = flow.metadata["agw_event_id"]
                return Verdict(blocks.sse_redacted(None, hit.rule_id, event_id, le), cut=True)
            return CLEAN

    def _sse_check(self, flow: http.HTTPFlow, x: Exchange, ev: sse.Event, le: str) -> Verdict:
        env = self.env()
        event_id: str = flow.metadata["agw_event_id"]
        data = ev.data.encode("utf-8", "surrogatepass")
        parsed = jsonrpc.parse(data) if data.lstrip()[:1] in (b"{", b"[") else None
        reply = None
        if parsed is not None and parsed.ok and not parsed.batch:
            m = parsed.messages[0]
            reply = m if m.kind in ("result", "error") else None
        hits: list[Hit] = []
        message: dict[str, Any] | None = None
        if x.cls.kind == "mcp" and reply is not None and reply.kind == "result":
            review = self._review_reply(x, env, reply, event_id)
            hits += review.hits
            message = review.message
            if review.filtered:
                flow.metadata["agw_filtered"] = review.filtered
        if x.reply_lower and x.cls.kind != "mcp":
            hits += dlp_rules.response_secrets(x, data, env)
            texts = [t for _, t in dlp_rules.body_items(data, parsed)]
            hits += dlp_rules.response_taint(x, texts, env)
        if not hits and message is None:
            return CLEAN
        flow.metadata["agw_hits"] = [*flow.metadata.get("agw_hits", []), *hits]
        d = decide(hits, x.mode)
        if d.enforced and (hit := d.primary) is not None and hit.response == "a2a":
            id_ = reply.id if reply is not None else None
            return Verdict(blocks.sse_redacted(id_, hit.rule_id, event_id, le), cut=True)
        if message is not None:
            # only this event changes; the stream goes on
            body = blocks.dumps(message).decode()
            return Verdict(sse.serialize(body, le, event=ev.event, id=ev.id))
        return CLEAN

    def _sse_limit(self, flow: http.HTTPFlow, x: Exchange) -> bool:
        """An SSE event past 1 MiB (PROJECT_SPEC.md 3.18): AGW-SYS-001; enforce cuts the
        stream, monitor stops inspecting it."""
        env = self.env()
        evidence = {"reason": "SSE event larger than the limit"}
        hit = env.hit("AGW-SYS-001", evidence, lower=x.reply_lower)
        if hit is not None:
            flow.metadata["agw_hits"] = [*flow.metadata.get("agw_hits", []), hit]
        return self.state.mode == "enforce"

    @guarded
    def response(self, flow: http.HTTPFlow) -> None:
        try:
            self._review_response(flow)
        except Exception as e:
            self._pipeline_failed(flow, "response", e, flow.metadata.get("agw_event_id", ""))
        self._log(flow, error=None)

    @guarded
    def error(self, flow: http.HTTPFlow) -> None:
        self._log(flow, error=flow.error.msg if flow.error else "unknown error")

    def _link(self, x: Exchange) -> tuple[str | None, trace.Origin | None]:
        """How an agent's MCP call ties to a task that started outside: by trace, or by a
        recent inbound task to the same agent (heuristic), or not at all."""
        origin = self.origins.get(x.trace_id)
        if origin is not None:
            return "trace", origin
        task = self.tasks.recent(x.src.identity)
        return ("heuristic", task) if task is not None else (None, None)

    def _review_reply(
        self, x: Exchange, env: Env, reply: jsonrpc.Message, event_id: str
    ) -> ReplyReview:
        """An MCP result, buffered or from an SSE event: tools/list pins and filtering,
        tools/call confidentiality, AGW-FLOW-001 and taint."""
        out = ReplyReview()
        method = self._single(x)
        enforce = x.mode == "enforce"
        self._note(self.inventory.mcp_result, self._host(x), method, reply.result)
        if method == "tools/list":
            review = mcp_rules.review_list(x, mcp.parse_result(reply.result), env)
            out.hits += review.hits
            if enforce and (review.remove or review.filtered):
                # Least privilege: the agent never sees tools it may not call.
                out.filtered = sorted(review.filtered)
                out.message = blocks.filter_tools(reply.raw, review.remove | review.filtered)
        elif method == "tools/call" and x.src.kind in ("agent", "unregistered"):
            tool = x.mcp_requests[0].name
            items = flow_rules.result_items(reply.result)
            conf = flow_rules.confidential(env, items)
            if conf is None:
                return out
            link, origin = self._link(x)
            hit = flow_rules.flow(x, env, conf, link, origin, tool)
            if hit is not None:
                out.hits.append(hit)
            if enforce and hit is not None and hit.action in BLOCKING:
                reason = "confidential result in a task that started outside"
                block = blocks.tool_error(reply.id, hit.rule_id, reason, event_id, "Withheld")
                out.message = json.loads(block.body)
            elif self.taint is not None:
                # the agent has the data now: remember it, to catch it on the way out
                source = f"{x.service.id}.{tool}"
                self.taint.register(x.src.identity, [t for _, t in items], source, x.trace_id)
        return out

    def _review_response(self, flow: http.HTTPFlow) -> None:
        x: Exchange | None = flow.metadata.get("agw_x")
        resp = flow.response
        if x is None or resp is None or flow.metadata.get("agw_blocked"):
            return
        if "agw_sse" in flow.metadata:
            return  # streamed: checked event by event in the SSE inspector
        env = self.env()
        body = resp.get_content(strict=False) or b""
        event_id: str = flow.metadata["agw_event_id"]
        hits: list[Hit] = []
        reply: jsonrpc.Message | None = None
        parsed: jsonrpc.Body | None = None
        if x.cls.kind in JSONRPC_KINDS and body.lstrip()[:1] in (b"{", b"["):
            parsed = jsonrpc.parse(body)
            if parsed.ok and not parsed.batch and parsed.messages[0].kind == "result":
                reply = parsed.messages[0]
        review: ReplyReview | None = None
        if x.cls.kind == "mcp" and reply is not None:
            review = self._review_reply(x, env, reply, event_id)
            hits += review.hits
        elif x.cls.kind == "a2a-card" and resp.status_code == 200 and body:
            # 304 has no body: nothing new to compare
            card = self._json(body)
            if isinstance(card, dict):
                found = a2a_rules.review_card(x, card, env)
                hits += found
                peer = a2a_rules.peer_of(x) or self._host(x)
                pinned = (
                    "changed" if found else "pinned" if peer in env.bundle.pins.a2a else "unpinned"
                )
                self._note(self.inventory.card, peer, card, pinned)
        elif x.cls.kind == "a2a-jsonrpc" and reply is not None and reply.result is not None:
            hits += a2a_rules.response_injection(x, reply.result, env)
        if x.cls.kind != "mcp":
            hits += dlp_rules.response_secrets(x, body, env)
            texts = [t for _, t in dlp_rules.body_items(body, parsed)]
            hits += dlp_rules.response_taint(x, texts, env)
        flow.metadata["agw_hits"] = [*flow.metadata.get("agw_hits", []), *hits]
        d = decide(hits, x.mode)
        if x.mode != "enforce":
            return
        if d.enforced and (hit := d.primary) is not None:
            if hit.response == "card":
                flow.metadata["agw_blocked"] = True
                respond(flow, blocks.card_changed(hit.rule_id, event_id))
                return
            if hit.response == "a2a":
                flow.metadata["agw_blocked"] = True
                if reply is not None:
                    respond(flow, blocks.a2a_redacted(reply.id, hit.rule_id, event_id))
                else:
                    respond(flow, blocks.http_blocked(hit.rule_id, event_id))
                return
        if review is not None and review.message is not None:
            if review.filtered:
                flow.metadata["agw_filtered"] = review.filtered
            resp.set_content(blocks.dumps(review.message))  # recomputes Content-Length

    @staticmethod
    def _json(body: bytes) -> Any:
        try:
            value, dups = jsonrpc.loads(body)
        except ValueError:
            return None
        return None if dups else value

    @staticmethod
    def _single(x: Exchange) -> str | None:
        reqs = x.requests
        return reqs[0].method if len(reqs) == 1 and not (x.rpc and x.rpc.batch) else None

    # --- events -----------------------------------------------------------------------------

    def _protocol_fields(self, x: Exchange) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if x.cls.kind == "mcp":
            reqs = x.mcp_requests
            first = reqs[0] if reqs else None
            era = mcp.detect_era(x.headers, first.method if first else None)
            out |= {
                "agw.mcp.era": era.era,
                "agw.mcp.method": first.method if first else None,
                "agw.mcp.name": first.name if first else None,
                "agw.mcp.protocol_version": (
                    (first.protocol_version if first else None)
                    or x.headers.get("mcp-protocol-version")
                ),
                "agw.mcp.client_name": first.client_name if first else None,
            }
        elif x.cls.protocol == "a2a":
            version, _ = a2a.version(x.headers, x.url)
            out |= {
                "agw.a2a.method": out_method(x),
                "agw.a2a.version": version,
                "agw.a2a.binding": a2a.binding(
                    x.path, x.headers.get("content-type"), out_method(x)
                ),
                "agw.a2a.peer": a2a_rules.peer_of(x),
            }
        return out

    def _log(self, flow: http.HTTPFlow, error: str | None) -> None:
        if flow.metadata.get("agw_logged"):
            return
        flow.metadata["agw_logged"] = True
        req, resp = flow.request, flow.response
        x: Exchange | None = flow.metadata.get("agw_x")
        hits: list[Hit] = flow.metadata.get("agw_hits", [])
        mode = x.mode if x is not None else self.state.mode
        d = decide(hits, mode)
        recorder: SseRecorder | SseInspector | None = flow.metadata.get("agw_sse")
        resp_bytes = recorder.bytes if recorder else len(resp.raw_content or b"") if resp else None
        end = resp.timestamp_end if resp and resp.timestamp_end else None
        sni = flow.client_conn.sni
        fields: dict[str, Any] = {}
        reg = self._built[1] if self._built is not None else None
        if reg is not None and self._built is not None:
            src = x.src if x is not None else reg.source(addr(flow.client_conn.peername)[0])
            client, server = flow.client_conn.peername, flow.server_conn.address
            mapped = bool(self._built[0].policy.address_map)
            fields = self._endpoints(reg, src, client, server, sni, mapped)
            fields["agw.tls.mode"] = reg.tls_mode(sni)
        fields["destination.domain"] = sni or req.host_header
        fields |= {
            "event.id": flow.metadata.get("agw_event_id") or str(uuid.uuid7()),
            "event.outcome": "failure" if error or d.enforced else "success",
            "event.duration": int((end - req.timestamp_start) * 1e9) if end else None,
            "url.domain": req.host_header,
            # path only: a query string can carry the very secret a rule just caught
            "url.path": urlsplit(req.path).path,
            "http.request.method": req.method,
            "http.request.body.bytes": len(req.raw_content or b""),
            "http.response.status_code": resp.status_code if resp else None,
            "http.response.mime_type": mime(resp.headers.get("content-type")) if resp else None,
            "http.response.body.bytes": resp_bytes,
            "network.protocol": x.cls.protocol if x is not None else "https",
            "error.message": error,
            "agw.mode": mode,
            "agw.dlp.matches": x.notes.get("dlp") if x is not None else None,
            "agw.mcp.filtered": flow.metadata.get("agw_filtered") or None,
            **rule_fields(hits, d),
            **(self._protocol_fields(x) if x is not None else {}),
            **self._trace_fields(x, req.headers),
        }
        if isinstance(recorder, SseInspector):
            fields["agw.sse.events"] = recorder.events
            fields["agw.sse.replaced"] = recorder.replaced
        if x is not None:
            steps = self._steps(flow, x, hits, fields["event.id"])
            fields |= self._correlate(steps, x.trace_id)
        self.emit(new_event(event_action(x), **fields))
        if self.state.capture:
            self._capture(flow, fields, x, recorder)

    @staticmethod
    def _trace_fields(x: Exchange | None, headers: Any) -> dict[str, str]:
        if x is not None and x.trace_id:
            span = x.notes.get("span_id")
            return {"trace.id": x.trace_id, **({"span.id": span} if span else {})}
        return trace_fields(headers)

    # --- discovery --------------------------------------------------------------------------

    @staticmethod
    def _note(fn: Callable[..., Any], *args: Any) -> None:
        """Inventory bookkeeping: a failure there is logged, never fatal."""
        try:
            fn(*args)
        except Exception:
            log.exception("inventory update failed")

    @staticmethod
    def _host(x: Exchange) -> str:
        return x.sni or x.host or x.dst_ip or "unknown"

    @staticmethod
    def _pin_status(env: Env, server: str) -> str:
        if server not in env.bundle.pins.mcp:
            return "unpinned"
        if any(k.startswith(f"mcp:{server}/") for k in env.state.quarantines()):
            return "quarantined"
        return "pinned"

    def _discover(self, x: Exchange, env: Env) -> None:
        """Who talked to what, registered or not (PROJECT_SPEC.md Phase 10)."""
        inv, host, svc = self.inventory, self._host(x), x.service
        known = svc.id if svc.kind is not None else None
        if a2a_rules.inbound(x):
            inv.peer(x.src.identity, x.src_ip, x.src.kind == "peer", "inbound")
            inv.agent(svc.id, x.dst_ip, True, "a2a")
            if x.src.kind in AGENT_KINDS:  # an unregistered A2A client is an agent too
                inv.agent(x.src.identity, x.src_ip, False, "a2a", svc.id, host)
            return
        if x.src.kind not in AGENT_KINDS:
            return
        llm = host if svc.kind == "llm" else None
        # Servers by registered id; an unregistered MCP server or A2A peer by its host
        server = known or (host if x.cls.protocol in ("mcp", "a2a") else None)
        inv.agent(x.src.identity, x.src_ip, x.src.registered, x.cls.protocol, server, host, llm)
        if x.cls.kind == "mcp":
            registered = svc.kind == "mcp"
            status = self._pin_status(env, svc.id) if registered else "unpinned"
            inv.mcp_server(host, svc.id if registered else None, registered, x.src.identity, status)
        elif x.cls.protocol == "a2a":
            registered = svc.kind == "a2a"
            inv.peer(svc.id if registered else host, host, registered, "outbound")

    # --- incidents --------------------------------------------------------------------------

    @staticmethod
    def _step(
        event_id: str,
        ts: str,
        action: str,
        src: str,
        dst: str,
        hits: list[Hit],
        mode: str,
        trace_id: str | None,
        agent: str | None,
        peer: str | None,
        wall: float | None = None,
    ) -> Step:
        """A step at wall time `wall` (default now), placed on the monotonic clock."""
        d = decide(hits, mode)
        now = time.monotonic()
        at = now if wall is None else now - max(0.0, time.time() - wall)
        return Step(
            event_id=event_id,
            ts=ts,
            action=action,
            src=src,
            dst=dst,
            rules=tuple(dict.fromkeys(h.rule_id for h in hits)),
            decision=d.action,
            enforced=d.enforced,
            would_block=d.would_block,
            severity=severity(hits),
            trace_id=trace_id,
            agent=agent,
            peer=peer,
            at=at,
        )

    def _steps(
        self, flow: http.HTTPFlow, x: Exchange, hits: list[Hit], event_id: str
    ) -> list[Step]:
        """One step per exchange; an inbound A2A task is two: the task coming in and the reply
        going back out, each with its own hits."""
        began = flow.request.timestamp_start
        common = {"mode": x.mode, "trace_id": x.trace_id}
        if a2a_rules.inbound(x):
            n = flow.metadata.get("agw_request_hits", len(hits))
            agent, peer = x.service.id, x.src.identity
            who = {**common, "agent": agent, "peer": peer}
            return [
                self._step(
                    event_id,
                    now_iso(began),
                    event_action(x),
                    peer,
                    agent,
                    hits[:n],
                    wall=began,
                    **who,
                ),
                self._step(event_id, now_iso(), "a2a.reply", agent, peer, hits[n:], **who),
            ]
        dst = x.service.id if x.service.id != "unknown" else (x.host or x.dst_ip or "unknown")
        who = {
            **common,
            "agent": x.src.identity if x.src.kind in ("agent", "unregistered") else None,
            "peer": a2a_rules.peer_of(x),
        }
        return [
            self._step(
                event_id,
                now_iso(began),
                event_action(x),
                x.src.identity,
                dst,
                hits,
                wall=began,
                **who,
            )
        ]

    def _correlate(self, steps: list[Step], trace_id: str | None) -> dict[str, Any]:
        """Feed the incident tracker; the event gets the incident id when it joins one."""
        try:
            agent = next((s.agent for s in steps if s.agent), None)
            task = self.tasks.recent(agent) if agent else None
            inc: Incident | None = self.incidents.observe(steps, self.origins.get(trace_id), task)
        except Exception:  # correlation must never cost the event
            log.exception("incident tracking failed")
            return {}
        if inc is None:
            return {}
        return {"agw.incident.id": inc.id, "agw.correlation.method": inc.method}

    def _capture(
        self,
        flow: http.HTTPFlow,
        fields: dict[str, Any],
        x: Exchange | None,
        recorder: SseRecorder | None,
    ) -> None:
        req, resp = flow.request, flow.response
        first = x.requests[0] if x is not None and x.requests else None
        params = first.params if first is not None and isinstance(first.params, dict) else {}
        name = params.get("name") or params.get("uri")
        meta = {
            "protocol": fields["network.protocol"],
            "sni": fields.get("tls.client.server_name"),
            "tls_mode": fields.get("agw.tls.mode"),
            "src": fields.get("agw.src.identity"),
            "dst": fields.get("agw.dst.service"),
            "jsonrpc_method": first.method if first is not None else None,
            "mcp_name": req.headers.get("mcp-name") or (name if isinstance(name, str) else None),
        }
        request = {
            "method": req.method,
            "host": req.host_header,
            "path": req.path,
            "http_version": req.http_version,
            "headers": [[k, v] for k, v in req.headers.items(multi=True)],
            **capture.body(req.raw_content),
        }
        response = None
        if resp is not None:
            response = {
                "status_code": resp.status_code,
                "reason": resp.reason,
                "http_version": resp.http_version,
                "headers": [[k, v] for k, v in resp.headers.items(multi=True)],
                **(capture.body(None) if recorder else capture.body(resp.raw_content)),
            }
        chunks = recorder.chunks if recorder else None
        capture.write(
            self.capture_dir,
            capture.record(meta=meta, request=request, response=response, sse_chunks=chunks),
            flow.id,
        )


addons = [Gateway.from_env()]
