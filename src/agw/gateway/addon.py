"""The mitmproxy addon (PROJECT_SPEC.md 3.9): identify, classify, evaluate every rule, decide,
enforce, and write one event per exchange.

Requests are decided in the `request` hook, before anything goes upstream (lazy connection
strategy). Responses are reviewed in `response`: tools/list pins and filtering, Agent Cards,
A2A replies. A failure inside the pipeline is AGW-SYS-001 and fails closed toward lower trust.
"""

import functools
import logging
import re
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
from agw.gateway.events import EventWriter, new_event
from agw.gateway.parsers import a2a, jsonrpc, mcp
from agw.gateway.parsers.classify import classify
from agw.gateway.parsers.headers import Headers
from agw.gateway.policy.actions import BLOCKING
from agw.gateway.policy.engine import Decision, Env, Exchange, Hit, Rule, decide, evaluate
from agw.gateway.policy.loader import Bundle, PolicyStore
from agw.gateway.rules import REQUEST_RULES, discovery
from agw.gateway.rules import a2a as a2a_rules
from agw.gateway.rules import dlp as dlp_rules
from agw.gateway.rules import mcp as mcp_rules
from agw.gateway.rules import tls as tls_rules
from agw.gateway.state import GatewayState
from agw.paths import CONTAINER_ADDRESSING, CONTAINER_POLICY_DIR, READY_FILE, STATE_DIR

log = logging.getLogger(__name__)

LOG_DIR = Path("/var/log/agw")
EVENTS_FILE = LOG_DIR / "events.jsonl"
CAPTURE_DIR = LOG_DIR / "capture"
TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
JSONRPC_KINDS = frozenset({"mcp", "a2a-jsonrpc"})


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


class Gateway:
    def __init__(
        self,
        policy_dir: Path = CONTAINER_POLICY_DIR,
        events_file: Path = EVENTS_FILE,
        state_dir: Path = STATE_DIR,
        capture_dir: Path = CAPTURE_DIR,
        ready_file: Path | None = READY_FILE,
        addressing_file: Path = CONTAINER_ADDRESSING,
        rules: tuple[Rule, ...] = REQUEST_RULES,
    ) -> None:
        self.store = PolicyStore(
            policy_dir, state_dir / statelib.OVERLAY, state_dir / statelib.RELOAD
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

    def env(self) -> Env:
        """The current policy and the registry built from it (rebuilt after a reload)."""
        bundle = self.store.current()
        if self._built is None or self._built[0] is not bundle:
            if self._lab is None:
                self._lab = addressing.load(self.addressing_file)
            self._built = (bundle, context.build(bundle.policy, self._lab))
        self.state.default_mode = bundle.policy.mode_default
        return Env(bundle, self._built[1], self.state)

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
        # Fail at start, not on the first flow: a broken policy or addressing file leaves the
        # ready marker unset, so lab-up reports it.
        env = self.env()
        fields = {"agw.mode": self.state.mode, "agw.policy.overlay": env.bundle.overlay}
        self.emit(new_event("agw.start", **fields))
        if self.ready_file is not None:
            self.ready_file.parent.mkdir(parents=True, exist_ok=True)
            self.ready_file.touch()

    def done(self) -> None:
        self.writer.close()

    def client_disconnected(self, client: connection.Client) -> None:
        self._denied.discard(client.id)

    # --- TLS --------------------------------------------------------------------------------

    def _endpoints(
        self, reg: Registry, src: Peer, client_addr: Any, server_addr: Any, sni: str | None
    ) -> dict[str, Any]:
        sip, sport = addr(client_addr)
        dip, dport = addr(server_addr)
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
        src = reg.source(ip)
        allowed = reg.may_passthrough(sni, src.identity)
        if not allowed and not reg.is_passthrough_sni(sni):
            if not self.state.temp_passthrough(ip, sni):
                return  # decrypt (or inbound inspection)
            allowed = True
        # Decided before any HTTP: from here the gateway only relays bytes. A passthrough-only
        # name is never decrypted, whoever asks for it.
        data.ignore_connection = True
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
        fields = self._endpoints(reg, src, client.peername, server.address, sni)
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

    @guarded
    def tls_failed_client(self, data: tls.TlsData) -> None:
        env = self.env()
        conn = data.conn
        ip = addr(conn.peername)[0]
        src = env.registry.source(ip)
        mode = self.state.mode
        hit = tls_rules.client_rejected(env, src, ip, conn.sni, enforce=mode == "enforce")
        d = decide([hit], mode)
        server = data.context.server.address
        fields = self._endpoints(env.registry, src, conn.peername, server, conn.sni)
        self.emit(
            new_event(
                "tls.failed",
                **fields,
                **rule_fields(d.hits, d)
                | {
                    "event.outcome": "failure",
                    "event.type": ["connection", "denied" if d.enforced else "allowed"],
                    "error.message": conn.error,
                    "agw.tls.mode": env.registry.tls_mode(conn.sni),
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
        dst_ip, dst_port = addr(flow.server_conn.address)
        sni = flow.client_conn.sni
        host = host_of(req.host_header)
        dst_zone = reg.zone(dst_ip)
        headers = Headers.of(req.headers.items(multi=True))
        body = req.get_content(strict=False)
        return Exchange(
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
            trace_id=trace_fields(req.headers).get("trace.id"),
        )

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
        flow.metadata["agw_hits"] = hits
        d = decide(hits, x.mode)
        if d.enforced:
            flow.metadata["agw_blocked"] = True
            respond(flow, self.request_block(x, d, event_id))

    def _pipeline_failed(
        self, flow: http.HTTPFlow, where: str, e: Exception, event_id: str
    ) -> None:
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
        if hit is None:
            return
        flow.metadata.setdefault("agw_hits", []).append(hit)
        if self.state.mode == "enforce" and hit.action in BLOCKING:
            flow.metadata["agw_blocked"] = True
            respond(flow, blocks.http_blocked(hit.rule_id, event_id))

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
        if resp is not None and mime(resp.headers.get("content-type")) == "text/event-stream":
            # Never buffer SSE: the client would stall until the stream ends.
            recorder = SseRecorder(keep=self.state.capture)
            flow.metadata["agw_sse"] = recorder
            resp.stream = recorder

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

    def _review_response(self, flow: http.HTTPFlow) -> None:
        x: Exchange | None = flow.metadata.get("agw_x")
        resp = flow.response
        if x is None or resp is None or flow.metadata.get("agw_blocked"):
            return
        if "agw_sse" in flow.metadata:
            return  # streamed: the SSE inspector arrives in Phase 9
        env = self.env()
        body = resp.get_content(strict=False) or b""
        event_id: str = flow.metadata["agw_event_id"]
        hits: list[Hit] = []
        reply: jsonrpc.Message | None = None
        if x.cls.kind in JSONRPC_KINDS and body.lstrip()[:1] in (b"{", b"["):
            parsed = jsonrpc.parse(body)
            if parsed.ok and not parsed.batch and parsed.messages[0].kind == "result":
                reply = parsed.messages[0]
        review: mcp_rules.ListReview | None = None
        if x.cls.kind == "mcp" and reply is not None and self._single(x) == "tools/list":
            review = mcp_rules.review_list(x, mcp.parse_result(reply.result), env)
            hits += review.hits
        elif x.cls.kind == "a2a-card" and resp.status_code == 200 and body:
            # 304 has no body: nothing new to compare
            card = self._json(body)
            if isinstance(card, dict):
                hits += a2a_rules.review_card(x, card, env)
        elif x.cls.kind == "a2a-jsonrpc" and reply is not None and reply.result is not None:
            hits += a2a_rules.response_injection(x, reply.result, env)
        if x.cls.kind != "mcp":
            hits += dlp_rules.response_secrets(x, body, env)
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
        if review is not None and reply is not None and (review.remove or review.filtered):
            # Least privilege: the agent never sees tools it may not call.
            flow.metadata["agw_filtered"] = sorted(review.filtered)
            message = blocks.filter_tools(reply.raw, review.remove | review.filtered)
            resp.set_content(blocks.dumps(message))  # recomputes Content-Length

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
        recorder: SseRecorder | None = flow.metadata.get("agw_sse")
        resp_bytes = recorder.bytes if recorder else len(resp.raw_content or b"") if resp else None
        end = resp.timestamp_end if resp and resp.timestamp_end else None
        sni = flow.client_conn.sni
        fields: dict[str, Any] = {}
        reg = self._built[1] if self._built is not None else None
        if reg is not None:
            src = x.src if x is not None else reg.source(addr(flow.client_conn.peername)[0])
            client, server = flow.client_conn.peername, flow.server_conn.address
            fields = self._endpoints(reg, src, client, server, sni)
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
            **trace_fields(req.headers),
        }
        self.emit(new_event(event_action(x), **fields))
        if self.state.capture:
            self._capture(flow, fields, x, recorder)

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


addons = [Gateway()]
