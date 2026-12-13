"""The mitmproxy addon, observe-only (PROJECT_SPEC.md Phase 6 task 3).

One event per exchange, a tls.passthrough event per passed-through connection and a tls.failed
event per client that rejects the proxy's certificate. No policy yet: every decision is allow.
"""

import functools
import json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mitmproxy import http, tls

from agw import addressing
from agw.gateway import capture
from agw.gateway.context import Registry, lab_registry
from agw.gateway.events import EventWriter, new_event
from agw.gateway.state import GatewayState
from agw.paths import CONTAINER_ADDRESSING, READY_FILE, STATE_DIR

log = logging.getLogger(__name__)

LOG_DIR = Path("/var/log/agw")
EVENTS_FILE = LOG_DIR / "events.jsonl"
CAPTURE_DIR = LOG_DIR / "capture"
TRACEPARENT = re.compile(r"^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")
A2A_CARD_PATH = "/.well-known/agent-card.json"
A2A_METHOD = re.compile(r"^[A-Z][A-Za-z]+$")  # SendMessage, GetTask: PascalCase


def addr(a: Any) -> tuple[str | None, int | None]:
    if not a:
        return None, None
    return str(a[0]), int(a[1])


def mime(content_type: str | None) -> str | None:
    return content_type.split(";", 1)[0].strip().lower() if content_type else None


def jsonrpc_summary(raw: bytes | None) -> tuple[str | None, str | None]:
    """(method, params.name) of a JSON-RPC request body, when it is one. Phase 7 parses fully."""
    if not raw or raw.lstrip()[:1] not in (b"{", b"["):
        return None, None
    try:
        msg = json.loads(raw)
    except ValueError:
        return None, None
    if isinstance(msg, list):
        msg = msg[0] if msg else {}
    if not isinstance(msg, dict):
        return None, None
    method = msg.get("method") if isinstance(msg.get("method"), str) else None
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    name = params.get("name") or params.get("uri")
    return method, name if isinstance(name, str) else None


def guess_protocol(path: str, headers: Any, method: str | None) -> str:
    """Phase 6 guess for events; Phase 7's classify.py replaces it."""
    if "mcp-method" in headers or path.split("?", 1)[0].endswith("/mcp"):
        return "mcp"
    if "a2a-version" in headers or path.split("?", 1)[0] == A2A_CARD_PATH:
        return "a2a"
    if method and A2A_METHOD.match(method):
        return "a2a"
    return "https"


def trace_fields(headers: Any) -> dict[str, str]:
    m = TRACEPARENT.match(headers.get("traceparent", "").strip().lower())
    return {"trace.id": m.group(1), "span.id": m.group(2)} if m else {}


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


class Gateway:
    def __init__(
        self,
        registry: Registry | None = None,
        events_file: Path = EVENTS_FILE,
        state_dir: Path = STATE_DIR,
        capture_dir: Path = CAPTURE_DIR,
        ready_file: Path | None = READY_FILE,
    ) -> None:
        self._registry = registry
        self.writer = EventWriter(events_file)
        self.state = GatewayState(state_dir)
        self.capture_dir = capture_dir
        self.ready_file = ready_file

    @property
    def registry(self) -> Registry:
        if self._registry is None:
            self._registry = lab_registry(addressing.load(CONTAINER_ADDRESSING))
        return self._registry

    def emit(self, flat: dict[str, Any]) -> None:
        try:
            self.writer.write(flat)
        except Exception:  # the event file must never take the proxy down
            log.exception("cannot write event %s", flat.get("event.action"))

    # --- lifecycle --------------------------------------------------------------------------

    def running(self) -> None:
        self.writer.open()
        _ = self.registry  # fail at start, not on the first flow, if addressing is broken
        self.emit(new_event("agw.start", **{"agw.mode": self.state.mode}))
        if self.ready_file is not None:
            self.ready_file.parent.mkdir(parents=True, exist_ok=True)
            self.ready_file.touch()

    def done(self) -> None:
        self.writer.close()

    # --- TLS --------------------------------------------------------------------------------

    def _endpoints(self, client_addr: Any, server_addr: Any, sni: str | None) -> dict[str, Any]:
        sip, sport = addr(client_addr)
        dip, dport = addr(server_addr)
        src = self.registry.source(sip)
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
            "agw.dst.service": self.registry.service(sni, dip),
            "agw.dst.zone": self.registry.zone(dip),
            "agw.mode": self.state.mode,
        }

    @guarded
    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        sni = data.client_hello.sni
        client, server = data.context.client, data.context.server
        src = self.registry.source(addr(client.peername)[0])
        if not self.registry.may_passthrough(sni, src.identity):
            return
        # Decided before any HTTP: from here the gateway only relays bytes.
        data.ignore_connection = True
        fields = self._endpoints(client.peername, server.address, sni)
        self.emit(
            new_event(
                "tls.passthrough",
                **fields,
                **{
                    "event.outcome": "success",
                    "network.protocol": "https",
                    "agw.tls.mode": "passthrough",
                    "agw.decision": "allow",
                },
            )
        )

    @guarded
    def tls_failed_client(self, data: tls.TlsData) -> None:
        conn = data.conn
        fields = self._endpoints(conn.peername, data.context.server.address, conn.sni)
        self.emit(
            new_event(
                "tls.failed",
                **fields,
                **{
                    "event.outcome": "failure",
                    "event.type": ["connection"],
                    "error.message": conn.error,
                    "agw.tls.mode": self.registry.tls_mode(conn.sni),
                },
            )
        )

    # --- HTTP -------------------------------------------------------------------------------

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
        self._exchange(flow, error=None)

    @guarded
    def error(self, flow: http.HTTPFlow) -> None:
        self._exchange(flow, error=flow.error.msg if flow.error else "unknown error")

    def _exchange(self, flow: http.HTTPFlow, error: str | None) -> None:
        if flow.metadata.get("agw_logged"):
            return
        flow.metadata["agw_logged"] = True
        req, resp = flow.request, flow.response
        sni = flow.client_conn.sni
        method, name = jsonrpc_summary(req.raw_content)
        protocol = guess_protocol(req.path, req.headers, method)
        recorder: SseRecorder | None = flow.metadata.get("agw_sse")
        resp_bytes = recorder.bytes if recorder else len(resp.raw_content or b"") if resp else None
        end = resp.timestamp_end if resp and resp.timestamp_end else None
        fields = self._endpoints(flow.client_conn.peername, flow.server_conn.address, sni)
        fields["destination.domain"] = sni or req.host_header
        fields |= {
            "event.outcome": "failure" if error else "success",
            "event.duration": int((end - req.timestamp_start) * 1e9) if end else None,
            "url.domain": req.host_header,
            "url.path": req.path,
            "http.request.method": req.method,
            "http.request.body.bytes": len(req.raw_content or b""),
            "http.response.status_code": resp.status_code if resp else None,
            "http.response.mime_type": mime(resp.headers.get("content-type")) if resp else None,
            "http.response.body.bytes": resp_bytes,
            "network.protocol": protocol,
            "error.message": error,
            "agw.tls.mode": self.registry.tls_mode(sni),
            "agw.decision": "allow",
            "agw.would_block": False,
            "agw.rules": [],
            "agw.jsonrpc.method": method,
            **trace_fields(req.headers),
        }
        self.emit(new_event("http.request", **fields))
        if self.state.capture:
            self._capture(flow, fields, method, name, recorder)

    def _capture(
        self,
        flow: http.HTTPFlow,
        fields: dict[str, Any],
        method: str | None,
        name: str | None,
        recorder: SseRecorder | None,
    ) -> None:
        req, resp = flow.request, flow.response
        meta = {
            "protocol": fields["network.protocol"],
            "sni": fields["tls.client.server_name"],
            "tls_mode": fields["agw.tls.mode"],
            "src": fields["agw.src.identity"],
            "dst": fields["agw.dst.service"],
            "jsonrpc_method": method,
            "mcp_name": req.headers.get("mcp-name") or name,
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
