"""Shared plumbing for the lab services (PROJECT_SPEC.md Phase 4 task 1).

Every service is an ASGI app served by uvicorn over TLS with the node's chain file, logs one JSON
line per request (protocol headers and trace context, never bodies) and writes what reached it to
a JSON Lines sink that the corpus scorer reads.
"""

import datetime as dt
import json
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agw.paths import ETC_AGW, OPT_AGW, STATE_DIR, VAR_LIB_AGW

MAX_LOGGED_BODY = 4 * 1024 * 1024  # MCP's own request limit; larger bodies are not parsed for logs


@dataclass(frozen=True)
class Settings:
    """Where a service finds its data and writes its records. Defaults are the container paths."""

    sink_dir: Path = VAR_LIB_AGW / "sinks"
    state_dir: Path = STATE_DIR
    data_dir: Path = OPT_AGW / "data"
    kb_dir: Path = OPT_AGW / "kb"
    log_dir: Path = Path("/var/log/agw-svc")
    tls_dir: Path = ETC_AGW / "tls"
    server_name: str = ""  # the service's lab DNS name, for the MCP host allowlist
    bind: str = "0.0.0.0"  # noqa: S104 - the node's only interface is its lab link
    port: int = 443


def now_iso() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Sink:
    """Append-only JSON Lines record of what reached a service."""

    def __init__(self, sink_dir: Path, service: str) -> None:
        self.path = sink_dir / f"{service}.jsonl"
        self.service = service

    def write(self, record: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"ts": now_iso(), "service": self.service, **record}, sort_keys=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": now_iso(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        out.update(getattr(record, "fields", {}))
        return json.dumps(out, sort_keys=True)


def setup_logging(service: str, log_dir: Path) -> logging.Logger:
    log_dir.mkdir(parents=True, exist_ok=True)
    formatter = JsonFormatter()
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(logging.INFO)
    for handler in (
        logging.FileHandler(log_dir / f"{service}.log"),
        logging.StreamHandler(sys.stderr),
    ):
        handler.setFormatter(formatter)
        root.addHandler(handler)
    return logging.getLogger(f"agw.svc.{service}")


def _jsonrpc_summary(body: bytes) -> dict[str, Any]:
    """Method and trace context from a JSON-RPC body, for the request log."""
    if not body or len(body) > MAX_LOGGED_BODY:
        return {}
    try:
        msg = json.loads(body)
    except ValueError:
        return {"jsonrpc_parse_error": True}
    if not isinstance(msg, dict):
        return {"jsonrpc_batch": isinstance(msg, list)}
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    out: dict[str, Any] = {"jsonrpc_method": msg.get("method")}
    if "traceparent" in meta:
        out["meta_traceparent"] = meta["traceparent"]
    client = meta.get("io.modelcontextprotocol/clientInfo")
    if isinstance(client, dict):
        out["client_info"] = f"{client.get('name')}/{client.get('version')}"
    return out


class RequestLog:
    """ASGI middleware: one log line per HTTP request with protocol headers, trace context and the
    response status and content type. Bodies are read for their JSON-RPC envelope only."""

    HEADERS = {
        "mcp-protocol-version": "mcp_protocol_version",
        "mcp-method": "mcp_method",
        "mcp-name": "mcp_name",
        "a2a-version": "a2a_version",
        "traceparent": "traceparent",
        "user-agent": "user_agent",
    }

    def __init__(self, app: ASGIApp, log: logging.Logger) -> None:
        self.app = app
        self.log = log

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        chunks: list[bytes] = []
        size = 0
        disconnected: Message | None = None
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                disconnected = message
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                if disconnected is not None:
                    return disconnected
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        fields: dict[str, Any] = {
            "http_method": scope["method"],
            "path": scope["path"],
            **{name: headers[h] for h, name in self.HEADERS.items() if h in headers},
            **_jsonrpc_summary(body),
        }

        async def logged_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                resp = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in message.get("headers", [])
                }
                fields["status"] = message["status"]
                fields["content_type"] = resp.get("content-type", "")
                self.log.info("request", extra={"fields": fields})
            await send(message)

        await self.app(scope, replay, logged_send)


def transport_security(host: str) -> TransportSecuritySettings:
    # Without the host in allowed_hosts the MCP app answers 421 to everything that is not localhost.
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[host, f"{host}:*"],
        allowed_origins=[f"https://{host}"],
    )


def add_health_route(server: MCPServer, name: str) -> None:
    @server.custom_route("/", methods=["GET"])
    async def health(_: Request) -> PlainTextResponse:
        return PlainTextResponse(f"{name} ok\n")


def mcp_asgi(server: MCPServer, host: str) -> ASGIApp:
    """Streamable HTTP app at /mcp with the lab host allowlisted. Call once per server."""
    add_health_route(server, server.name or "mcp")
    return server.streamable_http_app(
        streamable_http_path="/mcp", transport_security=transport_security(host)
    )


def serve(app: ASGIApp, settings: Settings) -> None:
    uvicorn.run(
        app,
        host=settings.bind,
        port=settings.port,
        # The chain file (leaf then Services CA): with the leaf alone clients cannot reach the root.
        ssl_certfile=str(settings.tls_dir / "server-chain.pem"),
        ssl_keyfile=str(settings.tls_dir / "server.key"),
        log_config=None,
        access_log=False,
    )
