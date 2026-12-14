"""Gateway addon tests: the real lab policy, pins and addressing, fabricated mitmproxy flows.
No proxy, no network."""

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import http
from mitmproxy.test import tflow

from agw import addressing
from agw.gateway.addon import Gateway
from agw.gateway.state import write_mode
from agw.paths import POLICY_DIR

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
TP = f"00-{TRACE}-00f067aa0ba902b7-01"
CURRENT = "2026-07-28"

HOSTS = {
    "tickets": "tickets.corp.internal",
    "kb": "kb.corp.internal",
    "weather": "weather.mcp.example",
    "fieldops": "fieldops.partner.example",
    "collector": "collector.example",
    "shadow": "notes.mcp.example",
    "agent1": "agent1.corp.internal",
}


def node_ip(name: str) -> str:
    lab = addressing.load()
    return str(next(n for n in lab.nodes if n.name == name or n.dns == HOSTS.get(name)).address.ip)


@pytest.fixture
def make_gw(tmp_path: Path) -> Callable[..., Gateway]:
    def make(
        mode: str = "enforce", policy_dir: Path = POLICY_DIR, profile: str | None = None
    ) -> Gateway:
        state = tmp_path / "state"
        write_mode(state, mode)
        g = Gateway(
            policy_dir=policy_dir,
            events_file=tmp_path / "log" / "events.jsonl",
            incidents_file=tmp_path / "log" / "incidents.jsonl",
            state_dir=state,
            capture_dir=tmp_path / "log" / "capture",
            ready_file=tmp_path / "run" / "ready",
            addressing_file=addressing.DEFAULT_PATH,
            profile=profile,
        )
        g.running()
        return g

    return make


@pytest.fixture
def gw(make_gw: Callable[..., Gateway]) -> Gateway:
    return make_gw("enforce")


def events(g: Gateway) -> list[dict[str, Any]]:
    g.writer.close()
    lines = g.writer.path.read_text().splitlines()
    g.writer._f = g.writer.path.open("a", buffering=1)  # keep writing after a peek
    return [json.loads(ln) for ln in lines]


def flow(
    src: str = "agent1",
    dst: str = "kb",
    path: str = "/mcp",
    body: Any = None,
    raw: bytes | None = None,
    headers: dict[str, str] | None = None,
    method: str = "POST",
    sni: str | None = None,
    host: str | None = None,
    dst_ip: str | None = None,
) -> http.HTTPFlow:
    f = tflow.tflow()
    f.request.timestamp_start = time.time()  # steps are ordered by it
    name = sni or HOSTS[dst]
    f.client_conn.peername = (node_ip(src), 40000)
    f.client_conn.sni = name
    f.server_conn.address = (dst_ip or node_ip(dst), 443)
    f.request.scheme = "https"
    f.request.host = name
    f.request.port = 443
    f.request.headers.clear()
    f.request.headers["host"] = host or name
    f.request.path = path
    f.request.method = method
    if raw is not None:
        f.request.content = raw
    elif body is not None:
        f.request.content = json.dumps(body).encode()
    else:
        f.request.content = b""
    if body is not None or raw is not None:
        f.request.headers["content-type"] = "application/json"
    for k, v in (headers or {}).items():
        f.request.headers[k] = v
    return f


def mcp_body(method: str, params: dict[str, Any] | None = None, id_: Any = 1) -> dict[str, Any]:
    meta = {
        "io.modelcontextprotocol/protocolVersion": CURRENT,
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "method": method,
        "params": {**(params or {}), "_meta": meta},
    }


def mcp_flow(
    src: str,
    dst: str,
    method: str,
    params: dict[str, Any] | None = None,
    id_: Any = 1,
    headers: dict[str, str] | None = None,
) -> http.HTTPFlow:
    h = {"MCP-Protocol-Version": CURRENT, "Mcp-Method": method}
    name = (params or {}).get("name")
    if name:
        h["Mcp-Name"] = name
    return flow(src, dst, body=mcp_body(method, params, id_), headers=h | (headers or {}))


def a2a_message(text: str, method: str = "SendMessage", id_: Any = "1") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "method": method,
        "params": {
            "message": {"messageId": "m1", "role": "ROLE_USER", "parts": [{"text": text}]},
            "configuration": {"acceptedOutputModes": ["text/plain"]},
        },
    }


def reply(f: http.HTTPFlow, body: Any, status: int = 200, ctype: str = "application/json") -> None:
    """Give the flow an upstream response, as if the server answered."""
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    f.response = http.Response.make(status, data, {"content-type": ctype})


def run(g: Gateway, f: http.HTTPFlow, answer: Any = None) -> http.HTTPFlow:
    """request hook; the upstream answer unless the gateway already answered; response hook."""
    g.request(f)
    if f.response is None:
        reply(f, answer if answer is not None else {"jsonrpc": "2.0", "id": 1, "result": {}})
    g.responseheaders(f)
    g.response(f)
    return f


def last(g: Gateway) -> dict[str, Any]:
    return events(g)[-1]
