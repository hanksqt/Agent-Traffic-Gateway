"""Rule tests: the lab policy, pins and addressing, and exchanges built without mitmproxy."""

import json
from pathlib import Path
from typing import Any

import pytest

from agw import addressing
from agw.gateway import context
from agw.gateway.context import host_of
from agw.gateway.parsers.classify import classify
from agw.gateway.parsers.headers import Headers
from agw.gateway.policy import loader
from agw.gateway.policy.engine import Env, Exchange
from agw.gateway.state import GatewayState
from agw.paths import POLICY_DIR

LAB = addressing.load()
BUNDLE = loader.load_bundle(POLICY_DIR)
HOSTS = {
    "tickets": "tickets.corp.internal",
    "kb": "kb.corp.internal",
    "weather": "weather.mcp.example",
    "fieldops": "fieldops.partner.example",
    "collector": "collector.example",
    "shadow": "notes.mcp.example",
    "agent1": "agent1.corp.internal",
}
CURRENT = "2026-07-28"


def ip(name: str) -> str:
    host = HOSTS.get(name)
    return str(next(n for n in LAB.nodes if n.name == name or n.dns == host).address.ip)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(BUNDLE, context.build(BUNDLE.policy, LAB), GatewayState(tmp_path / "state"))


def ex(
    env: Env,
    src: str,
    dst: str,
    *,
    body: Any = None,
    raw: bytes | None = None,
    headers: dict[str, str] | None = None,
    method: str = "POST",
    path: str = "/mcp",
    sni: str | None = None,
    host: str | None = None,
    dst_ip: str | None = None,
    mode: str = "enforce",
) -> Exchange:
    reg = env.registry
    name = sni or HOSTS[dst]
    h = {"host": host or name, **({"content-type": "application/json"} if body or raw else {})}
    hdrs = Headers.of({**h, **(headers or {})})
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
    src_peer = reg.source(ip(src))
    d_ip = dst_ip or ip(dst)
    dst_zone = reg.zone(d_ip)
    url = f"https://{name}{path}"
    return Exchange(
        mode=mode,
        src=src_peer,
        src_ip=ip(src),
        dst_ip=d_ip,
        dst_port=443,
        sni=name,
        host=host_of(host or name),
        service=reg.service(name, d_ip),
        dst_zone=dst_zone,
        lower=env.policy.lower(src_peer.zone, dst_zone),
        reply_lower=env.policy.lower(dst_zone, src_peer.zone),
        method=method,
        url=url,
        path=path,
        headers=hdrs,
        body=data,
        cls=classify(method, url, hdrs, data),
    )


def mcp_body(method: str, params: dict[str, Any] | None = None, id_: Any = 1) -> dict[str, Any]:
    meta = {
        "io.modelcontextprotocol/protocolVersion": CURRENT,
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
    }
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "method": method,
        "params": {**(params or {}), "_meta": meta},
    }


def mcp(
    env: Env, src: str, dst: str, method: str, params: dict[str, Any] | None = None, **kw: Any
) -> Exchange:
    headers = {"MCP-Protocol-Version": CURRENT, "Mcp-Method": method}
    if params and "name" in params:
        headers["Mcp-Name"] = params["name"]
    headers |= kw.pop("headers", {})
    return ex(env, src, dst, body=mcp_body(method, params), headers=headers, **kw)


def a2a(
    env: Env, src: str, dst: str, text: str, version: str | None = "1.0", **kw: Any
) -> Exchange:
    body = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": "SendMessage",
        "params": {"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": text}]}},
    }
    headers = {"A2A-Version": version} if version else {}
    return ex(env, src, dst, body=body, headers=headers, path=kw.pop("path", "/"), **kw)


def ids(hits: Any) -> list[str]:
    return [h.rule_id for h in hits if h is not None]
