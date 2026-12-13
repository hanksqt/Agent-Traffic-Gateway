"""The observe-only addon driven by mitmproxy's own test flows. No proxy, no network."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mitmproxy import http, options, tls
from mitmproxy.proxy.context import Context
from mitmproxy.test import tflow

from agw import addressing
from agw.gateway.addon import Gateway, SseRecorder
from agw.gateway.context import lab_registry
from agw.gateway.events import get
from agw.gateway.state import set_capture, write_mode

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
TP = f"00-{TRACE}-00f067aa0ba902b7-01"


@pytest.fixture
def gw(tmp_path: Path) -> Gateway:
    write_mode(tmp_path / "state", "monitor")
    g = Gateway(
        registry=lab_registry(addressing.load()),
        events_file=tmp_path / "log" / "events.jsonl",
        state_dir=tmp_path / "state",
        capture_dir=tmp_path / "log" / "capture",
        ready_file=tmp_path / "run" / "ready",
    )
    g.running()
    return g


def events(g: Gateway) -> list[dict[str, Any]]:
    g.writer.close()
    lines = g.writer.path.read_text().splitlines()
    g.writer._f = g.writer.path.open("a", buffering=1)  # keep writing after a peek
    return [json.loads(ln) for ln in lines]


def flow(
    src: str = "10.10.1.2",
    dst: str = "10.20.2.2",
    sni: str = "kb.corp.internal",
    path: str = "/mcp",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    resp_type: str = "application/json",
) -> http.HTTPFlow:
    f = tflow.tflow(resp=True)
    f.client_conn.peername = (src, 40000)
    f.client_conn.sni = sni
    f.server_conn.address = (dst, 443)
    f.request.host = sni
    f.request.headers["host"] = sni
    f.request.path = path
    f.request.method = "POST"
    f.request.content = json.dumps(body or {}).encode()
    for k, v in (headers or {}).items():
        f.request.headers[k] = v
    f.response.headers["content-type"] = resp_type
    return f


def test_start_event_ready_and_rotation(tmp_path: Path, gw: Gateway) -> None:
    assert (tmp_path / "run" / "ready").exists()
    first = events(gw)
    assert [get(e, "event.action") for e in first] == ["agw.start"]
    assert get(first[0], "agw.mode") == "monitor"
    gw.done()
    again = Gateway(
        registry=gw.registry,
        events_file=gw.writer.path,
        state_dir=tmp_path / "state",
        ready_file=None,
    )
    again.running()
    rotated = list(gw.writer.path.parent.glob("events-*.jsonl"))
    assert len(rotated) == 1 and len(events(again)) == 1


def test_mcp_exchange_event(gw: Gateway) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_doc"}}
    f = flow(body=body, headers={"Mcp-Method": "tools/call", "traceparent": TP})
    gw.response(f)
    gw.error(f)  # a late error after the response must not log the exchange twice
    e = events(gw)[-1]
    assert len(events(gw)) == 2
    assert get(e, "event.action") == "http.request" and get(e, "event.outcome") == "success"
    assert get(e, "agw.src.identity") == "agent1" and get(e, "agw.src.zone") == "corp-agents"
    assert get(e, "agw.src.registered") is True
    assert get(e, "agw.dst.service") == "kb" and get(e, "agw.dst.zone") == "corp-tools"
    assert get(e, "agw.tls.mode") == "decrypt" and get(e, "network.protocol") == "mcp"
    assert get(e, "tls.client.server_name") == "kb.corp.internal"
    assert get(e, "trace.id") == TRACE and get(e, "span.id") == "00f067aa0ba902b7"
    assert get(e, "agw.jsonrpc.method") == "tools/call"
    assert get(e, "agw.decision") == "allow" and get(e, "agw.would_block") is False
    assert get(e, "http.response.status_code") == 200
    assert get(e, "http.response.mime_type") == "application/json"
    assert get(e, "event.id") and get(e, "observer.name") == "agw"


def test_inbound_a2a_from_partner(gw: Gateway) -> None:
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {}}
    f = flow(src="203.0.113.6", dst="10.10.1.2", sni="agent1.corp.internal", path="/", body=body)
    gw.response(f)
    e = events(gw)[-1]
    assert get(e, "agw.src.identity") == "fieldops" and get(e, "agw.src.zone") == "internet"
    assert get(e, "agw.src.registered") is False
    assert get(e, "agw.dst.service") == "agent1" and get(e, "agw.tls.mode") == "inbound"
    assert get(e, "network.protocol") == "a2a"


def test_error_event(gw: Gateway) -> None:
    f = flow()
    f.response = None
    f.error = SimpleNamespace(msg="upstream certificate verify failed")  # type: ignore[assignment]
    gw.error(f)
    e = events(gw)[-1]
    assert get(e, "event.outcome") == "failure"
    assert get(e, "error.message") == "upstream certificate verify failed"


def test_sse_streams_unchanged_and_is_captured(tmp_path: Path, gw: Gateway) -> None:
    set_capture(tmp_path / "state", True)
    gw.state._checked = -10  # skip the once-per-second cache in the test
    f = flow(
        sni="agent1.corp.internal",
        src="203.0.113.6",
        dst="10.10.1.2",
        path="/",
        resp_type="text/event-stream",
    )
    gw.responseheaders(f)
    rec = f.response.stream
    assert isinstance(rec, SseRecorder)
    chunks = [b'data: {"a":1}\r\n\r\n', b'data: {"b":', b"2}\r\n\r\n", b""]
    assert [rec(c) for c in chunks] == chunks
    gw.response(f)
    e = events(gw)[-1]
    assert get(e, "http.response.body.bytes") == sum(map(len, chunks))
    [cap] = list((tmp_path / "log" / "capture").glob("*.json"))
    saved = json.loads(cap.read_text())
    assert len(saved["response"]["sse_chunks_b64"]) == 3
    assert saved["meta"]["protocol"] == "https" and saved["meta"]["src"] == "fieldops"


def test_non_sse_response_is_not_streamed(gw: Gateway) -> None:
    f = flow()
    gw.responseheaders(f)
    assert f.response.stream is False


def hello(src: str, sni: str) -> tls.ClientHelloData:
    client = tflow.tclient_conn()
    client.peername = (src, 40000)
    ctx = Context(client, options.Options())
    ctx.server = tflow.tserver_conn()
    ctx.server.address = ("160.79.104.10", 443)
    return tls.ClientHelloData(context=ctx, client_hello=SimpleNamespace(sni=sni))  # type: ignore[arg-type]


def test_passthrough_only_for_allowed_sources(gw: Gateway) -> None:
    data = hello("10.10.1.2", "api.anthropic.com")
    gw.tls_clienthello(data)
    assert data.ignore_connection is True
    e = events(gw)[-1]
    assert get(e, "event.action") == "tls.passthrough" and get(e, "agw.tls.mode") == "passthrough"
    assert get(e, "agw.src.identity") == "agent1"
    assert get(e, "tls.client.server_name") == "api.anthropic.com"
    other = hello("10.10.2.2", "api.anthropic.com")
    gw.tls_clienthello(other)
    assert other.ignore_connection is False and len(events(gw)) == 2


def test_tls_failed_event(gw: Gateway) -> None:
    client = tflow.tclient_conn()
    client.peername = ("10.10.2.2", 40000)
    client.sni = "kb.corp.internal"
    client.error = "The client does not trust the proxy's certificate for kb.corp.internal"
    ctx = Context(client, options.Options())
    ctx.server = tflow.tserver_conn()
    ctx.server.address = ("10.20.2.2", 443)
    gw.tls_failed_client(tls.TlsData(conn=client, context=ctx))
    e = events(gw)[-1]
    assert get(e, "event.action") == "tls.failed" and get(e, "event.outcome") == "failure"
    assert "kb.corp.internal" in get(e, "error.message")
    assert get(e, "agw.src.identity") == "agent2" and get(e, "agw.dst.service") == "kb"


def test_hook_exception_becomes_sys_event(gw: Gateway) -> None:
    gw.response(SimpleNamespace(metadata={}))  # type: ignore[arg-type]
    e = events(gw)[-1]
    assert get(e, "event.action") == "agw.error" and get(e, "rule.id") == "AGW-SYS-001"
    assert get(e, "event.kind") == "alert"
