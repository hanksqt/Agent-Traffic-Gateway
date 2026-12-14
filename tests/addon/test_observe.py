"""Events, TLS hooks, SSE streaming and failure handling, mostly in monitor mode."""

import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from mitmproxy import options, tls
from mitmproxy.proxy.context import Context
from mitmproxy.test import tflow

from agw.gateway.addon import Gateway
from agw.gateway.events import get
from agw.gateway.state import set_capture
from agw.gateway.stream import SseInspector
from tests.addon.conftest import TP, TRACE, events, flow, last, mcp_flow, node_ip, run


@pytest.fixture
def mon(make_gw: Callable[..., Gateway]) -> Gateway:
    return make_gw("monitor")


def test_start_event_ready_and_rotation(tmp_path: Path, mon: Gateway) -> None:
    assert (tmp_path / "run" / "ready").exists()
    first = events(mon)
    assert [get(e, "event.action") for e in first] == ["agw.start"]
    assert get(first[0], "agw.mode") == "monitor"
    mon.done()
    again = Gateway(
        policy_dir=mon.store.policy_dir,
        events_file=mon.writer.path,
        state_dir=tmp_path / "state",
        ready_file=None,
        addressing_file=mon.addressing_file,
    )
    again.running()
    rotated = list(mon.writer.path.parent.glob("events-*.jsonl"))
    assert len(rotated) == 1 and len(events(again)) == 1


def test_broken_policy_fails_at_start(tmp_path: Path) -> None:
    bad = tmp_path / "policy"
    bad.mkdir()
    (bad / "policy.yaml").write_text("version: 1\n")
    (bad / "schema.json").write_text((Path("policy") / "schema.json").read_text())
    g = Gateway(
        policy_dir=bad,
        events_file=tmp_path / "events.jsonl",
        state_dir=tmp_path / "state",
        ready_file=tmp_path / "ready",
    )
    with pytest.raises(ValueError, match="schema"):
        g.running()
    assert not (tmp_path / "ready").exists()


def test_mcp_exchange_event(mon: Gateway) -> None:
    f = mcp_flow("agent1", "kb", "tools/call", {"name": "read_doc", "arguments": {"doc_id": "x"}})
    f.request.headers["traceparent"] = TP
    run(mon, f)
    mon.error(f)  # a late error after the response must not log the exchange twice
    assert len(events(mon)) == 2
    e = last(mon)
    assert get(e, "event.action") == "mcp.tools/call" and get(e, "event.outcome") == "success"
    assert get(e, "event.kind") == "event" and get(e, "agw.rules") == []
    assert get(e, "agw.src.identity") == "agent1" and get(e, "agw.src.zone") == "corp-agents"
    assert get(e, "agw.src.registered") is True
    assert get(e, "agw.dst.service") == "kb" and get(e, "agw.dst.zone") == "corp-tools"
    assert get(e, "agw.tls.mode") == "decrypt" and get(e, "network.protocol") == "mcp"
    assert get(e, "tls.client.server_name") == "kb.corp.internal"
    assert get(e, "trace.id") == TRACE and get(e, "span.id") == "00f067aa0ba902b7"
    assert get(e, "agw.mcp.method") == "tools/call" and get(e, "agw.mcp.name") == "read_doc"
    assert get(e, "agw.mcp.era") == "2026-07-28" and get(e, "agw.mcp.client_name") == "test"
    assert get(e, "agw.decision") == "allow" and get(e, "agw.would_block") is False
    assert get(e, "http.response.status_code") == 200
    assert get(e, "http.response.mime_type") == "application/json"
    assert get(e, "event.id") and get(e, "observer.name") == "agw"


def test_monitor_records_would_block_and_changes_nothing(mon: Gateway) -> None:
    f = mcp_flow("agent2", "tickets", "tools/call", {"name": "delete_ticket", "arguments": {}})
    run(mon, f, {"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    assert f.response.status_code == 200 and b"isError" not in f.response.content
    e = last(mon)
    assert get(e, "agw.decision") == "alert" and get(e, "agw.would_block") is True
    assert get(e, "event.kind") == "alert" and get(e, "event.type") == ["allowed"]
    assert {r["id"] for r in get(e, "agw.rules")} == {"AGW-MCP-002", "AGW-DSC-001"}
    assert get(e, "rule.id") == "AGW-MCP-002"


def test_inbound_a2a_from_partner(mon: Gateway) -> None:
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {}}
    f = flow("fieldops", "agent1", path="/", body=body, headers={"A2A-Version": "1.0"})
    run(mon, f)
    e = last(mon)
    assert get(e, "agw.src.identity") == "fieldops" and get(e, "agw.src.zone") == "internet"
    assert get(e, "agw.src.registered") is True
    assert get(e, "agw.dst.service") == "agent1" and get(e, "agw.tls.mode") == "inbound"
    assert get(e, "network.protocol") == "a2a" and get(e, "event.action") == "a2a.SendMessage"
    assert get(e, "agw.a2a.version") == "1.0" and get(e, "agw.a2a.peer") == "fieldops"


def test_error_event(mon: Gateway) -> None:
    f = flow()
    mon.request(f)
    f.error = SimpleNamespace(msg="upstream certificate verify failed")  # type: ignore[assignment]
    mon.error(f)
    e = last(mon)
    assert get(e, "event.outcome") == "failure"
    assert get(e, "error.message") == "upstream certificate verify failed"


def test_sse_streams_unchanged_and_is_captured(tmp_path: Path, mon: Gateway) -> None:
    set_capture(tmp_path / "state", True)
    mon.state._checked = -10  # skip the once-per-second cache in the test
    f = flow("fieldops", "agent1", path="/", body={})
    mon.request(f)
    from tests.addon.conftest import reply

    reply(f, b"", ctype="text/event-stream")
    mon.responseheaders(f)
    rec = f.response.stream
    assert isinstance(rec, SseInspector)  # the reply goes to lower trust: inspected
    chunks = [b'data: {"a":1}\r\n\r\n', b'data: {"b":', b"2}\r\n\r\n", b""]
    out = [rec(c) for c in chunks]
    assert out[1] == b""  # held until the event is complete
    assert b"".join(out) == b"".join(chunks)  # clean events pass byte for byte
    mon.response(f)
    e = last(mon)
    assert get(e, "http.response.body.bytes") == sum(map(len, chunks))
    [cap] = list((tmp_path / "log" / "capture").glob("*.json"))
    saved = json.loads(cap.read_text())
    assert len(saved["response"]["sse_chunks_b64"]) == 3
    assert saved["meta"]["protocol"] == "https" and saved["meta"]["src"] == "fieldops"


def test_non_sse_response_is_not_streamed(mon: Gateway) -> None:
    f = run(mon, flow())
    assert f.response.stream is False


def hello(src: str, sni: str) -> tls.ClientHelloData:
    client = tflow.tclient_conn()
    client.peername = (node_ip(src), 40000)
    ctx = Context(client, options.Options())
    ctx.server = tflow.tserver_conn()
    ctx.server.address = ("160.79.104.10", 443)
    return tls.ClientHelloData(context=ctx, client_hello=SimpleNamespace(sni=sni))  # type: ignore[arg-type]


def connect(g: Gateway, data: tls.ClientHelloData) -> str | None:
    """What server_connect does to the connection: the error that kills it, or None."""
    hook = SimpleNamespace(client=data.context.client, server=SimpleNamespace(error=None))
    g.server_connect(hook)  # type: ignore[arg-type]
    return hook.server.error


@pytest.mark.parametrize("mode", ["monitor", "enforce"])
def test_passthrough_never_decrypted(make_gw: Callable[..., Gateway], mode: str) -> None:
    g = make_gw(mode)
    data = hello("agent1", "api.anthropic.com")
    g.tls_clienthello(data)
    assert data.ignore_connection is True and connect(g, data) is None
    e = last(g)
    assert get(e, "event.action") == "tls.passthrough" and get(e, "agw.tls.mode") == "passthrough"
    assert get(e, "agw.src.identity") == "agent1" and get(e, "agw.decision") == "allow"
    assert get(e, "tls.client.server_name") == "api.anthropic.com"
    # agent2 may not use the LLM passthrough: still never decrypted, killed in enforce mode
    other = hello("agent2", "api.anthropic.com")
    g.tls_clienthello(other)
    assert other.ignore_connection is True
    e = last(g)
    assert {r["id"] for r in get(e, "agw.rules")} == {"AGW-EGR-001", "AGW-DSC-001"}
    if mode == "enforce":
        assert connect(g, other) == "blocked by AGW policy"
        assert get(e, "agw.decision") == "block" and get(e, "event.outcome") == "failure"
    else:
        assert connect(g, other) is None
        assert get(e, "agw.decision") == "alert" and get(e, "agw.would_block") is True
    g.client_disconnected(other.context.client)
    assert connect(g, other) is None


def test_ordinary_names_are_decrypted(mon: Gateway) -> None:
    data = hello("agent2", "kb.corp.internal")
    mon.tls_clienthello(data)
    assert data.ignore_connection is False and len(events(mon)) == 1


def test_tls_failed_event(make_gw: Callable[..., Gateway]) -> None:
    g = make_gw("enforce")
    client = tflow.tclient_conn()
    client.peername = (node_ip("agent2"), 40000)
    client.sni = "kb.corp.internal"
    client.error = "The client does not trust the proxy's certificate for kb.corp.internal"
    ctx = Context(client, options.Options())
    ctx.server = tflow.tserver_conn()
    ctx.server.address = (node_ip("mcp-kb"), 443)
    g.tls_failed_client(tls.TlsData(conn=client, context=ctx))
    e = last(g)
    assert get(e, "event.action") == "tls.failed" and get(e, "event.outcome") == "failure"
    assert "kb.corp.internal" in get(e, "error.message")
    assert get(e, "agw.src.identity") == "agent2" and get(e, "agw.dst.service") == "kb"
    assert get(e, "rule.id") == "AGW-TLS-001" and get(e, "agw.decision") == "block"


def test_hook_exception_becomes_sys_event(mon: Gateway) -> None:
    mon.response(SimpleNamespace(metadata={}))  # type: ignore[arg-type]
    e = last(mon)
    assert get(e, "event.action") == "agw.error" and get(e, "rule.id") == "AGW-SYS-001"
    assert get(e, "event.kind") == "alert"


def test_inspection_failure_fails_closed_in_enforce(make_gw: Callable[..., Gateway]) -> None:
    def boom(x: object, env: object) -> list[None]:
        raise RuntimeError("bug")

    g = make_gw("enforce")
    g.rules = (boom,)
    f = mcp_flow("agent1", "weather", "tools/list")
    g.request(f)
    assert f.response is not None and f.response.status_code == 403
    assert json.loads(f.response.content)["rule_id"] == "AGW-SYS-001"
    # toward higher trust a failure alerts and the request goes on
    f = mcp_flow("agent1", "kb", "tools/list")
    g.request(f)
    assert f.response is None
