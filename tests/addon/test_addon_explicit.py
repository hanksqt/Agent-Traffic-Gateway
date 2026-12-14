"""Explicit proxy mode, as the local stack runs it (PROJECT_SPEC.md Phase 12): the proxy
username names the source, the address map sends lab names to local ports, and events keep the
lab view (zones and addresses)."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agw.gateway.addon import Gateway
from agw.gateway.events import get
from tests.addon.conftest import events, mcp_flow, node_ip, run


@pytest.fixture
def ci(make_gw: Any) -> Gateway:
    return make_gw("enforce", profile="ci")


def explicit(f: Any, user: str | None) -> Any:
    """What a request through the explicit proxy looks like before the upstream connect."""
    f.client_conn.peername = ("127.0.0.1", 50000)
    f.server_conn.address = (f.request.host, 443)
    if user:
        f.metadata["proxyauth"] = (user, "x")
    return f


def test_proxy_user_names_the_source_and_events_keep_the_lab_view(ci: Gateway) -> None:
    f = explicit(
        mcp_flow(
            "agent1",
            "tickets",
            "tools/call",
            {"name": "get_ticket", "arguments": {"ticket_id": "INC-1001"}},
        ),
        "agent1",
    )
    run(ci, f, {"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
    [e] = [e for e in events(ci) if get(e, "agw.mcp.method") == "tools/call"]
    assert get(e, "agw.src.identity") == "agent1" and get(e, "agw.src.zone") == "corp-agents"
    assert get(e, "source.ip") == "127.0.0.1"  # the truth, while the zone is the lab one
    assert get(e, "destination.ip") == node_ip("tickets") and get(e, "agw.dst.zone") == "corp-tools"
    assert get(e, "agw.decision") == "allow"


def test_unregistered_user_and_its_zone(ci: Gateway) -> None:
    f = explicit(mcp_flow("agent2", "shadow", "tools/list"), "agent2")
    run(ci, f)
    [e] = [e for e in events(ci) if get(e, "agw.mcp.method") == "tools/list"]
    assert get(e, "agw.src.identity") == "agent2" and get(e, "agw.src.registered") is False
    assert get(e, "agw.src.zone") == "corp-agents" and get(e, "agw.decision") == "block"


def test_server_connect_follows_the_address_map(ci: Gateway, gw: Gateway) -> None:
    def data(host: str, client: str = "c1") -> Any:
        return SimpleNamespace(
            client=SimpleNamespace(id=client),
            server=SimpleNamespace(address=(host, 443), error=None),
        )

    d = data("kb.corp.internal")
    ci.server_connect(d)  # type: ignore[arg-type]
    assert d.server.address == ("127.0.0.1", 18442) and d.server.error is None
    d = data("api.anthropic.com")
    ci.server_connect(d)  # type: ignore[arg-type]
    assert d.server.address == ("api.anthropic.com", 443)  # not mapped: untouched
    d = data("kb.corp.internal")
    gw.server_connect(d)  # type: ignore[arg-type]
    assert d.server.address == ("kb.corp.internal", 443)  # the lab policy has no map
    ci._denied.add("c9")
    d = data("kb.corp.internal", "c9")
    ci.server_connect(d)  # type: ignore[arg-type]
    assert d.server.error and d.server.address == ("kb.corp.internal", 443)


def test_tunnel_user_is_the_source_of_tls_events(ci: Gateway) -> None:
    client = SimpleNamespace(id="c1", peername=("127.0.0.1", 50000))
    connect = SimpleNamespace(metadata={"proxyauth": ("partner-agent", "x")}, client_conn=client)
    ci.http_connect(connect)  # type: ignore[arg-type]
    src = ci._conn_source(ci.env(), client)  # type: ignore[arg-type]
    lab = ci.env().registry.source(node_ip("fieldops"))  # transparent mode, same node
    assert (src.identity, src.zone, src.kind) == (lab.identity, lab.zone, lab.kind) == (
        "fieldops", lab.zone, "peer"
    )  # fmt: skip
    ci.client_disconnected(client)  # type: ignore[arg-type]
    assert ci._conn_source(ci.env(), client).identity != "fieldops"  # type: ignore[arg-type]


def test_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("AGW_LOG_DIR", str(tmp_path / "log"))
    monkeypatch.setenv("AGW_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("AGW_READY_FILE", str(tmp_path / "ready"))
    monkeypatch.setenv("AGW_PROFILE", "ci")
    g = Gateway.from_env()
    assert g.writer.path == tmp_path / "log" / "events.jsonl"
    assert g.capture_dir == tmp_path / "log" / "capture" and g.ready_file == tmp_path / "ready"
    assert g.store.base == "ci" and g.state.state_dir == tmp_path / "state"


def tls_data(client: Any, server: Any = ("kb.corp.internal", 443)) -> Any:
    return SimpleNamespace(
        conn=client, context=SimpleNamespace(client=client, server=SimpleNamespace(address=server))
    )


def client(cid: str = "c1") -> Any:
    return SimpleNamespace(
        id=cid, peername=(node_ip("agent2"), 40000), sni="kb.corp.internal", error=None
    )


def rejections(g: Gateway) -> list[dict[str, Any]]:
    return [e for e in events(g) if get(e, "event.action") == "tls.failed"]


def test_close_right_after_the_handshake_is_a_rejection(gw: Gateway) -> None:
    c = client()
    gw.tls_established_client(tls_data(c))  # type: ignore[arg-type]
    gw.client_disconnected(c)  # type: ignore[arg-type]
    [e] = rejections(gw)
    assert [r["id"] for r in get(e, "agw.rules")] == ["AGW-TLS-001"]
    assert "after the handshake" in get(e, "error.message")
    assert (
        get(e, "agw.src.identity") == "agent2"
        and get(e, "destination.domain") == "kb.corp.internal"
    )


def test_a_request_or_a_slow_close_is_not_a_rejection(
    gw: Gateway, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client("c2")
    gw.tls_established_client(tls_data(c))  # type: ignore[arg-type]
    gw.requestheaders(SimpleNamespace(client_conn=c))  # type: ignore[arg-type]
    gw.client_disconnected(c)  # type: ignore[arg-type]
    c3 = client("c3")
    gw.tls_established_client(tls_data(c3))  # type: ignore[arg-type]
    gw._quiet["c3"] = (gw._quiet["c3"][0] - 60, gw._quiet["c3"][1])  # an idle keep-alive close
    gw.client_disconnected(c3)  # type: ignore[arg-type]
    gw.client_disconnected(client("c4"))  # type: ignore[arg-type]  # never decrypted
    assert rejections(gw) == []


def test_handshake_failure_is_reported_once(gw: Gateway) -> None:
    c = client("c5")
    c.error = "tlsv1 alert unknown ca"
    gw.tls_failed_client(tls_data(c))  # type: ignore[arg-type]
    gw.client_disconnected(c)  # type: ignore[arg-type]
    [e] = rejections(gw)
    assert get(e, "error.message") == "tlsv1 alert unknown ca"
