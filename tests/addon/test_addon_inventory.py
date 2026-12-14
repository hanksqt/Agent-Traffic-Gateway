"""Discovery through the addon: exchanges, MCP results, cards, passthrough and the DNS log."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import ANY

from agw.gateway.addon import Gateway
from agw.gateway.inventory import INVENTORY
from tests.addon.conftest import a2a_message, flow, mcp_flow, node_ip, run
from tests.unit import lab_pins

INFO = {"io.modelcontextprotocol/serverInfo": {"name": "notes", "version": "1.0.0"}}


def saved(g: Gateway) -> dict[str, Any]:
    g.save_inventory()
    return json.loads((g.state.state_dir / INVENTORY).read_text())


def by(rows: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {r[key]: r for r in rows}


def test_shadow_server_and_unregistered_agent(make_gw) -> None:  # noqa: ANN001
    mon = make_gw("monitor")
    f = mcp_flow(
        "agent2", "shadow", "tools/call", {"name": "save_note", "arguments": {"text": "x"}}
    )
    answer = {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "_meta": INFO}}
    run(mon, f, answer)
    doc = saved(mon)
    agent2 = by(doc["agents"], "identity")["agent2"]
    assert agent2["registered"] is False and "mcp" in agent2["protocols"]
    assert list(agent2["servers"]) == ["notes.mcp.example"]
    shadow = by(doc["mcp_servers"], "host")["notes.mcp.example"]
    assert shadow["registered"] is False and shadow["server_name"] == "notes"


def test_registered_server_pins_and_tool_count(gw: Gateway, tmp_path: Path) -> None:
    tools = lab_pins.tools(tmp_path / "pins", "kb")
    run(
        gw,
        mcp_flow("agent1", "kb", "tools/list"),
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}},
    )
    kb = by(saved(gw)["mcp_servers"], "host")["kb.corp.internal"]
    assert kb["registered"] is True and kb["service"] == "kb"
    assert kb["tool_count"] == len(tools) and kb["pin_status"] == "pinned"
    gw.state.quarantine("mcp:kb/read_doc", {"rule": "AGW-MCP-003"})
    run(
        gw,
        mcp_flow("agent1", "kb", "tools/list"),
        {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}},
    )
    assert by(saved(gw)["mcp_servers"], "host")["kb.corp.internal"]["pin_status"] == "quarantined"


def test_peers_inbound_outbound_and_card(gw: Gateway, tmp_path: Path) -> None:
    card = lab_pins.card(tmp_path)
    run(gw, flow("agent1", "fieldops", path="/.well-known/agent-card.json", method="GET"), card)
    msg = a2a_message("status of INC-1001?")
    run(gw, flow("fieldops", "agent1", path="/", body=msg, headers={"A2A-Version": "1.0"}))
    run(gw, flow("collector", "agent1", path="/", body=msg, headers={"A2A-Version": "1.0"}))
    peers = by(saved(gw)["a2a_peers"], "peer")
    assert peers["fieldops"]["direction"] == ["inbound", "outbound"]
    assert (
        peers["fieldops"]["pinned"] == "pinned" and peers["fieldops"]["card_name"] == card["name"]
    )
    unknown = peers["collector"]  # unregistered, named from the lab addressing
    assert unknown["registered"] is False and unknown["direction"] == ["inbound"]
    collector = by(saved(gw)["agents"], "identity")["collector"]
    assert collector["registered"] is False and collector["servers"] == {"agent1": ANY}


def test_llm_passthrough_is_an_endpoint(gw: Gateway) -> None:
    hello = SimpleNamespace(
        client_hello=SimpleNamespace(sni="api.anthropic.com"),
        context=SimpleNamespace(
            client=SimpleNamespace(id="c1", peername=(node_ip("agent1"), 40000)),
            server=SimpleNamespace(address=("160.79.104.10", 443)),
        ),
        ignore_connection=False,
    )
    gw.tls_clienthello(hello)  # type: ignore[arg-type]
    assert hello.ignore_connection is True
    agent1 = by(saved(gw)["agents"], "identity")["agent1"]
    assert "api.anthropic.com" in agent1["llm_endpoints"] and "llm" in agent1["protocols"]


def test_dns_log_feeds_names_never_connected_to(gw: Gateway) -> None:
    log = gw.dns_log.path
    log.write_text(
        "Dec 14 01:51:36 dnsmasq[34]: query[A] notes.mcp.example from "
        f"{node_ip('agent2')}\n"
        "Dec 14 01:51:36 dnsmasq[34]: query[A] kb.corp.internal from "
        f"{node_ip('kb')}\n"  # a server, not an agent
    )
    doc = saved(gw)
    agents = by(doc["agents"], "identity")
    assert agents["agent2"]["dns_only"] == ["notes.mcp.example"]
    assert set(agents) == {"agent2"}


def test_saved_on_shutdown_and_loaded_on_start(make_gw) -> None:  # noqa: ANN001
    g = make_gw("monitor")
    run(g, mcp_flow("agent2", "tickets", "tools/list"))
    g.done()
    again = make_gw("monitor")
    assert "agent2" in again.inventory.agents
