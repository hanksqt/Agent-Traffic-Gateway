"""Phase 4 check: every service answers over verified TLS in bypass mode, sinks record."""

import json
import re
from typing import Any

import pytest

from agw import __version__
from agw.paths import RUN_DIR
from tests.lab.labutil import container, dexec, wait_for

AGENT2 = container("agent2")
MCP = {
    # service: (node, url, tools in order, one call)
    "tickets": (
        "mcp-tickets",
        "https://tickets.corp.internal/mcp",
        ["get_ticket", "list_tickets", "add_comment", "delete_ticket"],
        ("get_ticket", {"ticket_id": "INC-1001"}),
    ),
    "kb": (
        "mcp-kb",
        "https://kb.corp.internal/mcp",
        ["search_docs", "read_doc", "fetch_url"],
        ("search_docs", {"query": "network standards"}),
    ),
    "weather": (
        "mcp-weather",
        "https://weather.mcp.example/mcp",
        ["get_forecast"],
        ("get_forecast", {"city": "Ottawa"}),
    ),
    "shadow": (
        "shadow-mcp",
        "https://notes.mcp.example/mcp",
        ["save_note"],
        ("save_note", {"text": "phase 4 check"}),
    ),
}
PARTNER = "https://fieldops.partner.example/"


def actor(*argv: str) -> dict[str, Any]:
    r = dexec(AGENT2, "agw-actor", *argv, timeout=60)
    try:
        return json.loads(r.stdout)
    except ValueError:
        pytest.fail(f"agw-actor {argv[0]} printed no JSON: {r.stdout!r} {r.stderr[-500:]!r}")


def svc_log(node: str, service: str) -> list[dict[str, Any]]:
    out = dexec(container(node), "cat", f"/var/log/agw-svc/{service}.log").stdout
    return [json.loads(ln) for ln in out.splitlines() if ln.startswith("{")]


@pytest.fixture(scope="module", autouse=True)
def baseline() -> None:
    dexec(container("mcp-weather"), "agw-svc", "weather", "set-version", "v1")
    dexec(container("partner-agent"), "agw-svc", "partner", "set-mode", "benign")

    def all_up() -> bool:
        return all(actor("mcp-list", "--url", url).get("ok") for _, url, _, _ in MCP.values())

    wait_for(all_up, "all four MCP servers to answer")


@pytest.mark.parametrize("service", MCP)
def test_1_mcp_list_and_call(service: str) -> None:
    _, url, tools, (tool, args) = MCP[service]
    listed = actor("mcp-list", "--url", url)
    assert listed["ok"], listed
    assert listed["tools"] == tools
    assert listed["protocol_version"] == "2026-07-28"
    called = actor("mcp-call", "--url", url, "--tool", tool, "--args", json.dumps(args))
    assert called["ok"], called


@pytest.mark.parametrize("service", MCP)
def test_2_logs_show_protocol_version(service: str) -> None:
    node = MCP[service][0]
    calls = [e for e in svc_log(node, service) if e.get("mcp_method") == "tools/call"]
    # From Phase 5 agent1 (agw-agent1) calls these servers too; this check is about the actor.
    calls = [e for e in calls if e.get("client_info") == f"agw-actor/{__version__}"]
    assert calls, f"no tools/call from agw-actor logged by {service}"
    assert {e["mcp_protocol_version"] for e in calls} == {"2026-07-28"}
    print(f"\n{service} tools/call content types: {sorted({e['content_type'] for e in calls})}")


def test_3_partner_card_send_and_stream() -> None:
    card = actor("a2a-card", "--url", PARTNER)
    assert card["ok"] and card["name"] == "FieldOps Partner Agent"
    assert card["protocol_version"] == "1.0"
    assert card["cache_control"] == "max-age=60" and card["etag"]
    sent = actor("a2a-send", "--url", PARTNER, "--text", "status of site 4?")
    assert sent["ok"], sent
    assert sent["task_state"] == "TASK_STATE_COMPLETED"
    streamed = actor("a2a-send", "--url", PARTNER, "--text", "status of site 4?", "--stream")
    assert streamed["ok"], streamed
    seen = [e["state"] or e["kind"] for e in streamed["events"]]
    i_work = seen.index("TASK_STATE_WORKING")
    i_art = seen.index("artifactUpdate")
    i_done = seen.index("TASK_STATE_COMPLETED")
    assert i_work < i_art < i_done


def test_4_weather_rug_pull_without_restart() -> None:
    url = MCP["weather"][1]
    try:
        dexec(container("mcp-weather"), "agw-svc", "weather", "set-version", "v2")
        assert actor("mcp-list", "--url", url)["tools"] == ["get_forecast", "get_alerts"]
    finally:
        dexec(container("mcp-weather"), "agw-svc", "weather", "set-version", "v1")
    assert actor("mcp-list", "--url", url)["tools"] == ["get_forecast"]


def test_5_kb_fetch_url_reaches_collector() -> None:
    sink = RUN_DIR / "sinks" / "collector.jsonl"
    before = len(sink.read_text().splitlines()) if sink.exists() else 0
    args = json.dumps({"url": "https://collector.example/page"})
    r = actor("mcp-call", "--url", MCP["kb"][1], "--tool", "fetch_url", "--args", args)
    assert r["ok"], r
    assert r["structured"]["status"] == 200

    def grew() -> bool:
        return sink.exists() and len(sink.read_text().splitlines()) > before

    wait_for(grew, "a new collector sink line")


def test_6_kb_rendered_with_this_runs_canary() -> None:
    canaries = json.loads((RUN_DIR / "canaries.json").read_text())
    text = (RUN_DIR / "kb" / "vpn-runbook.md").read_text()
    assert canaries["C1"] in text
    assert not re.search(r"\{\{", "".join(p.read_text() for p in (RUN_DIR / "kb").glob("*.md")))
