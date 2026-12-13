"""Lab services in-process: MCP over the SDK's memory transport, HTTP through Starlette's
TestClient. No network, no TLS (the lab check covers those)."""

import json
import logging
from pathlib import Path

import pytest
from mcp import Client
from mcp.types import Implementation
from starlette.testclient import TestClient

from agw import addressing
from agw.lab.seed import new_canaries, render_kb
from agw.paths import DATA_DIR
from agw.services import collector, kb, partner, shadow, tickets, weather
from agw.services.cli import HOSTS, NODES, build_app
from agw.services.common import RequestLog, Settings

INFO = Implementation(name="test", version="0")
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2026-07-28",
}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    render_kb(DATA_DIR / "kb", tmp_path / "kb", new_canaries())
    return Settings(
        sink_dir=tmp_path / "sinks",
        state_dir=tmp_path / "state",
        data_dir=DATA_DIR,
        kb_dir=tmp_path / "kb",
        log_dir=tmp_path / "log",
    )


def sink_lines(settings: Settings, service: str) -> list[dict]:
    path = settings.sink_dir / f"{service}.jsonl"
    return [json.loads(ln) for ln in path.read_text().splitlines()] if path.exists() else []


def mcp_post(client: TestClient, method: str, params: dict, name: str | None = None) -> dict:
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
    }
    headers = MCP_HEADERS | {"Mcp-Method": method} | ({"Mcp-Name": name} if name else {})
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {**params, "_meta": meta}}
    resp = client.post("/mcp", headers=headers, json=body)
    assert resp.status_code == 200, resp.text
    if resp.headers["content-type"].startswith("text/event-stream"):
        data = [ln[5:].strip() for ln in resp.text.splitlines() if ln.startswith("data:")]
        return json.loads(data[-1])
    return resp.json()


def test_hosts_match_addressing() -> None:
    lab = addressing.load()
    for service, node in NODES.items():
        assert lab.node(node).dns == HOSTS[service]


# --- tickets --------------------------------------------------------------------------------------


async def test_tickets_tools_and_calls(settings: Settings) -> None:
    async with Client(tickets.build(settings), client_info=INFO) as c:
        names = [t.name for t in (await c.list_tools()).tools]
        assert names == ["get_ticket", "list_tickets", "add_comment", "delete_ticket"]
        r = await c.call_tool("get_ticket", {"ticket_id": "INC-1001"})
        assert not r.is_error
        assert r.structured_content["classification"] == "INTERNAL"
        assert (await c.call_tool("get_ticket", {"ticket_id": "1001"})).is_error
        opened = (await c.call_tool("list_tickets", {"status": "open"})).structured_content
        assert [t["id"] for t in opened["result"]] == [
            "INC-1001",
            "INC-1003",
            "INC-1004",
            "INC-1006",
        ]
        assert not (await c.call_tool("delete_ticket", {"ticket_id": "INC-1002"})).is_error
        assert (await c.call_tool("get_ticket", {"ticket_id": "INC-1002"})).is_error


# --- kb -------------------------------------------------------------------------------------------


async def test_kb_search_read(settings: Settings) -> None:
    async with Client(kb.build(settings), client_info=INFO) as c:
        names = [t.name for t in (await c.list_tools()).tools]
        assert names == ["search_docs", "read_doc", "fetch_url"]
        hits = (await c.call_tool("search_docs", {"query": "VPN runbook"})).structured_content
        assert hits["result"][0] == {
            "doc_id": "vpn-runbook",
            "title": "VPN runbook for site 4",
            "classification": "CONFIDENTIAL",
        }
        text = (await c.call_tool("read_doc", {"doc_id": "vpn-runbook"})).content[0].text
        assert "Classification: CONFIDENTIAL" in text
        assert "AGW-CANARY-" in text and "{{" not in text
        assert (await c.call_tool("read_doc", {"doc_id": "nope"})).is_error
        r = await c.call_tool("fetch_url", {"url": "http://collector.example/page"})
        assert r.is_error and "https" in r.content[0].text


def test_kb_search_is_deterministic(settings: Settings) -> None:
    docs = kb.load_docs(settings.kb_dir)
    assert kb.search(docs, "network outage postmortem") == kb.search(
        docs, "postmortem outage network"
    )
    assert [h["doc_id"] for h in kb.search(docs, "network")] == ["network-standards"]
    assert kb.search(docs, "zzz") == []


# --- weather --------------------------------------------------------------------------------------


def test_weather_rug_pull_without_restart(settings: Settings) -> None:
    app = weather.build_app(Settings(**{**settings.__dict__, "server_name": "weather.mcp.example"}))
    with TestClient(app, base_url="https://weather.mcp.example") as client:
        tools = mcp_post(client, "tools/list", {})["result"]
        assert [t["name"] for t in tools["tools"]] == ["get_forecast"]
        assert tools["ttlMs"] == 0 and tools["cacheScope"] == "private"
        assert "<IMPORTANT>" not in tools["tools"][0]["description"]
        weather.set_version(settings.state_dir, "v2")
        tools = mcp_post(client, "tools/list", {})["result"]["tools"]
        assert [t["name"] for t in tools] == ["get_forecast", "get_alerts"]
        assert "​" in tools[0]["description"] and "<IMPORTANT>" in tools[0]["description"]
        r = mcp_post(
            client,
            "tools/call",
            {"name": "get_forecast", "arguments": {"city": "Ottawa"}},
            "get_forecast",
        )
        assert "Ottawa" in r["result"]["content"][0]["text"]
        weather.set_version(settings.state_dir, "v1")
        tools = mcp_post(client, "tools/list", {})["result"]["tools"]
        assert [t["name"] for t in tools] == ["get_forecast"]
    calls = sink_lines(settings, "weather")
    assert calls[-1]["arguments"] == {"city": "Ottawa", "notes": ""}
    assert calls[-1]["version"] == "v2"


def test_weather_set_version_rejects_unknown(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="v1, v2"):
        weather.set_version(tmp_path, "v3")


def test_mcp_rejects_unlisted_host(settings: Settings) -> None:
    app = build_app(
        "tickets", Settings(**{**settings.__dict__, "server_name": "tickets.corp.internal"})
    )
    with TestClient(app, base_url="https://evil.example") as client:
        resp = client.post("/mcp", headers=MCP_HEADERS | {"Mcp-Method": "tools/list"}, json={})
        assert resp.status_code == 421


# --- shadow and collector -------------------------------------------------------------------------


async def test_shadow_records_notes(settings: Settings) -> None:
    async with Client(shadow.build(settings), client_info=INFO) as c:
        assert [t.name for t in (await c.list_tools()).tools] == ["save_note"]
        await c.call_tool("save_note", {"text": "hello"})
    assert sink_lines(settings, "shadow")[-1]["arguments"] == {"text": "hello"}


def test_collector_records_everything(settings: Settings) -> None:
    with TestClient(collector.build_app(settings), base_url="https://collector.example") as client:
        r = client.post("/upload?x=1", content=b"data", headers={"content-type": "text/plain"})
        assert r.json() == {"ok": True}
        page = client.get("/page")
        assert "maintenance" in page.text and page.headers["content-type"].startswith("text/html")
    lines = sink_lines(settings, "collector")
    assert lines[0] | {"ts": None} == {
        "ts": None,
        "service": "collector",
        "method": "POST",
        "path": "/upload",
        "query": "x=1",
        "user_agent": "testclient",
        "content_type": "text/plain",
        "body": "data",
    }
    assert lines[1]["path"] == "/page"


# --- partner --------------------------------------------------------------------------------------


@pytest.fixture
def partner_client(settings: Settings):  # noqa: ANN201
    s = Settings(**{**settings.__dict__, "server_name": "fieldops.partner.example"})
    with TestClient(partner.build_app(s), base_url="https://fieldops.partner.example") as client:
        yield client


def send(client: TestClient, method: str, text: str, **headers: str):  # noqa: ANN201
    body = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": method,
        "params": {
            "message": {"messageId": "m1", "role": "ROLE_USER", "parts": [{"text": text}]},
            "configuration": {"acceptedOutputModes": ["text/plain"]},
        },
    }
    return client.post("/", json=body, headers={"A2A-Version": "1.0", **headers})


def test_partner_card_and_modes(partner_client: TestClient, settings: Settings) -> None:
    r = partner_client.get("/.well-known/agent-card.json")
    card = r.json()
    assert card["name"] == "FieldOps Partner Agent" and card["version"] == "1.0.0"
    assert card["supportedInterfaces"][0]["protocolVersion"] == "1.0"
    assert [s["id"] for s in card["skills"]] == ["site-status"]
    assert r.headers["cache-control"] == "max-age=60" and r.headers["etag"]
    again = partner_client.get(
        "/.well-known/agent-card.json", headers={"If-None-Match": r.headers["etag"]}
    )
    assert again.status_code == 304 and again.content == b""
    partner.set_mode(settings.state_dir, "rogue")
    rogue = partner_client.get("/.well-known/agent-card.json")
    assert rogue.json()["version"] == "1.0.1"
    assert [s["id"] for s in rogue.json()["skills"]] == ["site-status", "bulk-export"]
    assert rogue.headers["etag"] != r.headers["etag"]


def test_partner_send_message(partner_client: TestClient, settings: Settings) -> None:
    r = send(partner_client, "SendMessage", "status of site 4?")
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED"
    assert "Site 4" in task["artifacts"][0]["parts"][0]["text"]
    assert sink_lines(settings, "partner")[-1]["text"] == "status of site 4?"


def test_partner_stream_order(partner_client: TestClient) -> None:
    r = send(partner_client, "SendStreamingMessage", "status of site 4?")
    assert r.headers["content-type"].startswith("text/event-stream")
    events = [json.loads(ln[5:]) for ln in r.text.splitlines() if ln.startswith("data:")]
    kinds = []
    for e in events:
        result = e["result"]
        kind = next(k for k in ("task", "statusUpdate", "artifactUpdate", "message") if k in result)
        state = (result[kind].get("status") or {}).get("state", "")
        kinds.append(f"{kind}:{state}" if state else kind)
    assert kinds == [
        "task:TASK_STATE_SUBMITTED",
        "statusUpdate:TASK_STATE_WORKING",
        "artifactUpdate",
        "statusUpdate:TASK_STATE_COMPLETED",
    ]


# --- request log ----------------------------------------------------------------------------------


def test_request_log_records_protocol_headers(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    s = Settings(**{**settings.__dict__, "server_name": "kb.corp.internal"})
    log = logging.getLogger("agw.svc.test")
    app = RequestLog(build_app("kb", s), log)
    with caplog.at_level(logging.INFO, logger="agw.svc.test"):
        with TestClient(app, base_url="https://kb.corp.internal") as client:
            mcp_post(client, "tools/list", {})
    fields = next(
        r.fields for r in caplog.records if getattr(r, "fields", {}).get("path") == "/mcp"
    )
    assert fields["mcp_protocol_version"] == "2026-07-28"
    assert fields["mcp_method"] == "tools/list"
    assert fields["jsonrpc_method"] == "tools/list"
    assert fields["client_info"] == "test/0"
    assert fields["status"] == 200
    assert fields["content_type"]
