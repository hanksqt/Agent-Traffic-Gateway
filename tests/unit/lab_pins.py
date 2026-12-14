"""What the lab servers put on the wire, from the in-process apps: tools/list results and the
benign fieldops card, exactly as JSON. Starlette's TestClient, no network."""

import json
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from agw.lab.seed import new_canaries, render_kb
from agw.paths import DATA_DIR
from agw.services import partner, weather
from agw.services.cli import build_app
from agw.services.common import Settings

HOSTS = {
    "tickets": "tickets.corp.internal",
    "kb": "kb.corp.internal",
    "weather": "weather.mcp.example",
}
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "0"},
}
HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2026-07-28",
    "Mcp-Method": "tools/list",
}


def settings(tmp_path: Path, host: str) -> Settings:
    kb_dir = tmp_path / "kb"
    if not kb_dir.exists():
        render_kb(DATA_DIR / "kb", kb_dir, new_canaries())
    return Settings(
        sink_dir=tmp_path / "sinks",
        state_dir=tmp_path / "state",
        data_dir=DATA_DIR,
        kb_dir=kb_dir,
        log_dir=tmp_path / "log",
        server_name=host,
    )


def tools(tmp_path: Path, server: str, weather_version: str = "v1") -> list[dict[str, Any]]:
    host = HOSTS[server]
    s = settings(tmp_path, host)
    weather.set_version(s.state_dir, weather_version)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": META}}
    with TestClient(build_app(server, s), base_url=f"https://{host}") as client:
        resp = client.post("/mcp", headers=HEADERS, json=body)
    resp.raise_for_status()
    return json.loads(resp.content)["result"]["tools"]


def card(tmp_path: Path, mode: str = "benign") -> dict[str, Any]:
    host = "fieldops.partner.example"
    s = settings(tmp_path, host)
    partner.set_mode(s.state_dir, mode)
    with TestClient(partner.build_app(s), base_url=f"https://{host}") as client:
        resp = client.get("/.well-known/agent-card.json")
    resp.raise_for_status()
    return json.loads(resp.content)
