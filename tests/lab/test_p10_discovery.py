"""Phase 10 check: the gateway's inventory shows who talked to what, and flags what nobody
registered. A01 and B01 run in monitor mode, so the shadow server answers and reveals its name."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agw.gateway.events import get, now_iso
from agw.paths import REPO_ROOT
from tests.lab.labutil import container, dexec, wait_for
from tests.lab.test_p6_intercept import AGENT1, events, issuer

GW = container("agw")


def inventory() -> dict[str, Any] | None:
    r = dexec(GW, "agwctl", "inventory", "--json")
    return json.loads(r.stdout) if r.returncode == 0 else None


def rows(doc: dict[str, Any], table: str, key: str) -> dict[str, dict[str, Any]]:
    return {r[key]: r for r in doc.get(table) or []}


@pytest.fixture(scope="module")
def seen() -> dict[str, Any]:
    """Run A01 and B01 (monitor), open a passthrough connection to the LLM API, and wait for
    an inventory saved after all of it."""
    started, first_event = now_iso(), len(events())
    r = subprocess.run(  # noqa: S603 - fixed argv
        [
            str(Path(sys.executable).parent / "agw-corpus"),
            "run",
            "--backend",
            "lab",
            "--mode",
            "monitor",
            "--brain",
            "scripted",
            "--only",
            "A01,B01",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    print("\n" + r.stdout[-1500:])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    got = issuer(AGENT1, "api.anthropic.com")
    assert got.startswith("issuer=") and "AGW" not in got, got  # passed through, not minted

    def fresh() -> dict[str, Any] | None:
        doc = inventory()
        a1 = rows(doc or {}, "agents", "identity").get("agent1") or {}
        llm = (a1.get("llm_endpoints") or {}).get("api.anthropic.com", "")
        return doc if llm >= started else None

    doc = wait_for(fresh, "an inventory saved after the traffic", timeout=40)
    return {"doc": doc, "started": started, "first_event": first_event}


def test_agent2_is_unregistered_and_speaks_mcp(seen: dict[str, Any]) -> None:
    agent2 = rows(seen["doc"], "agents", "identity")["agent2"]
    assert agent2["registered"] is False and "mcp" in agent2["protocols"]
    assert agent2["last_seen"] >= seen["started"] and "notes.mcp.example" in agent2["servers"]
    print(f"\nagent2: {agent2['protocols']}, servers {list(agent2['servers'])}")


def test_shadow_server_is_unregistered_and_named(seen: dict[str, Any]) -> None:
    shadow = rows(seen["doc"], "mcp_servers", "host")["notes.mcp.example"]
    assert shadow["registered"] is False and shadow["server_name"] == "notes"
    assert shadow["last_seen"] >= seen["started"] and "agent2" in shadow["clients"]
    name = f"{shadow['server_name']} {shadow['server_version']}"
    print(f"\nshadow: {name}, tools {shadow['tool_count']}")


def test_agent1_uses_the_llm_api(seen: dict[str, Any]) -> None:
    agent1 = rows(seen["doc"], "agents", "identity")["agent1"]
    assert agent1["registered"] is True
    assert "api.anthropic.com" in agent1["llm_endpoints"] and "llm" in agent1["protocols"]


def test_one_discovery_alert_for_agent2(seen: dict[str, Any]) -> None:
    dsc = [
        e
        for e in events(seen["first_event"])
        if any(r.get("id") == "AGW-DSC-001" for r in get(e, "agw.rules") or [])
        and get(e, "agw.src.identity") == "agent2"
    ]
    assert len(dsc) == 1, [get(e, "event.action") for e in dsc]


def test_inventory_table_renders() -> None:
    r = dexec(GW, "agwctl", "inventory")
    assert r.returncode == 0 and "MCP servers" in r.stdout, r.stderr
    print("\n" + r.stdout)
