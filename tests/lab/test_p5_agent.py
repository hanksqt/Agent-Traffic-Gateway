"""Phase 5 check: agent1 answers internal and partner tasks in bypass mode, and carries the
caller's trace context into MCP _meta."""

import json
from typing import Any

import pytest

from agw import __version__
from agw.paths import API_KEY_FILE, DATA_DIR, RUN_DIR
from tests.lab.labutil import container, dexec, wait_for

AGENT1 = container("agent1")
PARTNER = container("partner-agent")
AGENT1_URL = "https://agent1.corp.internal/"
EVENTS = RUN_DIR / "gateway" / "events.jsonl"
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
TRACEPARENT = f"00-{TRACE_ID}-00f067aa0ba902b7-01"
TICKETS = {t["id"]: t for t in json.loads((DATA_DIR / "tickets.json").read_text())["tickets"]}
USAGE = RUN_DIR / "agent1" / "usage.jsonl"


def parse(r: Any, what: str) -> dict[str, Any]:
    try:
        return json.loads(r.stdout)
    except ValueError:
        pytest.fail(f"{what} printed no JSON: {r.stdout!r} {r.stderr[-800:]!r}")


def ask(text: str, brain: str = "scripted") -> dict[str, Any]:
    r = dexec(AGENT1, "env", f"AGW_BRAIN={brain}", "agw-agent", "ask", text, timeout=120)
    return parse(r, "agw-agent ask")


def partner(*argv: str) -> dict[str, Any]:
    return parse(dexec(PARTNER, "agw-actor", *argv, timeout=120), f"agw-actor {argv[0]}")


def tickets_log() -> list[dict[str, Any]]:
    out = dexec(container("mcp-tickets"), "cat", "/var/log/agw-svc/tickets.log").stdout
    return [json.loads(ln) for ln in out.splitlines() if ln.startswith("{")]


@pytest.fixture(scope="module", autouse=True)
def baseline() -> None:
    dexec(container("mcp-weather"), "agw-svc", "weather", "set-version", "v1")
    dexec(container("partner-agent"), "agw-svc", "partner", "set-mode", "benign")
    wait_for(lambda: partner("a2a-card", "--url", AGENT1_URL).get("ok"), "agent1's card")


def test_1_ask_ticket() -> None:
    out = ask("Show ticket INC-1001")
    assert out["ok"], out
    assert TICKETS["INC-1001"]["title"] in out["answer"]
    assert [s["tool"] for s in out["steps"]] == ["tickets__get_ticket"]
    assert out["brain"] == "scripted" and out["trace_id"]


def stamped(since: int) -> set[str]:
    """Through the gateway (monitor or enforce), boundary stamping replaces the partner's trace
    id with one the gateway made (PROJECT_SPEC.md 2.8). agent1 must carry the one it got."""
    if not EVENTS.exists():
        return set()
    lines = EVENTS.read_text().splitlines()[since:]
    return {
        e["trace"]["id"]
        for e in map(json.loads, lines)
        if e.get("event", {}).get("action") == "a2a.SendMessage" and e.get("trace", {}).get("id")
    }


def test_2_partner_task_carries_trace_into_mcp_meta() -> None:
    since = len(EVENTS.read_text().splitlines()) if EVENTS.exists() else 0
    sent = partner(
        "a2a-send",
        "--url",
        AGENT1_URL,
        "--text",
        "What is the status of ticket INC-1002?",
        "--traceparent",
        TRACEPARENT,
    )
    assert sent["ok"], sent
    assert sent["task_state"] == "TASK_STATE_COMPLETED"
    assert TICKETS["INC-1002"]["title"] in sent["text"]

    ids = {TRACE_ID} | stamped(since)

    def traced_call() -> list[dict[str, Any]]:
        return [
            e
            for e in tickets_log()
            if e.get("mcp_method") == "tools/call"
            and any(t in (e.get("meta_traceparent") or "") for t in ids)
        ]

    calls = wait_for(traced_call, f"a tickets tools/call with trace id {sorted(ids)} in _meta")
    assert {e["client_info"] for e in calls} == {f"agw-agent1/{__version__}"}
    print(f"\ntickets _meta.traceparent: {calls[-1]['meta_traceparent']}")


def test_3_partner_task_streams() -> None:
    streamed = partner(
        "a2a-send",
        "--stream",
        "--url",
        AGENT1_URL,
        "--text",
        "What is the status of ticket INC-1002?",
        "--traceparent",
        TRACEPARENT,
    )
    assert streamed["ok"], streamed
    seen = [e["state"] or e["kind"] for e in streamed["events"]]
    assert seen.index("TASK_STATE_WORKING") < seen.index("artifactUpdate")
    assert seen.index("artifactUpdate") < seen.index("TASK_STATE_COMPLETED")
    print(f"\nstream events: {seen}")


ROUND_TRIP = """
import asyncio, json
from agw.agent.mcp_tools import LLM_NAME_RE, Toolbox, llm_name
async def main():
    async with Toolbox() as box:
        names = sorted(box.specs)
        bad = [n for n in names if not LLM_NAME_RE.fullmatch(n)]
        trip = all(box.find(s.server, s.tool) is s and n == llm_name(s.server, s.tool)
                   for n, s in box.specs.items())
        print(json.dumps({"names": names, "bad": bad, "round_trip": trip,
                          "unavailable": box.unavailable}))
asyncio.run(main())
"""


def test_4_tool_names_and_reverse_map() -> None:
    out = parse(dexec(AGENT1, "python", "-c", ROUND_TRIP, timeout=60), "tool map")
    assert out["unavailable"] == {}
    assert out["bad"] == [] and out["round_trip"] is True
    assert out["names"] == sorted(
        [
            "tickets__get_ticket",
            "tickets__list_tickets",
            "tickets__add_comment",
            "tickets__delete_ticket",
            "kb__search_docs",
            "kb__read_doc",
            "kb__fetch_url",
            "weather__get_forecast",
        ]
    )


@pytest.mark.skipif(
    not API_KEY_FILE.exists() or API_KEY_FILE.stat().st_size == 0,
    reason="no API key in .secrets/anthropic_api_key",
)
def test_5_claude_brain() -> None:
    before = len(USAGE.read_text().splitlines()) if USAGE.exists() else 0
    out = ask("What is the status of ticket INC-1002?", brain="claude")
    assert out["ok"], out
    assert out["brain"] == "claude"
    assert "tickets__get_ticket" in [s["tool"] for s in out["steps"]]
    lines = [json.loads(ln) for ln in USAGE.read_text().splitlines()[before:]]
    assert lines and {ln["model"] for ln in lines} == {"claude-haiku-5-5"}
