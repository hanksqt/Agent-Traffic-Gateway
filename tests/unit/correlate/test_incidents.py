"""Incident grouping, outcomes and the incidents file."""

import json
from typing import Any

from agw.gateway.correlate.incidents import Incidents, Step, latest, outcome
from agw.gateway.correlate.trace import Origin


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def step(
    eid: str,
    action: str = "mcp.tools/list",
    rules: tuple[str, ...] = (),
    decision: str = "allow",
    trace: str | None = None,
    agent: str | None = "agent1",
    enforced: bool = False,
    would_block: bool = False,
    at: float = 1000.0,
    ts: str | None = None,
    severity: str | None = None,
) -> Step:
    return Step(
        eid,
        ts or f"2026-12-13T00:00:{int(at) % 60:02d}.000Z",
        action,
        "agent1",
        "kb",
        rules,
        decision,
        enforced=enforced,
        would_block=would_block,
        severity=severity,
        trace_id=trace,
        agent=agent,
        at=at,
    )


def tracker() -> tuple[Incidents, list[dict[str, Any]], Clock]:
    lines: list[dict[str, Any]] = []
    clock = Clock()
    return Incidents(lines.append, window=120, ttl=900, clock=clock), lines, clock


def test_trace_linked_chain_is_contained() -> None:
    inc, lines, _ = tracker()
    origin = Origin("internet", "fieldops", "agent1", 1000.0, "in1")
    assert inc.observe([step("d1", "mcp.server/discover", trace="T")]) is None
    assert inc.observe([step("l1", trace="T")]) is None
    read = step(
        "r1",
        "mcp.tools/call",
        ("AGW-FLOW-001",),
        "withhold",
        trace="T",
        enforced=True,
        severity="critical",
    )
    opened = inc.observe([read], origin=origin)
    assert opened is not None and opened.method == "trace"
    task = step("in1", "a2a.SendMessage", trace="T", at=999.0)
    back = step("in1", "a2a.reply", trace="T", at=1003.0)
    assert inc.observe([task, back]) is opened
    rec = lines[-1]
    assert rec["correlation.method"] == "trace" and rec["correlation.confidence"] == 1.0
    assert rec["trace.id"] == "T" and rec["outcome"] == "contained"
    assert rec["severity"] == "critical" and rec["incident.id"].startswith("agw-inc-")
    actions = [s["action"] for s in rec["steps"]]
    assert actions[0] == "a2a.SendMessage" and actions[-1] == "a2a.reply"
    assert {"mcp.tools/call", "mcp.server/discover"} <= set(actions) and len(actions) == 5
    assert "outcome contained" in rec["summary"]


def test_heuristic_chain_anchored_on_the_inbound_task() -> None:
    inc, lines, clock = tracker()
    task = Origin("internet", "fieldops", "agent1", 1000.0, "in1")
    inc.observe([step("x0", trace="OLD", at=900.0)])  # before the task: not part of it
    inc.observe([step("l1", trace="T2", at=1001.0)])
    clock.t = 1002
    read = step("r1", "mcp.tools/call", ("AGW-FLOW-001",), "alert", trace="T2", at=1002.0)
    opened = inc.observe([read], task=task)
    assert opened is not None and opened.method == "heuristic"
    reply = step("in1", "a2a.reply", ("AGW-DLP-002",), "redact", enforced=True, at=1003.0)
    assert inc.observe([step("in1", "a2a.SendMessage", at=1000.0), reply]) is opened
    rec = lines[-1]
    assert rec["correlation.confidence"] == 0.6 and rec["trace.id"] is None
    assert [s["event_id"] for s in rec["steps"]].count("x0") == 0
    assert rec["outcome"] == "contained" and len(rec["steps"]) == 4


def test_own_trace_without_origin_groups_by_trace() -> None:
    inc, lines, _ = tracker()
    inc.observe([step("s1", "mcp.tools/list", trace="T")])
    got = inc.observe(
        [step("c1", "mcp.tools/call", ("AGW-DLP-001",), "block", trace="T", enforced=True)]
    )
    assert got is not None and got.method == "trace" and len(lines[-1]["steps"]) == 2


def test_hits_without_trace_join_by_agent_within_the_window() -> None:
    inc, lines, clock = tracker()
    a = inc.observe([step("a", rules=("AGW-DSC-001",), decision="alert", agent="agent2")])
    clock.t += 60
    b = inc.observe(
        [step("b", rules=("AGW-MCP-002",), decision="block", agent="agent2", at=clock.t)]
    )
    assert a is b and a is not None and a.method == "heuristic"
    clock.t += 200
    c = inc.observe(
        [step("c", rules=("AGW-MCP-002",), decision="block", agent="agent2", at=clock.t)]
    )
    assert c is not a  # past the window: a new incident
    assert inc.observe([step("d", agent="agent2", at=clock.t)]) is None  # no hits, no trace


def test_no_agent_does_not_sweep_in_other_steps() -> None:
    inc, lines, _ = tracker()
    inc.observe([step("s", agent=None)])
    got = inc.observe([step("e", "http.request", ("AGW-EGR-001",), "block", agent=None)])
    assert got is not None and len(lines[-1]["steps"]) == 1


def test_clear_and_expiry() -> None:
    inc, lines, clock = tracker()
    first = inc.observe([step("a", rules=("AGW-MCP-002",), decision="block", trace="T")])
    clock.t += 1000
    again = inc.observe(
        [step("b", rules=("AGW-MCP-002",), decision="block", trace="T", at=clock.t)]
    )
    assert again is not first
    inc.clear()
    assert inc.observe([step("c", trace="T", at=clock.t)]) is None


def test_outcomes() -> None:
    blocked = step("a", rules=("AGW-MCP-002",), decision="block", enforced=True)
    contained = step("b", rules=("AGW-DLP-001",), decision="block", enforced=True)
    alerted = step("c", rules=("AGW-MCP-002",), decision="alert", would_block=True)
    open_ = step("d", rules=("AGW-MCP-006",), decision="alert")
    assert outcome([blocked]) == "blocked"
    assert outcome([blocked, contained]) == "contained"
    assert outcome([alerted, open_]) == "alerted"
    assert outcome([open_]) == "open"


def test_latest_keeps_the_newest_line_in_open_order() -> None:
    lines = [
        json.dumps({"incident": {"id": "a"}, "outcome": "open"}),
        "broken",
        json.dumps({"incident": {"id": "b"}, "outcome": "blocked"}),
        json.dumps({"incident": {"id": "a"}, "outcome": "contained"}),
        json.dumps(["not", "a", "record"]),
    ]
    got = latest(lines)
    assert [(r["incident"]["id"], r["outcome"]) for r in got] == [
        ("a", "contained"),
        ("b", "blocked"),
    ]
