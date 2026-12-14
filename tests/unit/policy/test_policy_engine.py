"""The engine's decision, the registry, gateway state and the block response shapes."""

import json
import time
from pathlib import Path

import pytest

from agw.gateway import blocks, context
from agw.gateway.parsers import jsonrpc
from agw.gateway.policy.actions import strongest
from agw.gateway.policy.engine import Env, Hit, decide, evaluate
from agw.gateway.state import GatewayState, read_overlay, reset, touch_reload, write_overlay
from tests.unit.policy.conftest import BUNDLE, LAB, ip, mcp


def hit(rule: str, action: str, monitor: str = "alert", response: str = "request") -> Hit:
    return Hit(rule, rule, "medium", action, monitor, {}, response)


# --- decisions --------------------------------------------------------------------------------


def test_strongest_order() -> None:
    assert strongest([]) == "allow"
    assert strongest(["alert", "remove"]) == "remove"
    assert strongest(["remove", "quarantine", "alert"]) == "quarantine"
    assert strongest(["withhold", "block", "redact"]) == "block"


def test_enforce_takes_the_strongest_and_keeps_every_hit() -> None:
    hits = [hit("AGW-EGR-001", "block"), None, hit("AGW-DLP-001", "block"), hit("X", "alert")]
    d = decide(hits, "enforce")
    assert d.action == "block" and d.enforced and d.would_block is False
    assert [h.rule_id for h in d.hits] == ["AGW-EGR-001", "AGW-DLP-001", "X"]
    assert d.primary is not None and d.primary.rule_id == "AGW-EGR-001"


def test_monitor_turns_actions_into_alerts() -> None:
    d = decide([hit("A", "block"), hit("B", "quarantine")], "monitor")
    assert d.action == "alert" and not d.enforced and d.would_block is True
    assert decide([hit("A", "alert")], "monitor").would_block is False
    assert decide([], "monitor").action == "allow"


def test_primary_is_the_first_hit_with_the_decided_action() -> None:
    d = decide([hit("A", "alert"), hit("B", "quarantine"), hit("C", "quarantine")], "enforce")
    assert d.primary is not None and d.primary.rule_id == "B"
    assert decide([], "enforce").primary is None


def test_env_hit_honours_rule_config(env: Env) -> None:
    from dataclasses import replace

    h = env.hit("AGW-MCP-006", {}, lower=True)
    assert h is not None and h.action == "block" and h.monitor_action == "alert"
    assert env.hit("AGW-MCP-006", {}, lower=False).action == "alert"  # type: ignore[union-attr]
    assert env.hit("AGW-MCP-002", {}, situation="list").action == "remove"  # type: ignore[union-attr]
    assert env.hit("AGW-MCP-002", {}, action="allow") is None
    rules = dict(env.bundle.policy.rules)
    rules["AGW-MCP-002"] = replace(rules["AGW-MCP-002"], enabled=False)
    env.bundle = replace(env.bundle, policy=replace(env.bundle.policy, rules=rules))
    assert env.hit("AGW-MCP-002", {}) is None


def test_evaluate_runs_every_rule(env: Env) -> None:
    calls: list[str] = []

    def r1(x, e):  # noqa: ANN001, ANN202
        calls.append("r1")
        return [hit("A", "block")]

    def r2(x, e):  # noqa: ANN001, ANN202
        calls.append("r2")
        return [None, hit("B", "alert")]

    x = mcp(env, "agent1", "kb", "tools/list")
    assert [h.rule_id for h in evaluate([r1, r2], x, env)] == ["A", "B"]
    assert calls == ["r1", "r2"]


def test_exchange_helpers(env: Env) -> None:
    x = mcp(env, "agent1", "kb", "tools/call", {"name": "read_doc", "arguments": {}})
    assert x.rpc_ok and x.first_id == 1 and x.mcp_requests[0].name == "read_doc"


# --- registry ---------------------------------------------------------------------------------


def test_registry_identities_and_zones() -> None:
    reg = context.build(BUNDLE.policy, LAB)
    assert reg.source(ip("agent1")) == context.Peer("agent1", "corp-agents", "agent")
    assert reg.source(ip("fieldops")) == context.Peer("fieldops", "internet", "peer")
    assert reg.source(ip("tickets")).kind == "server"
    assert reg.source(ip("agent2")) == context.Peer("agent2", "corp-agents", "unregistered")
    assert reg.source(f"::ffff:{ip('agent1')}").identity == "agent1"
    assert reg.source("198.51.100.7") == context.Peer("198.51.100.7", "internet", "unregistered")
    assert reg.source(None).identity == "unknown" and reg.zone("garbage") == "unknown"
    assert reg.source_user("agent1", None).identity == "agent1"
    assert reg.source_user("stranger", None).kind == "unregistered"


def test_registry_services_and_tls() -> None:
    reg = context.build(BUNDLE.policy, LAB)
    assert reg.service("KB.corp.internal:443.") == reg.service("kb.corp.internal")
    assert reg.service("kb.corp.internal").kind == "mcp"
    assert reg.service("fieldops.partner.example").kind == "a2a"
    assert reg.service("agent1.corp.internal").kind == "local"
    assert reg.service("api.anthropic.com").kind == "llm"
    assert reg.service(None, ip("kb")).id == "kb"
    assert reg.service("unknown.example") is context.NO_SERVICE
    assert reg.ip_registered("tickets.corp.internal", ip("kb")) is False
    assert reg.ip_registered("tickets.corp.internal", ip("tickets")) is True
    assert reg.ip_registered("nowhere.example", "1.2.3.4") is None
    assert (
        reg.tls_mode("agent1.corp.internal") == "inbound"
        and reg.tls_mode("kb.corp.internal") == "decrypt"
    )
    assert reg.may_passthrough("api.anthropic.com", "agent1")
    assert not reg.may_passthrough("api.anthropic.com", "agent2")
    assert reg.is_passthrough_sni("API.anthropic.com") and not reg.is_passthrough_sni(None)


@pytest.mark.parametrize(
    ("value", "want"),
    [
        ("Kb.Corp.Internal:443", "kb.corp.internal"),
        ("[::1]:443", "[::1]"),
        (None, None),
        ("x.", "x"),
    ],
)
def test_host_of(value: str | None, want: str | None) -> None:
    assert context.host_of(value) == want


# --- state ------------------------------------------------------------------------------------


def test_state_observed_quarantine_seen_and_reset(tmp_path: Path) -> None:
    sd = tmp_path / "state"
    s = GatewayState(sd)
    s.observe_tools("kb", [{"name": "a"}, {"name": "b"}])
    s.observe_tools("kb", [{"name": "c"}], complete=False)
    assert set(s.observed_tools("kb")) == {"a", "b", "c"}
    s.observe_card("fieldops", {"name": "p"})
    assert s.quarantine("mcp:kb/a", {"rule": "AGW-MCP-003"}) is True
    assert s.quarantine("mcp:kb/a", {"rule": "AGW-MCP-003"}) is False
    assert s.first_alert("agent2") and not s.first_alert("agent2")
    other = GatewayState(sd)  # another process sees the files
    assert other.quarantined("mcp:kb/a")["rule"] == "AGW-MCP-003"  # type: ignore[index]
    assert other.observed_card("fieldops") == {"name": "p"}
    assert not other.first_alert("agent2")
    removed = reset(sd)
    assert set(removed) == {"observed", "quarantine.json", "seen.json"}
    assert s.quarantines() == {} and s.observed_tools("kb") == {} and s.first_alert("agent2")
    s.release("mcp:kb/none")  # releasing nothing is fine


def test_temp_passthrough_expires(tmp_path: Path) -> None:
    now = [1000.0]
    s = GatewayState(tmp_path, wall=lambda: now[0])
    s.allow_temp_passthrough("10.10.2.2", "kb.corp.internal", 10)
    assert s.temp_passthrough("10.10.2.2", "kb.corp.internal")
    assert not s.temp_passthrough("10.10.2.2", "tickets.corp.internal")
    assert not s.temp_passthrough(None, "kb.corp.internal")
    now[0] += 601
    assert not s.temp_passthrough("10.10.2.2", "kb.corp.internal")


def test_mode_default_overlay_and_reload_files(tmp_path: Path) -> None:
    s = GatewayState(tmp_path, default_mode="monitor")
    assert s.mode == "monitor"
    write_overlay(tmp_path, "no-stamp")
    assert read_overlay(tmp_path) == "no-stamp"
    write_overlay(tmp_path, None)
    assert read_overlay(tmp_path) is None
    touch_reload(tmp_path)
    first = (tmp_path / "reload").read_text()
    time.sleep(0.001)
    touch_reload(tmp_path)
    assert (tmp_path / "reload").read_text() != first


def test_corrupt_state_files_are_ignored(tmp_path: Path) -> None:
    (tmp_path / "quarantine.json").write_text("[not a dict")
    (tmp_path / "seen.json").write_text('{"a": 1}')
    s = GatewayState(tmp_path)
    assert s.quarantines() == {} and s.first_alert("x")


# --- block shapes -----------------------------------------------------------------------------


def body(b: blocks.Block):  # noqa: ANN201
    return json.loads(b.body)


@pytest.mark.parametrize("id_", [1, "a", None])
def test_denied_keeps_the_id_type(id_: object) -> None:
    rpc = jsonrpc.parse(json.dumps({"jsonrpc": "2.0", "id": id_, "method": "x"}).encode())
    b = blocks.denied(rpc, ["AGW-EGR-001", "AGW-EGR-001", "AGW-MCP-001"], "ev1", "t1")
    assert b.status == 403 and b.rule_id == "AGW-EGR-001"
    got = body(b)
    assert got["id"] == id_ and type(got["id"]) is type(id_)
    assert got["error"]["data"] == {
        "rule_ids": ["AGW-EGR-001", "AGW-MCP-001"],
        "event_id": "ev1",
        "trace_id": "t1",
    }
    h = b.all_headers()
    assert h["Cache-Control"] == "no-store" and h["X-AGW-Event-Id"] == "ev1"


def test_denied_batch_and_unparseable() -> None:
    batch = (
        b'[{"jsonrpc":"2.0","id":1,"method":"a"},{"jsonrpc":"2.0","method":"n"},'
        b'{"jsonrpc":"2.0","id":"x","method":"b"}]'
    )
    assert [m["id"] for m in body(blocks.denied(jsonrpc.parse(batch), ["R"], "e", None))] == [
        1,
        "x",
    ]
    assert body(blocks.denied(None, ["R"], "e", None))["id"] is None


def test_mismatch_tool_error_and_withheld() -> None:
    rpc = jsonrpc.parse(b'{"jsonrpc":"2.0","id":5,"method":"tools/call"}')
    m = blocks.mismatch(rpc, [{"header": "Mcp-Name", "reason": "r"}], "e")
    assert m.status == 400 and body(m)["error"]["code"] == -32020 and body(m)["id"] == 5
    t = blocks.tool_error(5, "AGW-MCP-002", "nope", "e")
    assert t.status == 200 and body(t)["result"]["content"][0]["text"] == (
        "Blocked by AGW policy AGW-MCP-002: nope (event e)"
    )
    w = blocks.tool_error("x", "AGW-FLOW-001", "confidential", "e", verb="Withheld")
    assert body(w)["result"]["content"][0]["text"].startswith("Withheld by AGW-FLOW-001: ")


def test_a2a_card_http_and_sse_shapes() -> None:
    assert body(blocks.a2a_redacted(7, "AGW-DLP-002", "e")) == {
        "jsonrpc": "2.0",
        "id": 7,
        "error": {
            "code": -31403,
            "message": "Blocked by AGW policy",
            "data": {"rule_ids": ["AGW-DLP-002"], "event_id": "e"},
        },
    }
    c = blocks.card_changed("AGW-A2A-002", "e")
    assert c.status == 403 and body(c)["error"] == "agent card changed"
    h = blocks.http_blocked("AGW-TLS-002", "e")
    assert h.status == 403 and body(h) == {
        "error": "blocked",
        "rule_id": "AGW-TLS-002",
        "event_id": "e",
    }
    sse = blocks.sse_redacted("1", "AGW-DLP-002", "e", "\r\n")
    assert sse.startswith(b"data: ") and sse.endswith(b"\r\n\r\n")


def test_filter_tools_keeps_everything_else() -> None:
    msg = {
        "jsonrpc": "2.0",
        "id": "l",
        "result": {"tools": [{"name": "a"}, {"name": "b"}, "odd"], "nextCursor": "c", "_meta": {}},
    }
    out = blocks.filter_tools(msg, {"b"})
    assert out["result"] == {"tools": [{"name": "a"}, "odd"], "nextCursor": "c", "_meta": {}}
    assert out["id"] == "l" and msg["result"]["tools"][1] == {"name": "b"}  # input untouched
