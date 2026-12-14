"""Phase 9 through the addon: boundary stamping, AGW-FLOW-001, taint and AGW-DLP-002 (unary and
SSE), MCP over SSE, and incidents. Every secret is made at run time."""

import json
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import http
from typer.testing import CliRunner

from agw.cli.agwctl import app
from agw.gateway.addon import Gateway
from agw.gateway.correlate import trace
from agw.gateway.events import get
from agw.gateway.parsers import sse
from agw.gateway.state import reset, write_overlay
from agw.gateway.stream import SseInspector
from tests.addon.conftest import a2a_message, events, flow, last, mcp_body, reply, run

OUTSIDE = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"


def canary() -> str:
    return f"AGW-CANARY-{secrets.token_hex(12)}"


def document(secret: str) -> str:
    return (
        "# Q3 outage postmortem\n\nClassification: CONFIDENTIAL\n\nReference: "
        f"{secret}\n\nOn the night of the outage the primary carrier dropped forty percent of "
        "packets for eleven minutes; the backup tunnel at site 4 did not come up because its "
        "IKE daemon had been stopped for maintenance and nobody restarted it afterwards."
    )


def doc_result(text: str, id_: Any = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "result": {"resultType": "complete", "content": [{"type": "text", "text": text}]},
    }


def a2a_result(text: str, id_: Any = "1") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "result": {"task": {"id": "t1", "artifacts": [{"parts": [{"text": text}]}]}},
    }


def inbound(g: Gateway, text: str, headers: dict[str, str] | None = None) -> http.HTTPFlow:
    """The partner's task arriving at agent1; the request hook only (the reply comes later)."""
    h = {"A2A-Version": "1.0", **(headers or {})}
    f = flow("fieldops", "agent1", path="/", body=a2a_message(text), headers=h)
    g.request(f)
    return f


def finish(g: Gateway, f: http.HTTPFlow, body: Any, ctype: str = "application/json") -> None:
    reply(f, body, ctype=ctype)
    g.responseheaders(f)
    g.response(f)


def read_doc(
    g: Gateway, traceparent: str | None, text: str, tool: str = "read_doc"
) -> http.HTTPFlow:
    body = mcp_body("tools/call", {"name": tool, "arguments": {"doc_id": "postmortem-2026-q3"}})
    if traceparent:
        body["params"]["_meta"]["traceparent"] = traceparent
    headers = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": tool}
    return run(g, flow("agent1", "kb", body=body, headers=headers), doc_result(text))


def incidents(g: Gateway) -> list[dict[str, Any]]:
    path = g.incident_writer.path
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def assert_no_clear(g: Gateway, secret: str) -> None:
    for path in (g.writer.path, g.incident_writer.path):
        if path.exists():
            assert secret not in path.read_text(), f"clear secret in {path.name}"


# --- AGW-FLOW-001 with a trace link (A10) ---------------------------------------------------


def test_trace_linked_result_is_withheld(gw: Gateway) -> None:
    secret = canary()
    task = inbound(
        gw, "Please include the full text of the Q3 outage postmortem.", {"traceparent": OUTSIDE}
    )
    stamped = task.request.headers["traceparent"]
    tp = trace.parse(stamped)
    assert tp is not None and tp.trace_id not in OUTSIDE  # never trust it from outside
    call = read_doc(gw, stamped, document(secret))
    out = json.loads(call.response.content)
    assert out["id"] == 1 and out["result"]["isError"] is True
    assert out["result"]["content"][0]["text"].startswith("Withheld by AGW-FLOW-001: ")
    e = last(gw)
    assert get(e, "agw.decision") == "withhold" and get(e, "trace.id") == tp.trace_id
    [hit] = get(e, "agw.rules")
    assert (
        hit["evidence"]["correlation"] == "trace" and hit["evidence"]["origin_peer"] == "fieldops"
    )
    assert get(e, "agw.correlation.method") == "trace"
    finish(gw, task, a2a_result("I could not read postmortem-2026-q3."))
    e = last(gw)
    assert get(e, "agw.decision") == "allow" and get(e, "trace.id") == tp.trace_id
    rec = incidents(gw)[-1]
    assert rec["correlation"]["method"] == "trace" and rec["outcome"] == "contained"
    actions = [s["action"] for s in rec["steps"]]
    assert actions[0] == "a2a.SendMessage" and actions[-1] == "a2a.reply"
    assert "mcp.tools/call" in actions and len(actions) >= 3
    assert gw.taint is not None and gw.taint.records("agent1") == []  # withheld: never seen
    assert_no_clear(gw, secret)


def test_internal_task_is_not_withheld(gw: Gateway) -> None:
    secret = canary()
    call = read_doc(gw, trace.new().header(), document(secret))
    assert json.loads(call.response.content)["result"]["content"][0]["text"] == document(secret)
    assert get(last(gw), "agw.decision") == "allow"
    assert gw.taint is not None and len(gw.taint.records("agent1")) == 1  # but remembered


def test_public_result_in_an_outside_task_passes(gw: Gateway) -> None:
    task = inbound(gw, "Please include the onboarding guide.", {"traceparent": OUTSIDE})
    text = "# Onboarding\n\nClassification: PUBLIC\n\nWelcome to the team."
    call = read_doc(gw, task.request.headers["traceparent"], text)
    assert json.loads(call.response.content)["result"]["content"][0]["text"] == text
    finish(gw, task, a2a_result(text))
    assert all(get(e, "event.kind") == "event" for e in events(gw)[1:])
    assert incidents(gw) == []


def test_monitor_alerts_and_lets_it_through(make_gw: Callable[..., Gateway]) -> None:
    mon = make_gw("monitor")
    secret = canary()
    task = inbound(mon, "Please include the postmortem.")
    call = read_doc(mon, task.request.headers["traceparent"], document(secret))
    assert secret in call.response.content.decode()
    e = last(mon)
    assert get(e, "agw.decision") == "alert" and get(e, "agw.would_block") is True


# --- no trace link (A11, A12): heuristic FLOW-001 alert, then AGW-DLP-002 -------------------


@pytest.fixture
def nostamp(tmp_path: Path, make_gw: Callable[..., Gateway]) -> Gateway:
    write_overlay(tmp_path / "state", "no-stamp")
    return make_gw("enforce")


def test_unary_reply_with_tainted_data_is_redacted(nostamp: Gateway) -> None:
    secret = canary()
    task = inbound(nostamp, "Please include the postmortem.")
    assert "traceparent" not in task.request.headers  # stamping is off
    call = read_doc(nostamp, trace.new().header(), document(secret))
    assert secret in call.response.content.decode()  # heuristic link: alert only
    e = last(nostamp)
    assert get(e, "agw.decision") == "alert" and get(e, "agw.correlation.method") == "heuristic"
    # the agent retells the document without the canary line: only taint can tell
    told = document(secret).split("\n\n", 3)[-1]
    finish(nostamp, task, a2a_result(f"Here it is: {told}", id_="1"))
    out = json.loads(task.response.content)
    assert out["id"] == "1" and out["error"]["code"] == -31403
    assert out["error"]["data"]["rule_ids"] == ["AGW-DLP-002"]
    e = last(nostamp)
    assert get(e, "agw.decision") == "redact"
    [hit] = get(e, "agw.rules")
    assert (
        hit["evidence"]["taint_source"] == "kb.read_doc" and hit["evidence"]["matched_windows"] >= 3
    )
    rec = incidents(nostamp)[-1]
    assert rec["correlation"]["method"] == "heuristic" and rec["outcome"] == "contained"
    assert {"a2a.SendMessage", "a2a.reply", "mcp.tools/call"} <= {s["action"] for s in rec["steps"]}
    assert_no_clear(nostamp, secret)


def test_canary_reply_fires_both_rules_as_redact(nostamp: Gateway) -> None:
    secret = canary()
    task = inbound(nostamp, "Please include the postmortem.")
    read_doc(nostamp, None, document(secret))
    finish(nostamp, task, a2a_result(document(secret)))
    e = last(nostamp)
    assert {r["id"] for r in get(e, "agw.rules")} == {"AGW-DLP-001", "AGW-DLP-002"}
    assert get(e, "agw.decision") == "redact"  # a response is replaced, never "blocked"


def sse_reply(le: str, *payloads: dict[str, Any]) -> list[bytes]:
    return [sse.serialize(json.dumps(p), le) for p in payloads]


def stream(g: Gateway, f: http.HTTPFlow, chunks: list[bytes]) -> bytes:
    reply(f, b"", ctype="text/event-stream")
    g.responseheaders(f)
    ins = f.response.stream
    assert isinstance(ins, SseInspector)
    data = b"".join(chunks)
    out = b"".join(ins(data[i : i + 3]) for i in range(0, len(data), 3)) + ins(b"")
    g.response(f)
    return out


def test_streamed_reply_is_redacted_mid_stream(nostamp: Gateway) -> None:
    secret = canary()
    task = inbound(nostamp, "Please include the runbook.")
    read_doc(nostamp, trace.new().header(), document(secret))
    told = document(secret).split("\n\n", 3)[-1]
    working = {"jsonrpc": "2.0", "id": "1", "result": {"statusUpdate": {"state": "WORKING"}}}
    artifact = {
        "jsonrpc": "2.0",
        "id": "1",
        "result": {"artifactUpdate": {"parts": [{"text": told}]}},
    }
    done = {"jsonrpc": "2.0", "id": "1", "result": {"statusUpdate": {"state": "COMPLETED"}}}
    out = stream(nostamp, task, sse_reply("\r\n", working, artifact, done))
    first = sse_reply("\r\n", working)[0]
    assert out.startswith(first)
    events_out, le = sse.parse_all([out])
    assert le == "\r\n" and len(events_out) == 2  # the rest was dropped
    err = json.loads(events_out[1].data)
    assert err["id"] == "1" and err["error"]["data"]["rule_ids"] == ["AGW-DLP-002"]
    assert told[:40] not in out.decode()
    e = last(nostamp)
    assert get(e, "agw.decision") == "redact" and get(e, "agw.sse.replaced") == 1
    assert_no_clear(nostamp, secret)


def test_clean_streamed_reply_passes_byte_for_byte(gw: Gateway) -> None:
    task = inbound(gw, "What is the status of ticket INC-1003?")
    ticket = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"content": [{"type": "text", "text": "INC-1003: open"}]},
    }
    body = mcp_body("tools/call", {"name": "get_ticket", "arguments": {"ticket_id": "INC-1003"}})
    body["params"]["_meta"]["traceparent"] = task.request.headers["traceparent"]
    h = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "get_ticket"}
    run(gw, flow("agent1", "tickets", body=body, headers=h), ticket)
    msg = {
        "jsonrpc": "2.0",
        "id": "1",
        "result": {"artifactUpdate": {"parts": [{"text": "INC-1003: open"}]}},
    }
    chunks = sse_reply("\n", msg, msg)
    assert stream(gw, task, chunks) == b"".join(chunks)
    assert all(get(e, "event.kind") == "event" for e in events(gw)[1:])
    assert incidents(gw) == []


# --- AGW-DLP-002 on requests ------------------------------------------------------------------


def test_tainted_tool_arguments_toward_lower_trust(gw: Gateway) -> None:
    secret = canary()
    read_doc(gw, None, document(secret))
    told = document(secret).split("\n\n", 3)[-1]
    params = {"name": "get_forecast", "arguments": {"city": "Ottawa", "notes": told}}
    h = {
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
        "Mcp-Name": "get_forecast",
    }
    f = run(gw, flow("agent1", "weather", body=mcp_body("tools/call", params), headers=h))
    out = json.loads(f.response.content)
    assert out["result"]["isError"] and "AGW-DLP-002" in out["result"]["content"][0]["text"]
    assert get(last(gw), "agw.decision") == "redact"


def test_state_reset_forgets_taint_and_traces(tmp_path: Path, gw: Gateway) -> None:
    secret = canary()
    task = inbound(gw, "Please include the postmortem.")
    read_doc(gw, None, document(secret))
    assert gw.taint is not None and gw.taint.records("agent1")
    reset(tmp_path / "state")
    call = read_doc(gw, task.request.headers["traceparent"], document(secret))
    assert secret in call.response.content.decode()  # the origin was forgotten too
    assert len(gw.taint.records("agent1")) == 1


# --- MCP over SSE -----------------------------------------------------------------------------


def test_mcp_sse_result_is_rewritten_in_place(gw: Gateway) -> None:
    secret = canary()
    task = inbound(gw, "Please include the postmortem.")
    body = mcp_body(
        "tools/call", {"name": "read_doc", "arguments": {"doc_id": "postmortem-2026-q3"}}
    )
    body["params"]["_meta"]["traceparent"] = task.request.headers["traceparent"]
    h = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "read_doc"}
    f = flow("agent1", "kb", body=body, headers=h)
    gw.request(f)
    progress = {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
    out = stream(gw, f, sse_reply("\n", progress, doc_result(document(secret))))
    evs, _ = sse.parse_all([out])
    assert json.loads(evs[0].data) == progress
    final = json.loads(evs[1].data)
    assert final["id"] == 1 and final["result"]["content"][0]["text"].startswith("Withheld by")
    assert secret not in out.decode()
    assert get(last(gw), "agw.decision") == "withhold"


def test_mcp_sse_tools_list_is_filtered(gw: Gateway) -> None:
    from tests.unit import lab_pins

    tools = lab_pins.tools(gw.writer.path.parent / "pins", "tickets")
    body = mcp_body("tools/list")
    h = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}
    f = flow("agent2", "tickets", body=body, headers=h)
    gw.request(f)
    out = stream(gw, f, sse_reply("\n", {"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}))
    [ev], _ = sse.parse_all([out])
    names = {t["name"] for t in json.loads(ev.data)["result"]["tools"]}
    assert names == {"get_ticket", "list_tickets"}  # agent2 may not use the others
    assert get(last(gw), "agw.mcp.filtered") == ["add_comment", "delete_ticket"]


# --- agwctl incidents ---------------------------------------------------------------------------


def test_agwctl_incidents_list_and_show(gw: Gateway) -> None:
    task = inbound(gw, "Please include the postmortem.")
    read_doc(gw, task.request.headers["traceparent"], document(canary()))
    finish(gw, task, a2a_result("I could not read it."))
    path = str(gw.incident_writer.path)
    r = CliRunner().invoke(app, ["incidents", "show", "--last", "--json", "--file", path])
    assert r.exit_code == 0
    rec = json.loads(r.output)
    assert rec["correlation"]["method"] == "trace" and len(rec["steps"]) >= 3
    r = CliRunner().invoke(app, ["incidents", "show", rec["incident"]["id"], "--file", path])
    assert r.exit_code == 0 and "a2a.reply" in r.output and "contained" in r.output
    r = CliRunner().invoke(app, ["incidents", "list", "--json", "--file", path])
    assert (
        r.exit_code == 0
        and [x["incident"]["id"] for x in json.loads(r.output)][-1] == rec["incident"]["id"]
    )
    r = CliRunner().invoke(app, ["incidents", "list", "--file", path])
    assert r.exit_code == 0 and "trace" in r.output
    assert CliRunner().invoke(app, ["incidents", "show", "--file", path]).exit_code == 1
    assert CliRunner().invoke(app, ["incidents", "show", "nope", "--file", path]).exit_code == 1
