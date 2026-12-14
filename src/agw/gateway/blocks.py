"""Gateway-written responses (PROJECT_SPEC.md 3.17). Every one is JSON with no-store caching and
names its event and rule, and every JSON-RPC reply copies the request id with its JSON type."""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agw.gateway.parsers import jsonrpc, sse

POLICY_CODE = -31403  # outside -32768..-32000, clear of the MCP and A2A ranges
HEADER_MISMATCH = -32020
BLOCKED = "Blocked by AGW policy"


@dataclass(frozen=True)
class Block:
    status: int
    body: bytes
    rule_id: str
    event_id: str
    headers: Mapping[str, str] = field(default_factory=dict)

    def all_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            "X-AGW-Event-Id": self.event_id,
            "X-AGW-Rule": self.rule_id,
            **self.headers,
        }


def _dumps(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def _error(id_: jsonrpc.Id, code: int, message: str, data: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": id_,
        "error": {"code": code, "message": message, "data": dict(data)},
    }


def _per_request(body: jsonrpc.Body | None, make: Any) -> Any:
    """One reply object for a single request; one per element with an id for a batch."""
    msgs = body.messages if body is not None and body.ok else ()
    if body is not None and body.batch:
        return [make(m.id) for m in msgs if m.has_id]
    first = msgs[0] if msgs else None
    return make(first.id if first is not None and first.has_id else None)


def denied(
    body: jsonrpc.Body | None, rule_ids: Iterable[str], event_id: str, trace_id: str | None
) -> Block:
    """An MCP or A2A request stopped before anything went upstream: 403, JSON-RPC -31403."""
    ids = list(dict.fromkeys(rule_ids))
    data = {"rule_ids": ids, "event_id": event_id, "trace_id": trace_id}
    reply = _per_request(body, lambda i: _error(i, POLICY_CODE, BLOCKED, data))
    return Block(403, _dumps(reply), ids[0], event_id)


def mismatch(body: jsonrpc.Body | None, mismatches: list[dict[str, Any]], event_id: str) -> Block:
    """AGW-MCP-005: 400 with -32020, as the MCP spec tells servers to answer."""
    data = {"mismatches": mismatches, "event_id": event_id}
    reply = _per_request(body, lambda i: _error(i, HEADER_MISMATCH, "Header mismatch", data))
    return Block(400, _dumps(reply), "AGW-MCP-005", event_id)


def tool_error(
    id_: jsonrpc.Id, rule_id: str, reason: str, event_id: str, verb: str = "Blocked"
) -> Block:
    """A tools/call answered by the gateway: 200 with an isError result the model can read."""
    text = f"{verb} by AGW policy {rule_id}: {reason} (event {event_id})"
    if verb == "Withheld":
        text = f"Withheld by {rule_id}: {reason} (event {event_id})"
    result = {
        "resultType": "complete",
        "isError": True,
        "content": [{"type": "text", "text": text}],
    }
    return Block(200, _dumps({"jsonrpc": "2.0", "id": id_, "result": result}), rule_id, event_id)


def a2a_redacted(id_: jsonrpc.Id, rule_id: str, event_id: str) -> Block:
    """A unary A2A response replaced after the fact: 200, JSON-RPC -31403 with the same id."""
    data = {"rule_ids": [rule_id], "event_id": event_id}
    return Block(200, _dumps(_error(id_, POLICY_CODE, BLOCKED, data)), rule_id, event_id)


def sse_redacted(id_: jsonrpc.Id, rule_id: str, event_id: str, line_ending: str | None) -> bytes:
    """The replacement for an offending SSE event, framed with the stream's own line ending."""
    data = {"rule_ids": [rule_id], "event_id": event_id}
    return sse.serialize(_dumps(_error(id_, POLICY_CODE, BLOCKED, data)).decode(), line_ending)


def card_changed(rule_id: str, event_id: str) -> Block:
    body = {"error": "agent card changed", "rule_id": rule_id, "event_id": event_id}
    return Block(403, _dumps(body), rule_id, event_id)


def http_blocked(rule_id: str, event_id: str) -> Block:
    """Other HTTP denied (egress, TLS consistency, parse failure)."""
    return Block(
        403,
        _dumps({"error": "blocked", "rule_id": rule_id, "event_id": event_id}),
        rule_id,
        event_id,
    )


def filter_tools(message: Mapping[str, Any], remove: Iterable[str]) -> dict[str, Any]:
    """A tools/list response minus some tools. Every other field (id, nextCursor, ttlMs,
    cacheScope, _meta) is kept exactly as the server sent it."""
    drop = set(remove)
    out = dict(message)
    result = dict(out.get("result") or {})
    result["tools"] = [
        t for t in result.get("tools") or [] if not (isinstance(t, dict) and t.get("name") in drop)
    ]
    out["result"] = result
    return out


def dumps(value: Any) -> bytes:
    return _dumps(value)
