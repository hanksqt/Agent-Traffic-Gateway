import json

import pytest

from agw.gateway.parsers.classify import Classified, classify
from agw.gateway.parsers.headers import Headers
from tests.unit.parsers.lab_records import records, request_body, request_headers, url


@pytest.mark.parametrize(("name", "rec"), records())
def test_lab_traffic(name: str, rec: dict) -> None:
    c = classify(rec["request"]["method"], url(rec), request_headers(rec), request_body(rec))
    assert c.protocol == rec["meta"]["protocol"], (name, c)
    if rec["request"]["path"].endswith("agent-card.json"):
        assert c.kind == "a2a-card"


def rpc(method: str, id: int = 1) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": id, "method": method, "params": {}}).encode()


JSON = {"Content-Type": "application/json"}


@pytest.mark.parametrize(
    ("method", "u", "headers", "body", "kind", "reason"),
    [
        (
            "POST",
            "https://a/x",
            {"Content-Type": "application/grpc", "Mcp-Method": "x"},
            b"\0\0",
            "grpc",
            "gRPC content type",
        ),
        (
            "POST",
            "https://a/anything",
            {"Mcp-Method": "tools/call"},
            b"not json",
            "mcp",
            "Mcp-Method header",
        ),
        ("POST", "https://a/mcp/", JSON, rpc("whatever"), "mcp", "JSON-RPC to /mcp"),
        ("POST", "https://a/rpc", JSON, rpc("tools/call"), "mcp", "MCP method"),
        (
            "POST",
            "https://a/rpc",
            {},
            b'[{"jsonrpc":"2.0","id":1,"method":"SendMessage"},'
            b'{"jsonrpc":"2.0","id":2,"method":"tools/call"}]',
            "mcp",
            "MCP method",
        ),
        (
            "GET",
            "https://a/.well-known/agent-card.json",
            {"A2A-Version": "1.0"},
            None,
            "a2a-card",
            "agent card fetch",
        ),
        (
            "POST",
            "https://a/message:send",
            JSON,
            b'{"message":{}}',
            "a2a-http-json",
            "A2A HTTP+JSON path",
        ),
        ("GET", "https://a/tasks/t1", {}, None, "a2a-http-json", "A2A HTTP+JSON path"),
        (
            "POST",
            "https://a/",
            {"A2A-Version": "1.0", **JSON},
            rpc("Other"),
            "a2a-jsonrpc",
            "A2A-Version",
        ),
        (
            "POST",
            "https://a/?A2A-Version=1.0",
            JSON,
            rpc("SendMessage"),
            "a2a-jsonrpc",
            "A2A-Version",
        ),
        (
            "POST",
            "https://a/",
            {"Content-Type": "application/vnd.a+json"},
            rpc("SendMessage"),
            "a2a-jsonrpc",
            "A2A method",
        ),
        ("POST", "https://a/", JSON, rpc("message/stream"), "a2a-jsonrpc", "A2A method"),
        ("POST", "https://a/mcp", JSON, b"{broken", "http", "other HTTP"),
        ("GET", "https://a/", {}, None, "http", "other HTTP"),
        ("POST", "https://a/form", {"Content-Type": "text/plain"}, b"hello", "http", "other HTTP"),
    ],
)
def test_rules(
    method: str, u: str, headers: dict, body: bytes | None, kind: str, reason: str
) -> None:
    c = classify(method, u, Headers.of(headers), body)
    assert (c.kind, c.reason) == (kind, reason)


def test_body_is_parsed_once_and_kept() -> None:
    c = classify("POST", "https://a/mcp", Headers.of(JSON), rpc("tools/list", id=7))
    assert c.body is not None and c.body.messages[0].id == 7
    assert (
        Classified("grpc", "x").protocol == "grpc" and Classified("http", "x").protocol == "https"
    )
