import json

import pytest

from agw.gateway.parsers import jsonrpc
from tests.unit.parsers.lab_records import records, request_body, response_body


@pytest.mark.parametrize(
    ("raw_id", "py_type", "id_type"),
    [
        ('"7"', str, "string"),
        ("7", int, "number"),
        ("7.5", float, "number"),
        ("null", type(None), "null"),
    ],
)
def test_id_keeps_its_json_type(raw_id: str, py_type: type, id_type: str) -> None:
    body = jsonrpc.parse(f'{{"jsonrpc":"2.0","id":{raw_id},"method":"tools/list"}}')
    (m,) = body.messages
    assert body.ok and not body.batch
    assert m.kind == "request" and type(m.id) is py_type and m.id_type == id_type and m.has_id
    assert json.dumps(m.id) == raw_id  # a gateway reply echoes it byte for byte


def test_kinds() -> None:
    cases = {
        '{"jsonrpc":"2.0","method":"notifications/progress","params":{}}': "notification",
        '{"jsonrpc":"2.0","id":1,"result":{}}': "result",
        '{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}': "error",
        '{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1}}': "invalid",
        '{"jsonrpc":"2.0","id":1}': "invalid",
        '{"jsonrpc":"2.0","id":1,"method":5}': "invalid",
        "[1]": "invalid",
    }
    for text, kind in cases.items():
        (m,) = jsonrpc.parse(text).messages
        assert m.kind == kind, text
    notif = jsonrpc.parse(next(iter(cases))).messages[0]
    assert notif.id_type == "absent" and not notif.has_id


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ('{"id":1,"method":"x"}', 'jsonrpc is not "2.0"'),
        ('{"jsonrpc":"2.0","id":true,"method":"x"}', "id must be a string, number or null"),
        ('{"jsonrpc":"2.0","id":{},"method":"x"}', "id must be a string, number or null"),
        ('{"jsonrpc":"2.0","id":1,"method":"x","params":"s"}', "params must be an object or array"),
        ('{"jsonrpc":"2.0","result":1}', "response without id"),
        ('{"jsonrpc":"2.0","id":1,"error":"boom"}', "error needs an integer code"),
        ('{"jsonrpc":"2.0","id":1,"error":{"code":"x"}}', "error needs an integer code"),
    ],
)
def test_problems_are_reported_not_raised(text: str, problem: str) -> None:
    (m,) = jsonrpc.parse(text).messages
    assert problem in m.problems


def test_error_value_kept_when_not_an_object() -> None:
    (m,) = jsonrpc.parse('{"jsonrpc":"2.0","id":1,"error":"boom"}').messages
    assert m.error == {"value": "boom"}


def test_batch_exposes_every_element() -> None:
    # A batch must never hide a tools/call from policy (Watch out 4).
    text = json.dumps(
        [
            {"jsonrpc": "2.0", "id": "a", "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_doc"}},
            "junk",
        ]
    )
    body = jsonrpc.parse(text)
    assert body.ok and body.batch
    assert [m.kind for m in body.messages] == ["request", "notification", "request", "invalid"]
    assert body.methods == ("tools/list", "notifications/initialized", "tools/call")
    assert [m.id for m in body.messages[:3]] == ["a", None, 2]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (None, "empty body"),
        (b"", "empty body"),
        ("  \n", "empty body"),
        ("[]", "empty batch"),
        ('{"a": NaN}', "NaN is not valid JSON"),
        ('{"a": -Infinity}', "-Infinity is not valid JSON"),
        (b'{"a": "\xff"}', "not UTF-8"),
    ],
)
def test_bad_bodies(body: str | bytes | None, message: str) -> None:
    out = jsonrpc.parse(body)
    assert not out.ok and out.error is not None and message in out.error.message


def test_parse_error_has_position() -> None:
    out = jsonrpc.parse('{"jsonrpc": "2.0",\n "id": 1,, "method": "x"}')
    assert out.error is not None and not out.messages
    assert (out.error.line, out.error.column, out.error.position) == (2, 10, 28)  # the second comma


def test_depth_limit() -> None:
    ok = "[" * 32 + "]" * 32
    assert jsonrpc.parse(ok).ok
    deep = jsonrpc.parse("[" * 33 + "]" * 33)
    assert deep.error is not None and "deeper than 32" in deep.error.message
    huge = jsonrpc.parse("[" * 200_000 + "]" * 200_000)  # past the C parser's recursion limit
    assert huge.error is not None


def test_duplicate_keys_reported() -> None:
    out = jsonrpc.parse('{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}')
    assert out.duplicate_keys == ("method",)
    assert out.messages[0].method == "tools/call"  # Python keeps the last; policy sees the flag


@pytest.mark.parametrize(("name", "rec"), records("mcp") + records("a2a"))
def test_lab_bodies(name: str, rec: dict) -> None:
    req = request_body(rec)
    if rec["request"]["method"] == "POST":
        body = jsonrpc.parse(req)
        assert body.ok and not body.batch, name
        (m,) = body.messages
        assert m.kind == "request" and m.method == rec["meta"]["jsonrpc_method"]
    resp = response_body(rec)
    if resp is not None and rec["request"]["method"] == "POST":
        (r,) = jsonrpc.parse(resp).messages
        assert r.kind in ("result", "error") and r.id == m.id and type(r.id) is type(m.id)
