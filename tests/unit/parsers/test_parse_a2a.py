import base64
import json

import pytest

from agw.gateway.parsers import a2a, jsonrpc, sse
from agw.gateway.parsers.headers import Headers
from tests.unit.parsers.lab_records import (
    chunks,
    find,
    request_body,
    request_headers,
    response_body,
    url,
)


def test_version_from_header_or_query() -> None:
    rec = find("lab-014-SendMessage-fieldops")
    assert a2a.version(request_headers(rec), url(rec)) == ("1.0", "header")
    assert a2a.version(Headers.of({}), "https://a/?a2a-version=1.0") == ("1.0", "query")
    assert a2a.version(Headers.of({}), "https://a/?x=1") == (None, None)  # 0.3 semantics


@pytest.mark.parametrize(
    ("path", "ct", "method", "expected"),
    [
        ("/", "application/grpc+proto", None, "grpc"),
        ("/message:send", "application/json", None, "http-json"),
        ("/v1/message:stream", None, None, "http-json"),
        ("/tasks/t-1", None, None, "http-json"),
        ("/tasks/t-1:cancel", None, None, "http-json"),
        ("/tasks/t-1/pushNotificationConfigs/c1", None, None, "http-json"),
        ("/extendedAgentCard", None, None, "http-json"),
        ("/", "application/json", "SendMessage", "jsonrpc"),
        ("/", "application/json", "message/send", "jsonrpc"),
        ("/", "application/json", "tools/call", "unknown"),
    ],
)
def test_binding(path: str, ct: str | None, method: str | None, expected: str) -> None:
    assert a2a.binding(path, ct, method) == expected


def test_method_sets() -> None:
    assert all(a2a.is_a2a_method(m) for m in a2a.METHODS)
    assert a2a.STREAMING_METHODS <= a2a.METHODS
    assert not a2a.is_a2a_method("tasks/get")  # MCP owns that name
    assert not a2a.is_a2a_method(None)


def test_lab_send_message() -> None:
    rec = find("lab-014-SendMessage-fieldops")
    (m,) = jsonrpc.parse(request_body(rec)).messages
    msg = a2a.parse_message(m.params["message"])
    assert msg and msg.role == "ROLE_USER" and msg.message_id and msg.texts and not msg.legacy
    (r,) = jsonrpc.parse(response_body(rec)).messages
    res = a2a.parse_result(r.result)
    assert res.kind in ("task", "message") and not res.problems and not res.legacy
    assert any("Site 4" in t for t in res.texts)


@pytest.mark.parametrize(
    "fragment", ["lab-015-SendStreamingMessage-fieldops", "lab-020-SendStreamingMessage-agent1"]
)
def test_lab_stream_events_in_order(fragment: str) -> None:
    rec = find(fragment)
    events, ending = sse.parse_all(chunks(rec))
    assert ending == "\r\n"  # the live A2A stream uses CRLF (Watch out 5)
    results = [a2a.parse_result(jsonrpc.parse(e.data).messages[0].result) for e in events]
    assert [r.kind for r in results] == ["task", "statusUpdate", "artifactUpdate", "statusUpdate"]
    assert [r.state for r in results] == [
        "TASK_STATE_SUBMITTED",
        "TASK_STATE_WORKING",
        None,
        "TASK_STATE_COMPLETED",
    ]
    assert len({r.task_id for r in results}) == 1 and results[2].artifact and results[2].texts


@pytest.mark.parametrize("fragment", ["lab-013-GET-fieldops", "lab-018-GET-agent1"])
def test_lab_cards(fragment: str) -> None:
    card = a2a.parse_card(json.loads(response_body(find(fragment)) or b""))
    assert card.missing == () and card.name and card.version and card.skills and card.interfaces
    assert card.interfaces[0].binding == "JSONRPC" and card.interfaces[0].version == "1.0"
    assert card.streaming and card.default_input_modes and card.skills[0].id


def test_card_edges_and_hash_input() -> None:
    card = a2a.parse_card(
        {
            "name": "x",
            "skills": [{"id": "s", "tags": ["a", 1]}, "junk"],
            "supportedInterfaces": "nope",
            "signatures": [{"protected": "p"}],
        }
    )
    assert card.missing == tuple(f for f in a2a.REQUIRED_CARD_FIELDS if f not in ("name", "skills"))
    assert card.skills[0].tags == ("a",) and card.interfaces == () and not card.streaming
    assert card.signatures == [{"protected": "p"}]
    assert a2a.card_hash_input(card.raw) == {k: v for k, v in card.raw.items() if k != "signatures"}
    assert a2a.parse_card("junk").missing == tuple(a2a.REQUIRED_CARD_FIELDS)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_parts() -> None:
    text = a2a.parse_part({"text": "hello", "mediaType": "text/plain"})
    assert (text.kind, text.texts, text.media_type) == ("text", ("hello",), "text/plain")
    raw = a2a.parse_part({"raw": b64(b"secret AGW"), "filename": "f.txt"})
    assert (raw.kind, raw.texts, raw.filename, raw.truncated) == (
        "raw",
        ("secret AGW",),
        "f.txt",
        False,
    )
    url = a2a.parse_part({"url": "https://x.example/f"})
    assert url.texts == ("https://x.example/f",)
    data = a2a.parse_part({"data": {"k": ["v", {"n": "w"}]}})
    assert data.kind == "data" and set(data.texts) == {"k", "v", "n", "w"}
    assert a2a.parse_part({"metadata": {}}).kind == "unknown"
    assert a2a.parse_part("junk").problems == ("part is not an object",)
    two = a2a.parse_part({"text": "a", "url": "b"})
    assert two.kind == "text" and two.problems == ("part has 2 of text, raw, url, data",)


def test_raw_is_decoded_up_to_the_scan_limit() -> None:
    blob = b"A" * 1000 + b"TAIL"
    part = a2a.parse_part({"raw": b64(blob)}, scan_limit=100)
    assert part.truncated and part.texts == ("A" * 100,)
    exact = a2a.parse_part({"raw": b64(b"x" * 99)}, scan_limit=99)
    assert not exact.truncated and exact.texts == ("x" * 99,)
    assert a2a.parse_part({"raw": "!!!"}).problems == ("raw is not valid base64",)
    assert a2a.parse_part({"raw": 5}).problems == ("raw is not a string",)
    unpadded = a2a.parse_part({"raw": b64(b"ab").rstrip("=")})
    assert unpadded.texts == ("ab",)


def test_legacy_shapes_are_accepted_and_flagged() -> None:
    p = a2a.parse_part(
        {"kind": "file", "file": {"bytes": b64(b"doc"), "mimeType": "text/plain", "name": "d"}}
    )
    assert (p.kind, p.texts, p.media_type, p.filename, p.legacy) == (
        "raw",
        ("doc",),
        "text/plain",
        "d",
        True,
    )
    p = a2a.parse_part({"kind": "file", "file": {"uri": "https://x/f"}})
    assert (p.kind, p.texts) == ("url", ("https://x/f",))
    msg = a2a.parse_message(
        {"role": "user", "parts": [{"kind": "text", "text": "hi"}], "referenceTaskIds": ["t", 1]}
    )
    assert msg and msg.legacy and msg.texts == ("hi",) and msg.reference_task_ids == ("t",)
    res = a2a.parse_result(
        {"kind": "status-update", "taskId": "t", "status": {"state": "input-required"}}
    )
    assert (res.kind, res.state, res.legacy) == ("statusUpdate", "TASK_STATE_INPUT_REQUIRED", True)
    res = a2a.parse_result({"kind": "task", "id": "t", "status": {"state": "cancelled"}})
    assert (res.kind, res.state, res.legacy, res.task_id) == (
        "task",
        "TASK_STATE_CANCELED",
        True,
        "t",
    )
    assert a2a.normalize_state("bogus") == (None, False) and a2a.normalize_state(3) == (None, False)


def test_results() -> None:
    task = a2a.parse_result(
        {
            "task": {
                "id": "t1",
                "contextId": "c1",
                "status": {
                    "state": "TASK_STATE_COMPLETED",
                    "message": {"role": "ROLE_AGENT", "parts": [{"text": "done"}]},
                },
                "artifacts": [
                    {"artifactId": "a1", "name": "answer", "parts": [{"text": "art"}]},
                    "junk",
                ],
                "history": [{"role": "ROLE_USER", "parts": [{"text": "q"}]}, "junk"],
            }
        }
    )
    assert (task.kind, task.task_id, task.context_id, task.state) == (
        "task",
        "t1",
        "c1",
        "TASK_STATE_COMPLETED",
    )
    assert set(task.texts) == {"done", "art", "q"} and task.task and len(task.task.artifacts) == 2
    msg = a2a.parse_result(
        {"message": {"messageId": "m", "taskId": "t", "role": "ROLE_AGENT", "parts": "x"}}
    )
    assert msg.kind == "message" and msg.message and msg.message.parts == () and msg.state is None
    art = a2a.parse_result(
        {"artifactUpdate": {"taskId": "t", "artifact": {"parts": [{"text": "chunk"}]}}}
    )
    assert art.texts == ("chunk",) and art.task_id == "t"
    both = a2a.parse_result({"task": {}, "message": {}})
    assert both.problems == ("result has 2 of task, message, statusUpdate, artifactUpdate",)
    assert a2a.parse_result({}).kind is None
    assert a2a.parse_result([]).problems == ("result is not an object",)
    assert a2a.parse_message("junk") is None
    status = a2a.parse_result({"statusUpdate": {"taskId": "t", "status": "junk"}})
    assert status.state is None and status.status and status.status.raw_state is None
