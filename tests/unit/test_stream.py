"""The SSE inspector: clean events pass byte for byte, whatever the chunking; a hit replaces
its event with the stream's own line ending and drops the rest."""

import json

import pytest

from agw.gateway.parsers import sse
from agw.gateway.stream import CLEAN, SseInspector, Verdict

ERROR = '{"jsonrpc":"2.0","id":"7","error":{"code":-31403}}'


def checker(seen: list[str], cut: bool = True):  # noqa: ANN201
    def check(ev: sse.Event, le: str) -> Verdict:
        seen.append(ev.data)
        if "SECRET" in ev.data:
            return Verdict(sse.serialize(ERROR, le), cut=cut)
        return CLEAN

    return check


def feed(ins: SseInspector, stream: bytes, size: int) -> bytes:
    out = b"".join(ins(stream[i : i + size]) for i in range(0, len(stream), size))
    return out + ins(b"")


def events(le: str, *datas: str) -> bytes:
    return b"".join(sse.serialize(d, le, id=str(i)) for i, d in enumerate(datas))


@pytest.mark.parametrize("le", ["\r\n", "\n", "\r"])
@pytest.mark.parametrize("size", [1, 2, 3, 5, 64, 10_000])
def test_clean_stream_passes_unchanged(le: str, size: int) -> None:
    stream = (
        f": keep-alive{le}{le}".encode()
        + events(le, '{"a":1}', '{"b":"ü€"}')
        + f"retry: 5{le}data: x{le}{le}".encode()
    )
    seen: list[str] = []
    ins = SseInspector(checker(seen), lambda: True)
    assert feed(ins, stream, size) == stream
    assert seen == ['{"a":1}', '{"b":"ü€"}', "x"]
    assert ins.line_ending == le and ins.replaced == 0 and ins.bytes == len(stream)


@pytest.mark.parametrize("le", ["\r\n", "\n"])
def test_byte_by_byte_redaction(le: str) -> None:
    stream = events(le, '{"ok":1}', '{"text":"SECRET"}', '{"after":1}')
    seen: list[str] = []
    ins = SseInspector(checker(seen), lambda: True)
    out = feed(ins, stream, 1)
    want = sse.serialize('{"ok":1}', le, id="0") + sse.serialize(ERROR, le)
    assert out == want
    assert seen == ['{"ok":1}', '{"text":"SECRET"}']  # nothing after the cut is even read
    assert ins.cut and ins.replaced == 1
    assert ins(b"more") == b"" and ins(b"") == b""


def test_rewrite_without_cut_continues() -> None:
    stream = events("\n", '{"text":"SECRET"}', '{"after":1}')
    ins = SseInspector(checker([], cut=False), lambda: True)
    out = feed(ins, stream, 4)
    assert out == sse.serialize(ERROR, "\n") + sse.serialize('{"after":1}', "\n", id="1")
    assert not ins.cut and ins.replaced == 1


def test_partial_event_is_flushed_and_checked_at_the_end() -> None:
    seen: list[str] = []
    ins = SseInspector(checker(seen), lambda: True)
    assert ins(b"data: one\n\ndata: tw") == b"data: one\n\n"
    assert ins(b"o") == b""
    assert ins(b"") == b"data: two"
    assert seen == ["one", "two"]
    ins = SseInspector(checker([]), lambda: True)
    ins(b"data: SECRET")
    assert ins(b"") == sse.serialize(ERROR, "\n")


def test_crlf_split_across_chunks() -> None:
    seen: list[str] = []
    ins = SseInspector(checker(seen), lambda: True)
    out = ins(b"data: a\r\n\r") + ins(b"\ndata: b\r\n\r\n") + ins(b"")
    assert out == b"data: a\r\n\r\ndata: b\r\n\r\n" and seen == ["a", "b"]
    assert ins.line_ending == "\r\n"


def test_oversized_event_cuts_in_enforce_and_stops_inspecting_otherwise() -> None:
    big = b"data: " + b"x" * 50
    cut = SseInspector(checker([]), lambda: True, max_event_bytes=32)
    assert cut(big) == b"" and cut.cut and cut(b"\n\n") == b""
    seen: list[str] = []
    mon = SseInspector(checker(seen), lambda: False, max_event_bytes=32)
    assert mon(big) == big and mon.passthrough
    assert mon(b"\n\ndata: SECRET\n\n") == b"\n\ndata: SECRET\n\n" and seen == []


def test_capture_keeps_the_input_chunks() -> None:
    ins = SseInspector(checker([]), lambda: True, keep=True)
    for c in (b"data: 1\n", b"\n", b""):
        ins(c)
    assert ins.chunks == [b"data: 1\n", b"\n"]


def test_check_sees_json_events() -> None:
    seen: list[str] = []
    ins = SseInspector(checker(seen), lambda: True)
    payload = json.dumps({"jsonrpc": "2.0", "id": "1", "result": {"x": "y"}})
    feed(ins, sse.serialize(payload, "\n"), 7)
    assert json.loads(seen[0])["result"] == {"x": "y"}
