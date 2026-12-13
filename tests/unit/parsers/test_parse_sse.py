import pytest

from agw.gateway.parsers.sse import Event, Parser, SseLimitError, parse_all, serialize
from tests.unit.parsers.lab_records import chunks, find


def bytewise(data: bytes) -> list[bytes]:
    return [data[i : i + 1] for i in range(len(data))]


def datas(events: list[Event]) -> list[str]:
    return [e.data for e in events]


@pytest.mark.parametrize("le", ["\n", "\r\n", "\r"])
@pytest.mark.parametrize("split", ["whole", "bytewise"])
def test_line_endings(le: str, split: str) -> None:
    raw = f"data: 1{le}data: 2{le}{le}event: e{le}id: 7{le}data: 3{le}{le}".encode()
    events, ending = parse_all([raw] if split == "whole" else bytewise(raw))
    assert datas(events) == ["1\n2", "3"] and ending == le
    assert (events[1].event, events[1].id, events[1].partial) == ("e", "7", False)


def test_lab_stream_bytewise_matches_whole() -> None:
    raw = b"".join(chunks(find("lab-015-SendStreamingMessage-fieldops")))
    whole, le1 = parse_all([raw])
    one, le2 = parse_all(bytewise(raw))
    assert whole == one and le1 == le2 == "\r\n" and len(whole) == 4


def test_cr_at_chunk_end_then_lf() -> None:
    p = Parser()
    assert p.feed(b"data: a\r") == []
    assert datas(p.feed(b"\n\r\n")) == ["a"]
    assert p.line_ending == "\r\n"


def test_cr_dispatches_without_waiting_for_a_possible_lf() -> None:
    p = Parser()
    assert datas(p.feed(b"data: a\r\r")) == ["a"]  # a lone \r ends the line now
    assert p.close() == [] and p.line_ending == "\r"
    q = Parser()
    q.feed(b"data: a\r")
    assert q.close() == [Event("a", size=8, partial=True)] and q.line_ending == "\r"


def test_cr_alone_detected_on_next_chunk() -> None:
    p = Parser()
    p.feed(b"data: a\r")
    assert datas(p.feed(b"\rdata: b\r\r")) == ["a", "b"] and p.line_ending == "\r"


def test_fields_and_comments() -> None:
    raw = (
        b": keepalive\n"
        b"retry: 3000\nretry: soon\nid: x\0y\nid: 9\ndata:nospace\ndata:  two spaces\ndata\n"
        b"unknown: z\n\n"
    )
    p = Parser()
    (e,) = p.feed(raw)
    assert e.data == "nospace\n two spaces\n" and e.comments == (" keepalive",)
    assert (e.retry, e.id, p.last_event_id) == (3000, "9", "9")


def test_events_without_data_are_not_dispatched() -> None:
    events, _ = parse_all([b"event: x\n\n: only a comment\n\n\n\ndata: real\n\n"])
    assert datas(events) == ["real"] and events[0].event is None  # the type reset


def test_bom_only_at_stream_start() -> None:
    events, _ = parse_all(bytewise("﻿data: a\n\ndata: ﻿b\n\n".encode()))
    assert datas(events) == ["a", "﻿b"]


def test_utf8_split_inside_a_character() -> None:
    raw = "data: héllo ✓ 日本\n\n".encode()
    cut = raw.index("✓".encode()) + 1  # inside the three-byte character
    events, _ = parse_all([raw[:cut], raw[cut:]])
    assert datas(events) == ["héllo ✓ 日本"]


def test_invalid_utf8_is_replaced_not_raised() -> None:
    events, _ = parse_all([b"data: \xff\n\n"])
    assert datas(events) == ["�"]


def test_final_partial_event() -> None:
    p = Parser()
    assert p.feed(b"data: done\n\ndata: tail") == [Event("done", size=11)]
    (tail,) = p.close()
    assert tail.data == "tail" and tail.partial
    assert p.close() == []
    with pytest.raises(ValueError, match="closed"):
        p.feed(b"x")


def test_comment_only_tail_is_still_seen() -> None:
    p = Parser()
    p.feed(b": hidden")
    (tail,) = p.close()
    assert tail.partial and tail.comments == (" hidden",) and tail.data == ""


def test_event_size_limit() -> None:
    p = Parser(max_event_bytes=64)
    assert datas(p.feed(b"data: " + b"a" * 40 + b"\n\n")) == ["a" * 40]
    with pytest.raises(SseLimitError):
        p.feed(b"data: " + b"a" * 40 + b"\ndata: " + b"b" * 40 + b"\n")


def test_unterminated_line_hits_the_limit_too() -> None:
    p = Parser(max_event_bytes=1024)
    with pytest.raises(SseLimitError):
        for _ in range(2000):
            p.feed(b"x")


def test_default_limit_is_one_mebibyte() -> None:
    big = b"data: " + b"a" * (1024 * 1024) + b"\n\n"
    with pytest.raises(SseLimitError):
        parse_all([big])
    ok = b"data: " + b"a" * (1024 * 1024 - 100) + b"\n\n"
    assert len(parse_all([ok])[0][0].data) == 1024 * 1024 - 100


@pytest.mark.parametrize("le", ["\n", "\r\n", "\r", None])
def test_serializer_uses_the_stream_line_ending(le: str | None) -> None:
    out = serialize('{"a":1}\nline2\r\nline3', le, event="message", id="5")
    expected = le or "\n"
    assert out.endswith((expected * 2).encode())
    assert out.decode().split(expected)[:5] == [
        "event: message",
        "id: 5",
        'data: {"a":1}',
        "data: line2",
        "data: line3",
    ]
    (e,), ending = parse_all([out])
    assert (e.data, e.event, e.id, ending) == ('{"a":1}\nline2\nline3', "message", "5", expected)
