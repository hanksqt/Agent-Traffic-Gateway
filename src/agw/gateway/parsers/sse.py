"""Incremental Server-Sent Events parser (WHATWG event-stream rules) and serializer.

Fed arbitrary byte chunks. Handles \\n, \\r\\n and \\r line endings (also split across chunks),
multi-line data, comments, event, id and retry fields, a leading BOM, UTF-8 split across chunks,
a 1 MiB event limit and a final event without its blank line. It remembers the stream's line
ending, so a replacement event is framed the way the client expects: the live A2A stream used
CRLF, and a parser that only splits on \\n\\n stops seeing events.
"""

import codecs
import re
from dataclasses import dataclass, field

MAX_EVENT_BYTES = 1024 * 1024  # PROJECT_SPEC.md 3.18, the MCP SDK's max_sse_event_size
TERMINATOR = re.compile(r"\r\n|\r|\n")


class SseLimitError(ValueError):
    """An event (or one unterminated line) passed the size limit: cut the stream."""


@dataclass(frozen=True)
class Event:
    data: str
    event: str | None = None
    id: str | None = None
    retry: int | None = None
    comments: tuple[str, ...] = ()
    size: int = 0  # bytes of the event's lines, as UTF-8
    partial: bool = (
        False  # the stream ended before its blank line: clients drop it, we still see it
    )


@dataclass
class _Pending:
    data: list[str] = field(default_factory=list)
    event: str | None = None
    id: str | None = None
    retry: int | None = None
    comments: list[str] = field(default_factory=list)
    size: int = 0
    lines: int = 0


class Parser:
    def __init__(self, max_event_bytes: int = MAX_EVENT_BYTES) -> None:
        self.max_event_bytes = max_event_bytes
        self.line_ending: str | None = None  # the first terminator seen
        self.last_event_id: str | None = None
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        # The current unterminated line, kept as pieces: each feed touches only its own text,
        # so a server trickling one long line byte by byte costs linear time, not quadratic.
        self._parts: list[str] = []
        self._part_bytes = 0
        self._after_cr = False  # the last chunk ended in \r: a leading \n belongs to it
        self._started = False
        self._pending = _Pending()
        self._closed = False

    def feed(self, chunk: bytes) -> list[Event]:
        if self._closed:
            raise ValueError("parser is closed")
        return self._consume(self._decoder.decode(chunk), final=False)

    def close(self) -> list[Event]:
        """End of stream: flush the decoder and any last line, then a partial event, if any."""
        if self._closed:
            return []
        self._closed = True
        events = self._consume(self._decoder.decode(b"", final=True), final=True)
        if self._after_cr and self.line_ending is None:
            self.line_ending = "\r"
        if self._parts:
            line = "".join(self._parts)
            self._parts, self._part_bytes = [], 0
            self._line(line)
        p = self._pending
        if p.data or p.comments or p.event is not None:
            events.append(self._event(partial=True))
        return events

    def _consume(self, text: str, final: bool) -> list[Event]:
        if not self._started and text:
            self._started = True
            if text.startswith("\ufeff"):
                text = text[1:]
        events: list[Event] = []
        start = 0
        if self._after_cr and text:
            self._after_cr = False
            crlf = text[0] == "\n"
            if self.line_ending is None:
                self.line_ending = "\r\n" if crlf else "\r"
            start = 1 if crlf else 0
        for m in TERMINATOR.finditer(text, start):
            ending = m.group()
            if ending == "\r" and m.end() == len(text) and not final:
                self._after_cr = True  # \r ends the line now; a \n in the next chunk is its pair
            elif self.line_ending is None:
                self.line_ending = ending
            line = "".join(self._parts) + text[start : m.start()]
            self._parts, self._part_bytes = [], 0
            if (ev := self._line(line)) is not None:
                events.append(ev)
            start = m.end()
        tail = text[start:]
        if tail:
            self._parts.append(tail)
            self._part_bytes += len(tail.encode("utf-8", "surrogatepass"))
            if self._part_bytes + self._pending.size > self.max_event_bytes:
                raise SseLimitError(f"SSE event larger than {self.max_event_bytes} bytes")
        return events

    def _line(self, line: str) -> Event | None:
        p = self._pending
        if line == "":
            if not p.data:
                # WHATWG: no data, no dispatch; the event type resets (comments go with it)
                self._pending = _Pending()
                return None
            return self._event(partial=False)
        p.size += len(line.encode("utf-8", "surrogatepass")) + 1
        p.lines += 1
        if p.size > self.max_event_bytes:
            raise SseLimitError(f"SSE event larger than {self.max_event_bytes} bytes")
        if line.startswith(":"):
            p.comments.append(line[1:])
            return None
        name, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        match name:
            case "data":
                p.data.append(value)
            case "event":
                p.event = value
            case "id":
                if "\0" not in value:
                    p.id = value
                    self.last_event_id = value
            case "retry":
                if value.isascii() and value.isdigit():
                    p.retry = int(value)
        return None

    def _event(self, partial: bool) -> Event:
        p = self._pending
        self._pending = _Pending()
        return Event(
            data="\n".join(p.data),
            event=p.event,
            id=p.id,
            retry=p.retry,
            comments=tuple(p.comments),
            size=p.size,
            partial=partial,
        )


def parse_all(
    chunks: list[bytes], max_event_bytes: int = MAX_EVENT_BYTES
) -> tuple[list[Event], str | None]:
    """Convenience: every event of a complete stream, and its line ending."""
    p = Parser(max_event_bytes)
    events = [e for c in chunks for e in p.feed(c)]
    events += p.close()
    return events, p.line_ending


def serialize(
    data: str,
    line_ending: str | None = "\n",
    event: str | None = None,
    id: str | None = None,
) -> bytes:
    """One event, framed with the stream's own line ending."""
    le = line_ending or "\n"
    lines = []
    if event is not None:
        lines.append(f"event: {event}")
    if id is not None:
        lines.append(f"id: {id}")
    lines += [f"data: {d}" for d in data.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return (le.join(lines) + le + le).encode("utf-8")
