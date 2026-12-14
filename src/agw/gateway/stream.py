"""The SSE inspector (PROJECT_SPEC.md Phase 9 task 5): a `flow.response.stream` callable.

mitmproxy calls it with every chunk and once with b"" at the end. Chunk boundaries are
arbitrary, so it holds bytes until an event is complete (a blank line), inspects that event, and
sends the event's own bytes on unchanged when it is clean. A check may replace an event: with
`cut` the rest of the stream is dropped (a DLP hit), without it the stream goes on (an MCP
response rewritten in place). Splitting on blank lines in the raw bytes keeps clean events
byte for byte, comments and keep-alives included.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from agw.gateway.parsers import sse

# A blank line: one line terminator right after another. \r\n counts as one terminator, so a
# lone \r must not be followed by \n.
BLANK = re.compile(rb"(?:\r\n|\r(?!\n)|\n)(?:\r\n|\r(?!\n)|\n)")
LINE_END = re.compile(rb"\r\n|\r|\n")


@dataclass(frozen=True)
class Verdict:
    replacement: bytes | None = None  # bytes to send instead of the event
    cut: bool = False  # drop everything after it


CLEAN = Verdict()
Check = Callable[[sse.Event, str], Verdict]
OnLimit = Callable[[], bool]  # True: cut the stream (enforce); False: stop inspecting


class SseInspector:
    def __init__(
        self,
        check: Check,
        on_limit: OnLimit,
        keep: bool = False,
        max_event_bytes: int = sse.MAX_EVENT_BYTES,
    ) -> None:
        self.check = check
        self.on_limit = on_limit
        self.max_event_bytes = max_event_bytes
        self.bytes = 0
        self.chunks: list[bytes] | None = [] if keep else None
        self.line_ending: str | None = None
        self.events = 0
        self.replaced = 0
        self.cut = False
        self.passthrough = False
        self._held = bytearray()

    def __call__(self, data: bytes) -> bytes:
        self.bytes += len(data)
        if self.chunks is not None and data:
            self.chunks.append(data)
        if self.cut:
            return b""
        if self.passthrough:
            return data
        final = data == b""
        self._held += data
        if self.line_ending is None and (m := LINE_END.search(self._held)):
            ending = m.group().decode()
            # a trailing \r may still get its \n in the next chunk
            if ending != "\r" or m.end() < len(self._held) or final:
                self.line_ending = ending
        out = bytearray()
        for block in self._blocks(final):
            verdict = self._inspect(block)
            if verdict.replacement is None:
                out += block
                continue
            self.replaced += 1
            out += verdict.replacement
            if verdict.cut:
                self.cut = True
                self._held.clear()
                return bytes(out)
        if len(self._held) > self.max_event_bytes:
            if self.on_limit():
                self.cut = True
                self._held.clear()
                return bytes(out)
            self.passthrough = True
            out += self._held
            self._held.clear()
        return bytes(out)

    def _blocks(self, final: bool) -> list[bytes]:
        """Complete events (up to and including their blank line) taken from the held bytes;
        at the end of the stream, whatever is left as well."""
        blocks: list[bytes] = []
        start = 0
        held = bytes(self._held)
        for m in BLANK.finditer(held):
            if not final and m.end() == len(held) and held.endswith(b"\r"):
                break  # the \r may be the first half of \r\n
            blocks.append(held[start : m.end()])
            start = m.end()
        rest = held[start:]
        if final and rest:
            blocks.append(rest)
            rest = b""
        self._held = bytearray(rest)
        return blocks

    def _inspect(self, block: bytes) -> Verdict:
        events, ending = sse.parse_all([block], self.max_event_bytes)
        le = self.line_ending or ending or "\n"
        for ev in events:
            self.events += 1
            verdict = self.check(ev, le)
            if verdict.replacement is not None:
                return verdict
        return CLEAN
