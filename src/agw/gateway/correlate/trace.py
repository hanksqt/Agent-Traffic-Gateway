"""W3C `traceparent`, boundary stamping and the stores that say where a trace started
(PROJECT_SPEC.md 2.8).

A peer outside the lab could reuse an internal trace id to confuse correlation, so an inbound
A2A request from a lower-trust zone gets a trace id the gateway made (`replace`), and the
gateway remembers that this trace started outside. agent1 continues the trace it receives, so
its MCP calls for that task carry the same id.
"""

import re
import secrets
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass

TRACEPARENT = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
STAMPING = ("replace", "add_if_missing", "off")


@dataclass(frozen=True)
class TraceParent:
    trace_id: str
    parent_id: str
    flags: str = "01"
    version: str = "00"

    def header(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.parent_id}-{self.flags}"


def parse(value: str | None) -> TraceParent | None:
    """A valid traceparent or None. All-zero ids and version ff are invalid; any flags value
    is accepted (the SDK sent 03)."""
    if not value:
        return None
    m = TRACEPARENT.match(value.strip().lower())
    if m is None:
        return None
    version, trace_id, parent_id, flags = m.groups()
    if version == "ff" or set(trace_id) == {"0"} or set(parent_id) == {"0"}:
        return None
    return TraceParent(trace_id, parent_id, flags, version)


def new() -> TraceParent:
    # token_hex never returns all zeros in practice; parse() would reject it if it did
    while (tp := parse(f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01")) is None:
        continue  # pragma: no cover
    return tp


def stamp(mode: str, incoming: str | None) -> tuple[TraceParent | None, bool]:
    """(the trace context to send on, whether the gateway made it) for an inbound request."""
    if mode not in STAMPING:
        raise ValueError(f"unknown boundary_stamping {mode!r}")
    current = parse(incoming)
    if mode == "off":
        return current, False
    if mode == "add_if_missing" and current is not None:
        return current, False
    return new(), True


@dataclass(frozen=True)
class Origin:
    """Where a trace started: an inbound task from `peer` in `zone` to local agent `agent`."""

    zone: str
    peer: str
    agent: str
    started_at: float  # monotonic
    event_id: str


class Origins:
    """trace id -> Origin, with a TTL, bounded (oldest dropped first)."""

    def __init__(
        self,
        ttl: float = 900.0,
        max_entries: int = 4096,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl = ttl
        self.max_entries = max_entries
        self._clock = clock
        self._items: OrderedDict[str, Origin] = OrderedDict()

    def record(self, trace_id: str, origin: Origin) -> None:
        self._items[trace_id] = origin
        self._items.move_to_end(trace_id)
        while len(self._items) > self.max_entries:
            self._items.popitem(last=False)

    def get(self, trace_id: str | None) -> Origin | None:
        if not trace_id:
            return None
        origin = self._items.get(trace_id)
        if origin is not None and self._clock() - origin.started_at > self.ttl:
            del self._items[trace_id]
            return None
        return origin

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)


class Tasks:
    """Recent inbound tasks per local agent, for heuristic correlation when an agent does not
    propagate trace context: same agent, within the window."""

    def __init__(
        self,
        window: float = 120.0,
        per_agent: int = 64,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.window = window
        self._clock = clock
        self._per_agent = per_agent
        self._items: dict[str, deque[Origin]] = {}

    def record(self, task: Origin) -> None:
        self._items.setdefault(task.agent, deque(maxlen=self._per_agent)).append(task)

    def recent(self, agent: str) -> Origin | None:
        """The latest inbound task to `agent` that started within the window."""
        tasks = self._items.get(agent)
        if not tasks:
            return None
        task = tasks[-1]
        return task if self._clock() - task.started_at <= self.window else None

    def clear(self) -> None:
        self._items.clear()
