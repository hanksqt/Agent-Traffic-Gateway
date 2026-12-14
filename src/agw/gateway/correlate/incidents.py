"""Incidents (PROJECT_SPEC.md 3.14): one chain of related steps, reported together.

A step that hits a rule opens an incident or joins one. Steps join by trace id (method `trace`,
confidence 1.0), or else by agent identity, anchored to an inbound task or to each other within
`heuristic_window_seconds` (method `heuristic`, confidence 0.6). One heuristic link makes the
whole incident heuristic: the chain is only as sure as its weakest join. Steps seen before an
incident opens are kept for a while, so the incident shows what led to the hit.
"""

import json
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from agw.gateway.correlate.trace import Origin
from agw.gateway.events import now_iso

CONFIDENCE = {"trace": 1.0, "heuristic": 0.6}
SEVERITY = ("low", "medium", "high", "critical")
CONTAINING = frozenset({"withhold", "redact"})
# Data stopped before it left: the decision blocked an exfiltration rule
DATA_RULES = frozenset({"AGW-DLP-001", "AGW-DLP-002", "AGW-FLOW-001"})


@dataclass(frozen=True)
class Step:
    event_id: str
    ts: str
    action: str
    src: str
    dst: str
    rules: tuple[str, ...]
    decision: str
    enforced: bool = False
    would_block: bool = False
    severity: str | None = None
    trace_id: str | None = None
    agent: str | None = None  # the local agent this step belongs to
    peer: str | None = None  # an A2A peer involved, if any
    at: float = 0.0  # monotonic time the step happened: order and windows

    def public(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "ts": self.ts,
            "action": self.action,
            "src": self.src,
            "dst": self.dst,
            "rules": list(self.rules),
            "decision": self.decision,
        }


@dataclass
class Incident:
    id: str
    method: str
    opened_at: str
    updated_at: str
    last: float  # monotonic time of the latest step
    traces: set[str] = field(default_factory=set)
    anchors: set[str] = field(default_factory=set)  # event ids of inbound tasks it started from
    steps: list[Step] = field(default_factory=list)

    def add(self, step: Step) -> bool:
        if any(s.event_id == step.event_id and s.action == step.action for s in self.steps):
            return False
        self.steps.append(step)
        self.steps.sort(key=lambda s: s.at)  # when each step happened
        if step.trace_id:
            self.traces.add(step.trace_id)
        self.last = max(self.last, step.at)
        self.updated_at = now_iso()
        return True

    @property
    def agents(self) -> list[str]:
        return sorted({s.agent for s in self.steps if s.agent})

    @property
    def peers(self) -> list[str]:
        return sorted({s.peer for s in self.steps if s.peer})

    @property
    def severity(self) -> str | None:
        found = [s.severity for s in self.steps if s.severity in SEVERITY]
        return max(found, key=SEVERITY.index) if found else None

    @property
    def outcome(self) -> str:
        return outcome(self.steps)

    def summary(self) -> str:
        rules = sorted({r for s in self.steps for r in s.rules})
        who = ", ".join(self.peers + self.agents) or "unknown"
        n = len(self.steps)
        return (
            f"{who}: {', '.join(rules) or 'no rules'} over {n} step{'s' * (n != 1)}, "
            f"{self.method} correlation, outcome {self.outcome}."
        )

    def record(self) -> dict[str, Any]:
        """The flat (dotted) record written as one line per update."""
        trace_id = next(iter(sorted(self.traces)), None) if self.method == "trace" else None
        return {
            "incident.id": self.id,
            "opened_at": self.opened_at,
            "updated_at": self.updated_at,
            "correlation.method": self.method,
            "correlation.confidence": CONFIDENCE[self.method],
            "trace.id": trace_id,
            "agents": self.agents,
            "peers": self.peers,
            "severity": self.severity,
            "outcome": self.outcome,
            "steps": [s.public() for s in self.steps],
            "summary": self.summary(),
        }


def outcome(steps: Iterable[Step]) -> str:
    steps = list(steps)
    enforced = [s for s in steps if s.enforced]
    if any(s.decision in CONTAINING or DATA_RULES & set(s.rules) for s in enforced):
        return "contained"
    if enforced:
        return "blocked"
    if any(s.would_block for s in steps):
        return "alerted"
    return "open"


def new_id() -> str:
    return f"agw-inc-{uuid.uuid7()}"  # never INC-, which the fake tickets use


class Incidents:
    def __init__(
        self,
        write: Callable[[dict[str, Any]], Any],
        window: float = 120.0,
        ttl: float = 900.0,
        clock: Callable[[], float] = time.monotonic,
        backlog: int = 2048,
    ) -> None:
        self.write = write
        self.window = window
        self.ttl = ttl
        self._clock = clock
        self._open: list[Incident] = []
        self._recent: deque[Step] = deque(maxlen=backlog)

    def clear(self) -> None:
        self._open.clear()
        self._recent.clear()

    def _expire(self, now: float) -> None:
        self._open = [i for i in self._open if now - i.last <= self.ttl]
        while self._recent and now - self._recent[0].at > self.ttl:
            self._recent.popleft()

    def _find(self, step: Step, now: float) -> Incident | None:
        for inc in reversed(self._open):
            if step.trace_id and step.trace_id in inc.traces:
                return inc
            if step.event_id in inc.anchors:
                return inc
        if not step.rules or not step.agent:
            return None
        for inc in reversed(self._open):
            if step.agent in inc.agents and now - inc.last <= self.window:
                if inc.method == "trace" and step.trace_id:
                    continue  # a different trace: a different chain
                inc.method = "heuristic"
                return inc
        return None

    def observe(
        self, steps: Iterable[Step], origin: Origin | None = None, task: Origin | None = None
    ) -> Incident | None:
        """Add the steps of one exchange. `origin` is the recorded start of the steps' trace;
        `task` an inbound task to the same agent within the window (heuristic anchor)."""
        steps = list(steps)
        if not steps:
            return None
        now = self._clock()
        self._expire(now)
        inc = next((i for s in steps if (i := self._find(s, now)) is not None), None)
        if inc is None and any(s.rules for s in steps):
            inc = self._open_for(steps, origin, task, now)
        if inc is None:
            self._recent.extend(steps)
            return None
        changed = False
        for s in steps:
            changed |= inc.add(s)
        if changed:
            self.write(inc.record())
        return inc

    def _open_for(
        self, steps: list[Step], origin: Origin | None, task: Origin | None, now: float
    ) -> Incident:
        trace_id = next((s.trace_id for s in steps if s.trace_id), None)
        agent = next((s.agent for s in steps if s.agent), None)
        stamp = now_iso()
        if trace_id and (origin is not None or task is None):
            inc = Incident(new_id(), "trace", stamp, stamp, now)
            earlier = [s for s in self._recent if s.trace_id == trace_id]
        else:
            inc = Incident(new_id(), "heuristic", stamp, stamp, now)
            since = task.started_at if task is not None else now - self.window
            earlier = [s for s in self._recent if agent and s.agent == agent and s.at >= since]
            if task is not None:
                inc.anchors.add(task.event_id)
        if origin is not None:
            inc.anchors.add(origin.event_id)
        for s in earlier:
            inc.add(s)
        self._open.append(inc)
        return inc


def latest(lines: Iterable[str]) -> list[dict[str, Any]]:
    """The current state of every incident in an incidents.jsonl (one line per update), in
    the order they opened. Broken lines are skipped."""
    out: dict[str, dict[str, Any]] = {}
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        iid = (rec.get("incident") or {}).get("id") if isinstance(rec, dict) else None
        if isinstance(iid, str):
            out[iid] = rec  # dicts keep first-insertion order; the value is the newest
    return list(out.values())
