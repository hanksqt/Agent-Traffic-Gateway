"""Evaluate every applicable rule, keep every hit, then decide (PROJECT_SPEC.md 3.9).

Rules never short-circuit: A08 must show AGW-DLP-001 even though AGW-EGR-001 blocks the same
request. The decision is the strongest enforce action among the hits; monitor mode turns it into
an alert and records `would_block`.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agw.gateway.context import Peer, Registry, Service
from agw.gateway.parsers import jsonrpc, mcp
from agw.gateway.parsers.classify import Classified
from agw.gateway.parsers.headers import Headers
from agw.gateway.policy.actions import BLOCKING, strongest
from agw.gateway.policy.loader import Bundle
from agw.gateway.state import GatewayState


@dataclass(frozen=True)
class Hit:
    rule_id: str
    name: str
    severity: str
    action: str  # the enforce action for this situation
    monitor_action: str  # what monitor mode does instead (alert unless policy says otherwise)
    evidence: Mapping[str, Any]
    response: str | None = None  # block shape: request, mismatch, tool_error, card, a2a, list

    def event(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "severity": self.severity,
            "action": self.action,
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class Decision:
    mode: str
    action: str  # what the gateway does now: enforce actions only in enforce mode
    would_block: bool
    hits: tuple[Hit, ...]

    @property
    def enforced(self) -> bool:
        return self.action in BLOCKING

    @property
    def primary(self) -> Hit | None:
        """The first hit (in pipeline order) carrying the decided enforce action: its rule names
        the response and picks its shape."""
        target = strongest(h.action for h in self.hits)
        return next((h for h in self.hits if h.action == target), None)


def decide(hits: Iterable[Hit | None], mode: str) -> Decision:
    real = tuple(h for h in hits if h is not None)
    enforce_action = strongest(h.action for h in real)
    if mode == "enforce":
        action = enforce_action
    else:
        action = strongest(h.monitor_action for h in real)
        action = "alert" if action in BLOCKING else action
    # would_block records what enforce mode would have done; in enforce mode it simply did it
    return Decision(mode, action, mode != "enforce" and enforce_action in BLOCKING, real)


@dataclass
class Env:
    """What the rules read: the policy bundle, the registry and the gateway state."""

    bundle: Bundle
    registry: Registry
    state: GatewayState
    now: Callable[[], float] | None = None
    taint: Any = None  # correlate.taint.TaintStore, when the gateway keeps one

    @property
    def policy(self):  # noqa: ANN201 - Policy, without an import cycle in type checkers
        return self.bundle.policy

    def hit(
        self,
        rule_id: str,
        evidence: Mapping[str, Any],
        *,
        lower: bool = False,
        action: str | None = None,
        response: str | None = None,
        situation: str | None = None,
    ) -> Hit | None:
        cfg = self.bundle.policy.rules[rule_id]
        if not cfg.enabled:
            return None
        act = action or cfg.enforce.pick(lower)
        if act == "allow":
            return None
        if situation == "list" and act == "block":
            act = "remove"  # a tools/list entry is filtered out, the rest of the list goes on
        if situation == "response" and act == "block":
            act = "redact"  # the request already went upstream: its answer is replaced
        mon = cfg.monitor.pick(lower) if cfg.monitor else "alert"
        return Hit(rule_id, cfg.name, cfg.severity, act, mon, evidence, response)


@dataclass
class Exchange:
    """One HTTP request as the rules see it."""

    mode: str
    src: Peer
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    sni: str | None
    host: str | None  # Host header, lowercased, without the port
    service: Service
    dst_zone: str
    lower: bool  # the request's data moves to a lower-trust zone
    method: str
    url: str
    path: str
    headers: Headers
    body: bytes | None
    cls: Classified
    trace_id: str | None = None
    reply_lower: bool = False  # the response's data moves to a lower-trust zone
    notes: dict[str, Any] = field(default_factory=dict)

    @property
    def rpc(self) -> jsonrpc.Body | None:
        return self.cls.body

    @property
    def rpc_ok(self) -> bool:
        return self.rpc is not None and self.rpc.ok

    @property
    def requests(self) -> list[jsonrpc.Message]:
        if not self.rpc_ok:
            return []
        return [m for m in self.rpc.messages if m.kind in ("request", "notification")]  # type: ignore[union-attr]

    @property
    def mcp_requests(self) -> list[mcp.Request]:
        return [mcp.parse_request(m) for m in self.requests]

    @property
    def first_id(self) -> jsonrpc.Id:
        reqs = [m for m in self.requests if m.has_id]
        return reqs[0].id if reqs else None


Rule = Callable[[Exchange, Env], Iterable[Hit | None]]


def evaluate(rules: Iterable[Rule], x: Exchange, env: Env) -> list[Hit]:
    """Every rule runs; their hits keep pipeline order."""
    out: list[Hit] = []
    for rule in rules:
        out += [h for h in rule(x, env) if h is not None]
    return out
