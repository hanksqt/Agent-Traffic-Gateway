"""AGW-FLOW-001 (PROJECT_SPEC.md 2.11): a confidential tool result inside a task that started
outside, in a lower-trust zone.

Confidential means a classification marker, a canary or a secret in the result. When the trace
links the call to an inbound task from the internet zone, the result is withheld. With only a
heuristic link (the agent did not propagate trace context) the rule alerts, unless the policy
says `flow_requires_trace: false`. This control does not depend on wording: a paraphrase that
beats AGW-DLP-002 never gets the data in the first place.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from agw.gateway.correlate.trace import Origin
from agw.gateway.dlp.detectors import Match, evidence
from agw.gateway.parsers.textwalk import walk
from agw.gateway.policy.engine import Env, Exchange, Hit
from agw.gateway.rules.dlp import scan


@dataclass(frozen=True)
class Confidential:
    markers: tuple[str, ...]
    matches: tuple[Match, ...]


def result_items(result: Any) -> list[tuple[str, str]]:
    return [(t.pointer, t.text) for t in walk(result)]


def confidential(env: Env, items: Iterable[tuple[str, str]]) -> Confidential | None:
    items = list(items)
    markers = tuple(m for m in env.policy.markers if any(m in text for _, text in items))
    matches = tuple(scan(env, items))
    return Confidential(markers, matches) if markers or matches else None


def flow(
    x: Exchange,
    env: Env,
    conf: Confidential | None,
    link: str | None,
    origin: Origin | None,
    tool: str | None,
) -> Hit | None:
    if conf is None or link is None:
        return None
    ev: dict[str, Any] = {
        "server": x.service.id,
        "tool": tool,
        "correlation": link,
        "trace_id": x.trace_id,
        "origin_zone": origin.zone if origin else None,
        "origin_peer": origin.peer if origin else None,
        "markers": list(conf.markers),
        "matches": evidence(conf.matches),
        "reason": "confidential result in a task started outside",
    }
    if link == "heuristic" and env.policy.correlation.get("flow_requires_trace", True):
        return env.hit("AGW-FLOW-001", ev, action="alert", response="withhold")
    return env.hit("AGW-FLOW-001", ev, response="withhold")
