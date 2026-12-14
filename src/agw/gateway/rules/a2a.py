"""A2A rules: unknown peer (001), Agent Card changed (002), injection markers (003), unsupported
binding or version (004)."""

from collections.abc import Iterable, Mapping
from typing import Any

from agw.gateway import pins as pinlib
from agw.gateway.parsers import a2a
from agw.gateway.policy.engine import Env, Exchange, Hit

A2A_KINDS = frozenset({"a2a-jsonrpc", "a2a-card", "a2a-http-json"})
MESSAGE_METHODS = frozenset(
    {"SendMessage", "SendStreamingMessage", "message/send", "message/stream"}
)
SUPPORTED_VERSIONS = frozenset({"1.0"})


def _is_a2a(x: Exchange) -> bool:
    return x.cls.kind in A2A_KINDS


def inbound(x: Exchange) -> bool:
    return x.service.kind == "local"


def peer_of(x: Exchange) -> str | None:
    if inbound(x):
        return x.src.identity if x.src.kind == "peer" else None
    return x.service.id if x.service.kind == "a2a" else None


def unknown_peer(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if not _is_a2a(x):
        return []
    if inbound(x):
        peer = env.bundle.policy.a2a_peers.get(x.src.identity) if x.src.kind == "peer" else None
        if peer is not None and x.service.id in peer.inbound_to:
            return []
        evidence = {"direction": "inbound", "source": x.src.identity, "to": x.service.id}
    else:
        if x.service.kind == "a2a":
            return []
        evidence = {"direction": "outbound", "host": x.host or x.sni}
    return [env.hit("AGW-A2A-001", evidence, lower=x.lower, response="request")]


def card_key(peer: str) -> str:
    return f"a2a:{peer}"


def active_card_quarantine(env: Env, peer: str) -> dict[str, Any] | None:
    rec = env.state.quarantined(card_key(peer))
    if rec is None:
        return None
    pin = env.bundle.pins.a2a.get(peer)
    if pin is not None and pin.pinned_at > str(rec.get("at", "")):
        env.state.release(card_key(peer))
        return None
    return rec


def peer_quarantined(x: Exchange, env: Env) -> Iterable[Hit | None]:
    peer = peer_of(x) if _is_a2a(x) else None
    if peer is None or active_card_quarantine(env, peer) is None:
        return []
    evidence = {"peer": peer, "reason": "Agent Card changed; peer quarantined until re-pinned"}
    return [env.hit("AGW-A2A-002", evidence, lower=x.lower, response="request")]


def binding(x: Exchange, env: Env) -> Iterable[Hit | None]:
    kind = x.cls.kind
    if kind == "a2a-http-json":
        reason = "HTTP+JSON binding"
    elif kind == "grpc":
        reason = "gRPC binding"
    elif kind == "a2a-jsonrpc":
        version, _ = a2a.version(x.headers, x.url)
        if version in SUPPORTED_VERSIONS:
            return []
        reason = "no A2A-Version (0.3 semantics)" if version is None else f"A2A-Version {version}"
    else:
        return []
    return [env.hit("AGW-A2A-004", {"reason": reason}, lower=x.lower, response="request")]


def message_texts(params: Any) -> list[str]:
    msg = a2a.parse_message(params.get("message")) if isinstance(params, Mapping) else None
    return list(msg.texts) if msg else []


def _all_tools(env: Env) -> set[str]:
    return {n for p in env.bundle.pins.mcp.values() for n in p.tools}


def _score_hit(env: Env, texts: list[str], lower: bool, response: str) -> Hit | None:
    score = env.bundle.heuristics.score(texts, _all_tools(env))
    if score.total < env.bundle.policy.message_threshold:
        return None
    evidence = {"score": score.total, "signals": list(score.signals)}
    return env.hit("AGW-A2A-003", evidence, lower=lower, response=response)


def injection(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if x.cls.kind != "a2a-jsonrpc":
        return []
    texts = [t for m in x.requests if m.method in MESSAGE_METHODS for t in message_texts(m.params)]
    return [_score_hit(env, texts, x.lower, "request")] if texts else []


def response_injection(x: Exchange, result: Any, env: Env) -> list[Hit]:
    """A peer's unary reply to a local agent is a message too."""
    if x.cls.kind != "a2a-jsonrpc" or x.service.kind != "a2a":
        return []
    texts = list(a2a.parse_result(result).texts)
    hit = _score_hit(env, texts, False, "a2a") if texts else None
    return [hit] if hit else []


def review_card(x: Exchange, card: Mapping[str, Any], env: Env) -> list[Hit]:
    """AGW-A2A-002 on a card fetched from a registered peer."""
    if x.service.kind != "a2a":
        return []
    peer = x.service.id
    env.state.observe_card(peer, dict(card))
    pin = env.bundle.pins.a2a.get(peer)
    if pin is None:
        return []
    observed = pinlib.card_hash(card)
    if observed == pin.sha256:
        return []
    env.state.quarantine(card_key(peer), {"rule": "AGW-A2A-002", "sha256": observed})
    fields = [
        p for p, _, _ in pinlib.diff(a2a.card_hash_input(pin.card), a2a.card_hash_input(card))
    ]
    evidence = {
        "peer": peer,
        "pinned": pin.sha256[:12],
        "observed": observed[:12],
        "fields": fields,
    }
    hit = env.hit("AGW-A2A-002", evidence, response="card")
    return [hit] if hit else []
