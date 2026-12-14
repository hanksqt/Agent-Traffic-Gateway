"""AGW-DSC-001: a source in none of the registries speaks MCP or A2A as a client, or tries an LLM
passthrough. Alerts once per identity until `agwctl state reset` (`unregistered.action`)."""

from collections.abc import Iterable

from agw.gateway.context import Peer
from agw.gateway.policy.engine import Env, Exchange, Hit

CLIENT_KINDS = frozenset({"mcp", "a2a-jsonrpc", "a2a-card", "a2a-http-json", "grpc"})


def first_contact(env: Env, src: Peer, protocol: str) -> Hit | None:
    if src.registered or not env.state.first_alert(src.identity):
        return None
    action = env.bundle.policy.unregistered.action
    evidence = {"identity": src.identity, "zone": src.zone, "protocol": protocol}
    return env.hit("AGW-DSC-001", evidence, action=action, response="request")


def unregistered(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if x.cls.kind not in CLIENT_KINDS:
        return []
    return [first_contact(env, x.src, x.cls.protocol)]
