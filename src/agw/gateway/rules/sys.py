"""AGW-SYS-001: a JSON-RPC body the gateway cannot parse, or a limit hit. Fails closed toward
lower trust and alerts otherwise (`sys.on_parse_failure`)."""

from collections.abc import Iterable

from agw.gateway.policy.engine import Env, Exchange, Hit

RPC_KINDS = frozenset({"mcp", "a2a-jsonrpc"})


def failure(env: Env, reason: str, lower: bool, **extra: object) -> Hit | None:
    action = env.bundle.policy.on_parse_failure.pick(lower)
    return env.hit(
        "AGW-SYS-001", {"reason": reason, **extra}, lower=lower, action=action, response="request"
    )


def parse_failure(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if x.cls.kind not in RPC_KINDS or x.method.upper() != "POST":
        return []
    rpc = x.rpc
    if rpc is None:
        return [failure(env, "body is not JSON", x.lower)]
    if rpc.error is not None:
        return [failure(env, rpc.error.message, x.lower, position=rpc.error.position)]
    invalid = [i for i, m in enumerate(rpc.messages) if m.kind == "invalid"]
    if invalid:
        return [failure(env, "invalid JSON-RPC message", x.lower, elements=invalid)]
    if rpc.duplicate_keys:
        # Two parsers could read two different requests from this body.
        return [
            failure(env, "duplicate object keys", x.lower, keys=sorted(set(rpc.duplicate_keys)))
        ]
    return []
