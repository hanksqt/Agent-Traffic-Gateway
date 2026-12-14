"""AGW-EGR-001: the source zone or identity may not reach the destination service."""

from collections.abc import Iterable

from agw.gateway.policy.engine import Env, Exchange, Hit


def egress(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if env.registry.egress_allowed(x.src, x.service.id):
        return []
    evidence = {
        "source": x.src.identity,
        "zone": x.src.zone,
        "service": x.service.id,
        "host": x.host or x.sni,
    }
    return [env.hit("AGW-EGR-001", evidence, lower=x.lower, response="request")]
