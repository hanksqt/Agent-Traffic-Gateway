"""AGW-TLS-001 (a client rejected the minted certificate) and AGW-TLS-002 (SNI, Host or IP
mismatch, the domain-fronting shape)."""

from collections.abc import Iterable

from agw.gateway.context import Peer, host_of
from agw.gateway.policy.engine import Env, Exchange, Hit


def sni_host_ip(x: Exchange, env: Env) -> Iterable[Hit | None]:
    sni, host = host_of(x.sni), x.host
    reasons = []
    if sni and host and sni != host:
        reasons.append("SNI differs from the Host header")
    if env.registry.ip_registered(sni or host, x.dst_ip) is False:
        reasons.append("destination IP is not registered for this name")
    if not reasons:
        return []
    evidence = {"sni": sni, "host": host, "ip": x.dst_ip, "reasons": reasons}
    return [env.hit("AGW-TLS-002", evidence, lower=x.lower, response="request")]


def client_rejected(
    env: Env, src: Peer, src_ip: str | None, sni: str | None, enforce: bool
) -> Hit | None:
    """The handshake already failed; with on_client_reject passthrough_temp (enforce mode only:
    monitor never changes traffic) the next connection from this client to this SNI is passed
    through for a while instead of being decrypted."""
    evidence: dict[str, object] = {"sni": sni, "source": src.identity}
    policy = env.bundle.policy
    if enforce and policy.on_client_reject == "passthrough_temp" and src_ip and sni:
        env.state.allow_temp_passthrough(src_ip, sni, policy.passthrough_minutes)
        evidence["temporary_passthrough_minutes"] = policy.passthrough_minutes
    return env.hit("AGW-TLS-001", evidence)
