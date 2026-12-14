"""AGW-DLP-001: a secret (raw or decoded) in data moving to a lower-trust zone.

Data direction decides: a secret in a request to a higher-trust zone (agent1 to kb) is normal.
MCP tool results flow back to the agent that asked for them; they are handled by
confidentiality, taint and AGW-FLOW-001 (Phase 9), not by this rule.
"""

import functools
import json
from collections.abc import Iterable
from urllib.parse import urlsplit

from agw.gateway.dlp.detectors import Detectors, DlpConfig, Match, evidence
from agw.gateway.parsers import jsonrpc
from agw.gateway.parsers.textwalk import walk
from agw.gateway.policy.engine import Env, Exchange, Hit


@functools.lru_cache(maxsize=8)
def detectors(cfg: DlpConfig) -> Detectors:
    return Detectors(cfg)


def body_items(body: bytes | None, rpc: jsonrpc.Body | None) -> list[tuple[str, str]]:
    """(JSON pointer, text) for every string in a JSON body, else the body as one text."""
    if not body:
        return []
    if rpc is not None and rpc.ok:
        if rpc.batch:
            return [
                (t.pointer, t.text)
                for i, m in enumerate(rpc.messages)
                for t in walk(m.raw, base=f"/{i}")
            ]
        return [(t.pointer, t.text) for t in walk(rpc.messages[0].raw)]
    try:
        value = json.loads(body)
    except ValueError:
        return [("body", body.decode("utf-8", "replace"))]
    return [(t.pointer, t.text) for t in walk(value)]


def request_items(x: Exchange) -> list[tuple[str, str]]:
    target = urlsplit(x.url)
    url = target.path + (f"?{target.query}" if target.query else "")
    return [("url", url), *body_items(x.body, x.rpc)]


def _is_tool_call(x: Exchange) -> bool:
    return x.cls.kind == "mcp" and any(r.method == "tools/call" for r in x.requests)


def scan(env: Env, items: Iterable[tuple[str, str]]) -> list[Match]:
    return detectors(env.bundle.policy.dlp).scan(items)


def outbound(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if not x.lower:
        return []
    matches = scan(env, request_items(x))
    if not matches:
        return []
    x.notes["dlp"] = evidence(matches)
    shape = "tool_error" if _is_tool_call(x) else "request"
    return [env.hit("AGW-DLP-001", {"matches": evidence(matches)}, lower=True, response=shape)]


def response_secrets(x: Exchange, body: bytes | None, env: Env) -> list[Hit]:
    """A non-MCP response (an A2A reply to the partner) whose data moves to lower trust."""
    if not x.reply_lower or x.cls.kind == "mcp" or not body:
        return []
    rpc = jsonrpc.parse(body) if body.lstrip()[:1] in (b"{", b"[") else None
    matches = scan(env, body_items(body, rpc))
    if not matches:
        return []
    x.notes["dlp"] = x.notes.get("dlp", []) + evidence(matches)
    hit = env.hit(
        "AGW-DLP-001",
        {"matches": evidence(matches)},
        lower=True,
        response="a2a",
        situation="response",
    )
    return [hit] if hit else []


# --- AGW-DLP-002: tainted data egress ------------------------------------------------------


def _taint_hit(env: Env, agent: str, texts: list[str], response: str, situation: str | None):  # noqa: ANN202
    if env.taint is None:
        return None
    m = env.taint.match(agent, texts)
    if m is None:
        return None
    return env.hit(
        "AGW-DLP-002",
        {"agent": agent, **m.evidence()},
        lower=True,
        response=response,
        situation=situation,
    )


def tainted(x: Exchange, env: Env) -> Iterable[Hit | None]:
    """A request from an agent toward lower trust (MCP arguments to weather, an A2A message to
    fieldops) carrying what a confidential result gave that agent."""
    if not x.lower or x.src.kind not in ("agent", "unregistered"):
        return []
    shape = "tool_error" if _is_tool_call(x) else "request"
    texts = [t for _, t in request_items(x)]
    return [_taint_hit(env, x.src.identity, texts, shape, None)]


def response_taint(x: Exchange, texts: list[str], env: Env) -> list[Hit]:
    """A local agent's answer to a lower-trust peer (agent1 to the partner)."""
    if not x.reply_lower or x.service.kind != "local":
        return []
    hit = _taint_hit(env, x.service.id, texts, "a2a", "response")
    return [hit] if hit else []
