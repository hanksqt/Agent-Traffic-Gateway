"""MCP rules: unknown server (001), tool not allowed (002), definition changed (003), poisoned
metadata (004), header and body mismatch (005), legacy or unversioned traffic (006)."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agw.gateway import heuristics as heur
from agw.gateway import pins as pinlib
from agw.gateway.parsers import mcp
from agw.gateway.policy.engine import Env, Exchange, Hit


def _is_mcp(x: Exchange) -> bool:
    return x.cls.kind == "mcp"


def unknown_server(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if not _is_mcp(x) or x.service.kind == "mcp":
        return []
    evidence = {"host": x.host or x.sni, "service": x.service.id}
    return [env.hit("AGW-MCP-001", evidence, lower=x.lower, response="request")]


def legacy(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if not _is_mcp(x):
        return []
    reasons: list[str] = []
    if x.rpc_ok and x.rpc is not None and x.rpc.batch:
        reasons.append("batch array")
    first = x.requests[0].method if x.requests else None
    era = mcp.detect_era(x.headers, first)
    if era.era == "legacy":
        reasons += era.reasons
    if not reasons:
        return []
    evidence = {"era": era.era, "reasons": reasons}
    return [env.hit("AGW-MCP-006", evidence, lower=x.lower, response="request")]


def input_schema(env: Env, server: str, tool: str | None) -> Any:
    """The inputSchema the gateway trusts: the pinned one, else the last observed one."""
    if not tool:
        return None
    pin = env.bundle.pins.tool(server, tool)
    if pin is not None:
        return pin.definition.get("inputSchema")
    observed = env.state.observed_tools(server).get(tool)
    return observed.get("inputSchema") if observed else None


def mismatch(x: Exchange, env: Env) -> Iterable[Hit | None]:
    # Legacy requests carry no mirrored headers: AGW-MCP-006 covers them, not this rule.
    if (
        not _is_mcp(x)
        or not x.rpc_ok
        or x.rpc is None
        or x.rpc.batch
        or "mcp-method" not in x.headers
    ):
        return []
    reqs = x.mcp_requests
    if not reqs:
        return []
    req = reqs[0]
    schema = input_schema(env, x.service.id, req.name) if req.method == "tools/call" else None
    found = mcp.compare(x.headers, req, schema)
    if not found:
        return []
    # Header names and reasons only: a mirrored argument value may itself be a secret.
    listed = [{"header": m.header, "reason": m.reason} for m in found]
    return [env.hit("AGW-MCP-005", {"mismatches": listed}, lower=x.lower, response="mismatch")]


def tool_not_allowed(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if not _is_mcp(x) or x.service.kind != "mcp":
        return []
    allowed = env.bundle.policy.tools_for(x.src.identity).get(x.service.id, frozenset())
    out = []
    for r in x.mcp_requests:
        if r.method == "tools/call" and r.name not in allowed:
            evidence = {
                "server": x.service.id,
                "tool": r.name,
                "reason": f"not in the allowlist of {x.src.identity}",
            }
            out.append(
                env.hit(
                    "AGW-MCP-002", evidence, lower=x.lower, situation="call", response="tool_error"
                )
            )
    return out


def tool_key(server: str, tool: str) -> str:
    return f"mcp:{server}/{tool}"


def active_quarantine(env: Env, server: str, tool: str) -> dict[str, Any] | None:
    """A quarantine holds until the tool is re-pinned: a pin written after it releases it."""
    key = tool_key(server, tool)
    rec = env.state.quarantined(key)
    if rec is None:
        return None
    pins = env.bundle.pins.mcp.get(server)
    if pins is not None and tool in pins.tools and pins.pinned_at > str(rec.get("at", "")):
        env.state.release(key)
        return None
    return rec


def quarantined_call(x: Exchange, env: Env) -> Iterable[Hit | None]:
    if not _is_mcp(x) or x.service.kind != "mcp":
        return []
    out = []
    for r in x.mcp_requests:
        if r.method != "tools/call" or not r.name:
            continue
        rec = active_quarantine(env, x.service.id, r.name)
        if rec is not None:
            evidence = {"server": x.service.id, "tool": r.name, "reason": "tool is quarantined"}
            out.append(env.hit(rec["rule"], evidence, situation="call", response="tool_error"))
    return out


# --- tools/list responses -----------------------------------------------------------------------


@dataclass
class ListReview:
    hits: list[Hit] = field(default_factory=list)
    remove: set[str] = field(default_factory=set)  # quarantined or never approved: alerts
    filtered: set[str] = field(default_factory=set)  # approved, but not for this caller: silent


def other_tool_names(env: Env, server: str) -> set[str]:
    names = {n for s, p in env.bundle.pins.mcp.items() if s != server for n in p.tools}
    for s in env.bundle.policy.mcp_servers:
        if s != server:
            names |= set(env.state.observed_tools(s))
    return names


def review_list(x: Exchange, result: mcp.Result, env: Env) -> ListReview:
    """Pins (003), heuristics (004) and approval (002) for every tool in a tools/list result."""
    out = ListReview()
    server = x.service.id
    if x.service.kind != "mcp" or result.tools is None:
        return out
    policy = env.bundle.policy
    pins = env.bundle.pins.mcp.get(server)
    allowed = policy.tools_for(x.src.identity).get(server, frozenset())
    others = other_tool_names(env, server)

    def add(rule: str, evidence: Mapping[str, Any], situation: str | None = None) -> None:
        hit = env.hit(rule, evidence, situation=situation, response="list")
        if hit is not None:
            out.hits.append(hit)

    for tool in result.tools:
        name, d = tool.name, tool.definition
        base = {"server": server, "tool": name}
        pin = pins.tools.get(name) if pins else None
        if pin is None:
            add("AGW-MCP-002", {**base, "reason": "never approved (not pinned)"}, "list")
            out.remove.add(name)
        else:
            observed = pinlib.tool_hash(d)
            if observed != pin.sha256:
                fields = [p for p, _, _ in pinlib.diff(pin.definition, d)]
                ev = {
                    **base,
                    "pinned": pin.sha256[:12],
                    "observed": observed[:12],
                    "fields": fields,
                }
                add("AGW-MCP-003", ev)
                env.state.quarantine(
                    tool_key(server, name), {"rule": "AGW-MCP-003", "sha256": observed}
                )
                out.remove.add(name)
        score = env.bundle.heuristics.score(heur.tool_texts(d), others, tool.description)
        if score.total >= policy.tool_threshold:
            add("AGW-MCP-004", {**base, "score": score.total, "signals": list(score.signals)})
            env.state.quarantine(
                tool_key(server, name), {"rule": "AGW-MCP-004", "score": score.total}
            )
            out.remove.add(name)
        if name not in out.remove and (rec := active_quarantine(env, server, name)) is not None:
            add(rec["rule"], {**base, "reason": "still quarantined, re-pin to release"})
            out.remove.add(name)
        if name not in out.remove and name not in allowed:
            out.filtered.add(name)
    env.state.observe_tools(
        server, [t.definition for t in result.tools], complete=not result.next_cursor
    )
    return out
