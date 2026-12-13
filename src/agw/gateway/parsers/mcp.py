"""MCP 2026-07-28 requests and results, the legacy era, and header and body comparison
(PROJECT_SPEC.md 2.3)."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from agw.gateway.parsers.headers import HeaderDecodeError, Headers, decode_sentinel
from agw.gateway.parsers.jsonrpc import Id, Message

CURRENT = "2026-07-28"
META = "io.modelcontextprotocol/"
# Methods whose Mcp-Name header is required, and the params field it mirrors.
NAME_FIELD = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
METHODS = frozenset(
    {
        "server/discover",
        "initialize",
        "ping",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "resources/subscribe",
        "resources/unsubscribe",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
        "subscriptions/listen",
        "sampling/createMessage",
        "roots/list",
        "elicitation/create",
        "tasks/get",
        "tasks/list",
        "tasks/result",
        "tasks/cancel",
    }
)
Era = Literal["2026-07-28", "legacy", "unknown"]


def is_mcp_method(method: str | None) -> bool:
    return bool(method) and (method in METHODS or method.startswith("notifications/"))


@dataclass(frozen=True)
class EraInfo:
    era: Era
    reasons: tuple[str, ...]


def detect_era(headers: Headers, method: str | None) -> EraInfo:
    """Legacy: initialize, Mcp-Session-Id, a missing Mcp-Method or an older version."""
    reasons = []
    if method == "initialize":
        reasons.append("initialize handshake")
    if "mcp-session-id" in headers:
        reasons.append("Mcp-Session-Id header")
    if "mcp-method" not in headers:
        reasons.append("no Mcp-Method header")
    version = headers.get("mcp-protocol-version")
    if version is None:
        reasons.append("no MCP-Protocol-Version header")
    elif version.strip() < CURRENT:  # ISO dates compare as strings
        reasons.append(f"protocol version {version.strip()}")
    if reasons:
        return EraInfo("legacy", tuple(reasons))
    if version is not None and version.strip() == CURRENT:
        return EraInfo(CURRENT, ())
    return EraInfo("unknown", (f"protocol version {version}",))


@dataclass(frozen=True)
class Request:
    method: str
    id: Id
    name: str | None  # params.name, or params.uri for resources/read (what Mcp-Name holds)
    arguments: dict[str, Any] | None
    meta: dict[str, Any]
    protocol_version: str | None
    client_name: str | None
    client_version: str | None
    client_capabilities: Any
    traceparent: str | None
    tracestate: str | None
    log_level: str | None
    params: dict[str, Any]


def _str(v: Any) -> str | None:
    return v if isinstance(v, str) else None


def parse_request(msg: Message) -> Request:
    params = msg.params if isinstance(msg.params, dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    method = msg.method or ""
    field = NAME_FIELD.get(method, "uri" if method.startswith("resources/") else "name")
    info = meta.get(META + "clientInfo")
    info = info if isinstance(info, dict) else {}
    args = params.get("arguments")
    return Request(
        method=method,
        id=msg.id,
        name=_str(params.get(field)),
        arguments=args if isinstance(args, dict) else None,
        meta=meta,
        protocol_version=_str(meta.get(META + "protocolVersion")),
        client_name=_str(info.get("name")),
        client_version=_str(info.get("version")),
        client_capabilities=meta.get(META + "clientCapabilities"),
        traceparent=_str(meta.get("traceparent")),
        tracestate=_str(meta.get("tracestate")),
        log_level=_str(meta.get(META + "logLevel")),
        params=params,
    )


@dataclass(frozen=True)
class Mismatch:
    header: str
    header_value: str | None
    body_value: str | None
    reason: str


def render(value: Any) -> str | None:
    """How a client mirrors an argument into Mcp-Param-*: booleans as true/false, other scalars
    with str(), anything else not at all (matches mcp 2.3.0)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        try:
            return str(value)
        except ValueError:  # an int past the digit limit
            return None
    return None


CANONICAL_DECIMAL = re.compile(r"-?[0-9]+(\.[0-9]+)?")


def _matches(declared_type: Any, value: Any, rendered: str, decoded: str) -> bool:
    """Integer properties compare numerically (42 matches 42.0, as the spec says they SHOULD)."""
    integral = isinstance(value, int) or (isinstance(value, float) and value.is_integer())
    if declared_type == "integer" and not isinstance(value, bool) and integral:
        if CANONICAL_DECIMAL.fullmatch(decoded) is None:
            return False
        whole, _, fraction = decoded.partition(".")
        return (not fraction or set(fraction) == {"0"}) and int(whole) == int(value)
    return decoded == rendered


@dataclass(frozen=True)
class ParamHeader:
    token: str  # as the schema spells it
    path: tuple[str, ...]  # properties keys from the schema root to the annotated property
    type: Any


def param_headers(input_schema: Any) -> dict[str, ParamHeader]:
    """Every x-mcp-header annotation on a pure `properties` chain, keyed by lowercased token."""
    out: dict[str, ParamHeader] = {}
    stack: list[tuple[tuple[str, ...], Any]] = [((), input_schema)]
    while stack:
        path, schema = stack.pop()
        props = schema.get("properties") if isinstance(schema, Mapping) else None
        if not isinstance(props, Mapping):
            continue
        for name, sub in props.items():
            if not isinstance(sub, Mapping):
                continue
            here = (*path, str(name))
            token = sub.get("x-mcp-header")
            if isinstance(token, str) and token:
                out.setdefault(token.lower(), ParamHeader(token, here, sub.get("type")))
            stack.append((here, sub))
    return out


def _value_at(arguments: Mapping[str, Any] | None, path: tuple[str, ...]) -> Any:
    node: Any = arguments or {}
    for key in path:
        if not isinstance(node, Mapping):
            return None
        node = node.get(key)
    return node


def _one(headers: Headers, name: str, out: list[Mismatch]) -> tuple[bool, str | None]:
    """(present, decoded value) of a single-valued header; repeats and garbage are mismatches."""
    values = headers.get_all(name)
    if not values:
        return False, None
    if len(values) > 1:
        out.append(Mismatch(name, ", ".join(values), None, "header repeated"))
    try:
        return True, decode_sentinel(values[0])
    except HeaderDecodeError as e:
        out.append(Mismatch(name, values[0], None, f"undecodable: {e}"))
        return True, None


def _compare_param(
    out: list[Mismatch], hname: str, values: list[str] | None, value: Any, declared: Any, arg: str
) -> None:
    raw = values[0] if values else None
    if values and len(values) > 1:
        out.append(Mismatch(hname, ", ".join(values), None, "header repeated"))
        return
    rendered = None if value is None else render(value)
    if rendered is None:
        if raw is not None:
            why = "no such argument" if value is None else f"argument {arg} cannot be mirrored"
            out.append(Mismatch(hname, raw, None, why))
        return
    if raw is None:
        out.append(Mismatch(hname, None, rendered, f"missing, argument {arg} is present"))
        return
    try:
        decoded = decode_sentinel(raw)
    except HeaderDecodeError as e:
        out.append(Mismatch(hname, raw, None, f"undecodable: {e}"))
        return
    if not _matches(declared, value, rendered, decoded):
        out.append(Mismatch(hname, decoded, rendered, "differs from argument " + arg))


def compare(headers: Headers, req: Request, input_schema: Any = None) -> list[Mismatch]:
    """Every disagreement between the mirrored headers and the body (AGW-MCP-005).

    With the tool's inputSchema (from a pinned tools/list), Mcp-Param-* headers are checked the way
    the server checks them: each x-mcp-header token against the argument at its path, present
    together or absent together, plus any Mcp-Param-* the tool never declared. Without a schema,
    each header is matched to the top-level argument of the same name.
    """
    out: list[Mismatch] = []
    present, v = _one(headers, "MCP-Protocol-Version", out)
    if present and v is not None and req.protocol_version is not None and v != req.protocol_version:
        out.append(Mismatch("MCP-Protocol-Version", v, req.protocol_version, "differs from _meta"))
    present, v = _one(headers, "Mcp-Method", out)
    if present and v is not None and v != req.method:
        out.append(Mismatch("Mcp-Method", v, req.method, "differs from method"))
    present, v = _one(headers, "Mcp-Name", out)
    if req.method in NAME_FIELD and not present:
        out.append(Mismatch("Mcp-Name", None, req.name, "missing, required for " + req.method))
    elif present and v is not None and v != req.name:
        out.append(Mismatch("Mcp-Name", v, req.name, "differs from params"))
    sent = headers.mcp_params()
    if input_schema is not None:
        declared = param_headers(input_schema)
        for key, ph in declared.items():
            value = _value_at(req.arguments, ph.path)
            arg = ".".join(ph.path)
            _compare_param(out, "Mcp-Param-" + ph.token, sent.get(key), value, ph.type, arg)
        for key, values in sent.items():
            if key not in declared:
                why = "not declared by the tool"
                out.append(Mismatch(f"Mcp-Param-{key}", values[0], None, why))
        return out
    args = {k.lower(): k for k in req.arguments or {}}
    for key, values in sent.items():
        arg = args.get(key)
        value = None if arg is None else (req.arguments or {})[arg]
        _compare_param(out, f"Mcp-Param-{key}", values, value, None, arg or key)
    return out


# --- results --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Tool:
    name: str
    title: str | None
    description: str | None
    input_schema: Any
    output_schema: Any
    annotations: Any
    icons: Any
    definition: dict[str, Any]  # the full definition, for pinning


@dataclass(frozen=True)
class Content:
    type: str
    text: str | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class Result:
    result_type: str  # "complete" when missing (older servers)
    input_requests: Any
    tools: tuple[Tool, ...] | None
    next_cursor: str | None
    ttl_ms: int | None
    cache_scope: str | None
    content: tuple[Content, ...]
    is_error: bool
    structured_content: Any
    meta: dict[str, Any]
    server_name: str | None
    server_version: str | None
    problems: tuple[str, ...]

    @property
    def input_required(self) -> bool:
        return self.result_type == "input_required"


def _tool(d: Any, problems: list[str]) -> Tool | None:
    if not isinstance(d, dict) or not isinstance(d.get("name"), str):
        problems.append("tool without a name")
        return None
    return Tool(
        d["name"],
        _str(d.get("title")),
        _str(d.get("description")),
        d.get("inputSchema"),
        d.get("outputSchema"),
        d.get("annotations"),
        d.get("icons"),
        d,
    )


def parse_result(result: Any) -> Result:
    r = result if isinstance(result, dict) else {}
    problems = [] if isinstance(result, dict) else ["result is not an object"]
    rtype = r.get("resultType", "complete")
    if rtype not in ("complete", "input_required"):
        problems.append(f"unknown resultType {rtype!r}")
    tools = None
    if "tools" in r:
        if isinstance(r["tools"], list):
            tools = tuple(t for d in r["tools"] if (t := _tool(d, problems)) is not None)
        else:
            problems.append("tools is not a list")
    content = []
    for c in r.get("content") if isinstance(r.get("content"), list) else []:
        if isinstance(c, dict):
            content.append(Content(str(c.get("type", "")), _str(c.get("text")), c))
        else:
            problems.append("content block is not an object")
    meta = r.get("_meta") if isinstance(r.get("_meta"), dict) else {}
    server = meta.get(META + "serverInfo")
    server = server if isinstance(server, dict) else {}
    ttl = r.get("ttlMs")
    return Result(
        result_type=str(rtype),
        input_requests=r.get("inputRequests"),
        tools=tools,
        next_cursor=_str(r.get("nextCursor")),
        ttl_ms=ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else None,
        cache_scope=_str(r.get("cacheScope")),
        content=tuple(content),
        is_error=r.get("isError") is True,
        structured_content=r.get("structuredContent"),
        meta=meta,
        server_name=_str(server.get("name")),
        server_version=_str(server.get("version")),
        problems=tuple(problems),
    )
