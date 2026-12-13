"""Which protocol an HTTP request speaks (PROJECT_SPEC.md 3.10 step 4 and Phase 7 task 6)."""

from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from agw.gateway.parsers import a2a, jsonrpc, mcp
from agw.gateway.parsers.headers import Headers

Kind = Literal["mcp", "a2a-jsonrpc", "a2a-card", "a2a-http-json", "grpc", "http"]
# network.protocol in events
PROTOCOL: dict[Kind, str] = {
    "mcp": "mcp",
    "a2a-jsonrpc": "a2a",
    "a2a-card": "a2a",
    "a2a-http-json": "a2a",
    "grpc": "grpc",
    "http": "https",
}


@dataclass(frozen=True)
class Classified:
    kind: Kind
    reason: str
    body: jsonrpc.Body | None = None  # parsed once here, reused by the inspectors

    @property
    def protocol(self) -> str:
        return PROTOCOL[self.kind]


def _is_json(headers: Headers) -> bool:
    ct = (headers.get("content-type") or "").split(";")[0].strip().lower()
    return ct == "application/json" or ct.endswith("+json")


def classify(method: str, url: str, headers: Headers, body: bytes | None) -> Classified:
    """Pure: the request line, headers and (buffered) body decide.

    gRPC is checked first because its body is not JSON; then MCP, then the A2A shapes. The card
    and HTTP+JSON checks come before the A2A-Version header, because agent1 sends that header on
    card fetches too.
    """
    path = urlsplit(url).path or "/"
    content_type = headers.get("content-type")
    if a2a.is_grpc(content_type):
        return Classified("grpc", "gRPC content type")
    parsed = (
        jsonrpc.parse(body)
        if body and (_is_json(headers) or body.lstrip()[:1] in (b"{", b"["))
        else None
    )
    rpc = parsed if parsed is not None and parsed.ok else None
    methods = rpc.methods if rpc else ()
    if "mcp-method" in headers:
        return Classified("mcp", "Mcp-Method header", parsed)
    if path.rstrip("/").endswith("/mcp") and rpc is not None:
        return Classified("mcp", "JSON-RPC to /mcp", parsed)
    if any(mcp.is_mcp_method(m) and not a2a.is_a2a_method(m) for m in methods):
        return Classified("mcp", "MCP method", parsed)
    if method.upper() in ("GET", "HEAD") and path == a2a.CARD_PATH:
        return Classified("a2a-card", "agent card fetch")
    if a2a.HTTP_JSON_PATH.search(path):
        return Classified("a2a-http-json", "A2A HTTP+JSON path", parsed)
    if a2a.version(headers, url)[0] is not None:
        return Classified("a2a-jsonrpc", "A2A-Version", parsed)
    if any(a2a.is_a2a_method(m) for m in methods):
        return Classified("a2a-jsonrpc", "A2A method", parsed)
    return Classified("http", "other HTTP", parsed)
