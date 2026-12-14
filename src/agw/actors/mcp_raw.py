"""Hand-built MCP requests with httpx, for the crafted cases a well-behaved SDK never sends."""

import json
from pathlib import Path
from typing import Any

import httpx

from agw import __version__
from agw.actors.common import (
    ACCEPT_MCP,
    LEGACY_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION,
    header_value,
    json_or_text,
    sse_data,
)

TIMEOUT = 10.0


def build(
    method: str,
    name: str | None,
    arguments: dict[str, Any] | None,
    legacy_initialize: bool,
) -> tuple[dict[str, str], dict[str, Any]]:
    client_info = {"name": "agw-actor", "version": __version__}
    if legacy_initialize:
        # The 2025 era: an initialize handshake, no Mcp-Method and no per-request version header.
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": client_info,
            },
        }
        return {"Accept": ACCEPT_MCP, "Content-Type": "application/json"}, body
    params: dict[str, Any] = {}
    if name is not None:
        params["name"] = name
    if method == "tools/call":
        params["arguments"] = arguments or {}
    params["_meta"] = {
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": client_info,
    }
    headers = {
        "Accept": ACCEPT_MCP,
        "Content-Type": "application/json",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": method,
    }
    if name is not None:
        headers["Mcp-Name"] = header_value(name)
    return headers, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


def send(
    url: str,
    method: str = "tools/list",
    name: str | None = None,
    arguments: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    legacy_initialize: bool = False,
    body_file: Path | None = None,
    raw_body: str | None = None,
) -> dict[str, Any]:
    """raw_body or body_file replace the body verbatim (malformed on purpose, for example); the
    headers stay those of `method`."""
    headers, body = build(method, name, arguments, legacy_initialize)
    headers.update(extra_headers or {})
    if raw_body is not None and body_file is not None:
        raise ValueError("give --raw-body or --body-file, not both")
    if raw_body is not None:
        content = raw_body.encode()
    else:
        content = body_file.read_bytes() if body_file else json.dumps(body).encode()
    with httpx.Client(timeout=TIMEOUT) as client:
        resp = client.post(url, headers=headers, content=content)
    ctype = resp.headers.get("content-type", "")
    if ctype.startswith("text/event-stream"):
        messages = [json_or_text(d) for d in sse_data(resp.text)]
        final = next((m for m in reversed(messages) if isinstance(m, dict) and "id" in m), None)
    else:
        messages = []
        final = json_or_text(resp.text) if resp.text else None
    error = final.get("error") if isinstance(final, dict) else None
    return {
        "ok": resp.is_success and error is None,
        "http_code": resp.status_code,
        "content_type": ctype,
        "response": final,
        "stream_messages": len(messages),
        "error": error,
    }
