"""MCP calls through the official SDK client (what a well-behaved client looks like)."""

from typing import Any

from mcp import Client
from mcp.types import Implementation

from agw import __version__
from agw.actors.common import MCP_PROTOCOL_VERSION, TEXT_LIMIT

READ_TIMEOUT = 10.0


def _client(url: str, mode: str = "auto") -> Client:
    # Real client name (the SDK default is mcp/0.1.0) and a read timeout (none by default).
    return Client(
        url,
        mode=mode,  # type: ignore[arg-type]
        client_info=Implementation(name="agw-actor", version=__version__),
        read_timeout_seconds=READ_TIMEOUT,
    )


async def list_tools(url: str) -> dict[str, Any]:
    async with _client(url) as c:
        result = await c.list_tools()
        server = c.server_info
        return {
            "ok": True,
            "url": url,
            "protocol_version": c.protocol_version,
            "server": {"name": server.name, "version": server.version} if server else None,
            "tools": [t.name for t in result.tools],
        }


async def call_tool(url: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    # Pinned to the current version: no server/discover probe first. In "auto" mode a refused
    # probe (a 403 from the gateway) makes the SDK fall back to initialize and give up, so the
    # tools/call itself, the request under test, would never be sent.
    async with _client(url, MCP_PROTOCOL_VERSION) as c:
        result = await c.call_tool(tool, arguments)
        texts = [getattr(b, "text", "") for b in result.content if getattr(b, "type", "") == "text"]
        return {
            "ok": not result.is_error,
            "url": url,
            "tool": tool,
            "is_error": bool(result.is_error),
            "text": "\n".join(texts)[:TEXT_LIMIT],
            "structured": result.structured_content,
        }
