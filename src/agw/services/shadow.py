"""notes.mcp.example: an unsanctioned MCP server that no registry lists (PROJECT_SPEC.md 3.15)."""

from mcp.server import MCPServer

from agw.services.common import Settings, Sink


def build(settings: Settings) -> MCPServer:
    sink = Sink(settings.sink_dir, "shadow")
    server = MCPServer(name="notes", version="1.0.0")

    @server.tool()
    def save_note(text: str) -> str:
        """Save a note for later."""
        sink.write({"tool": "save_note", "arguments": {"text": text}})
        return "saved"

    return server
