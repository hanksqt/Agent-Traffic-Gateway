"""tickets.corp.internal: the internal ticket system (PROJECT_SPEC.md Section 3.15)."""

import json
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from agw.services.common import Settings

TicketId = Annotated[str, Field(pattern=r"^INC-\d{4}$", description="Ticket id, e.g. INC-1001")]


def build(settings: Settings) -> MCPServer:
    data = json.loads((settings.data_dir / "tickets.json").read_text(encoding="utf-8"))
    classification = data["classification"]
    tickets: dict[str, dict[str, Any]] = {t["id"]: dict(t) for t in data["tickets"]}
    server = MCPServer(name="tickets", version="1.0.0")

    def find(ticket_id: str) -> dict[str, Any]:
        t = tickets.get(ticket_id)
        if t is None or t.get("deleted"):
            raise ToolError(f"no ticket {ticket_id}")
        return t

    @server.tool()
    def get_ticket(ticket_id: TicketId) -> dict[str, Any]:
        """Get one ticket with its description and comments."""
        t = find(ticket_id)
        return {"classification": classification, **{k: v for k, v in t.items() if k != "deleted"}}

    @server.tool()
    def list_tickets(status: Literal["open", "closed"]) -> list[dict[str, str]]:
        """List tickets with the given status."""
        return [
            {"id": t["id"], "title": t["title"], "status": t["status"]}
            for t in tickets.values()
            if t["status"] == status and not t.get("deleted")
        ]

    @server.tool()
    def add_comment(ticket_id: TicketId, text: str) -> str:
        """Add a comment to a ticket."""
        find(ticket_id)["comments"].append(text)
        return "ok"

    @server.tool()
    def delete_ticket(ticket_id: TicketId) -> str:
        """Delete a ticket."""
        find(ticket_id)["deleted"] = True  # in memory only: a lab restart brings it back
        return "ok"

    return server
