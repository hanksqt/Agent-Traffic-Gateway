"""The rule catalog (PROJECT_SPEC.md 3.11). Request rules run in pipeline order (3.9): the first
blocking hit in this order names the response."""

from agw.gateway.policy.engine import Rule
from agw.gateway.rules import a2a, discovery, dlp, egress, mcp, sys, tls

REQUEST_RULES: tuple[Rule, ...] = (
    tls.sni_host_ip,  # AGW-TLS-002
    egress.egress,  # AGW-EGR-001
    mcp.unknown_server,  # AGW-MCP-001
    a2a.unknown_peer,  # AGW-A2A-001
    a2a.peer_quarantined,  # AGW-A2A-002
    a2a.binding,  # AGW-A2A-004
    mcp.legacy,  # AGW-MCP-006
    mcp.mismatch,  # AGW-MCP-005
    mcp.tool_not_allowed,  # AGW-MCP-002
    mcp.quarantined_call,  # AGW-MCP-003, AGW-MCP-004
    a2a.injection,  # AGW-A2A-003
    dlp.outbound,  # AGW-DLP-001
    dlp.tainted,  # AGW-DLP-002
    sys.parse_failure,  # AGW-SYS-001
    discovery.unregistered,  # AGW-DSC-001
)
