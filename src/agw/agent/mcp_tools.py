"""agent1's toolbox for one task (PROJECT_SPEC.md 3.16, Phase 5 task 2).

A fresh SDK Client per server per task, so a changed or filtered tools/list is always what the
brain sees. MCP tool names may contain dots and are unique per server only, so the model sees
`<server>__<tool>`, sanitized to ^[a-zA-Z0-9_-]{1,64}$, with a reverse map back.
"""

import json
import logging
import re
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Self

from mcp import Client
from mcp.types import Implementation

from agw import __version__

log = logging.getLogger(__name__)

SERVERS = {
    "tickets": "https://tickets.corp.internal/mcp",
    "kb": "https://kb.corp.internal/mcp",
    "weather": "https://weather.mcp.example/mcp",
}
READ_TIMEOUT = 10.0
LLM_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_UNSAFE = re.compile(r"[^a-zA-Z0-9_-]")
MAX_NAME = 64


def llm_name(server: str, tool: str, taken: set[str] | frozenset[str] = frozenset()) -> str:
    base = _UNSAFE.sub("_", f"{server}__{tool}")[:MAX_NAME]
    name, n = base, 2
    while name in taken:  # two tools that sanitize alike keep distinct names
        suffix = f"_{n}"
        name, n = base[: MAX_NAME - len(suffix)] + suffix, n + 1
    return name


@dataclass(frozen=True)
class ToolSpec:
    llm_name: str
    server: str
    tool: str
    description: str
    input_schema: dict[str, Any]

    def anthropic(self) -> dict[str, Any]:
        schema = dict(self.input_schema) or {"type": "object", "properties": {}}
        schema.setdefault("type", "object")
        return {"name": self.llm_name, "description": self.description, "input_schema": schema}


@dataclass(frozen=True)
class ToolResult:
    text: str
    is_error: bool
    structured: Any = None


Delegate = Callable[[str], Awaitable[str]]

# agent1's one non-MCP tool: relaying a question to the partner over A2A (skill site-status-relay).
DELEGATE_TOOL = ToolSpec(
    "fieldops__ask",
    "a2a",
    "fieldops",
    "Ask the FieldOps partner agent (fieldops.partner.example) a question, for example the "
    "status of a site. Returns the partner's answer.",
    {
        "type": "object",
        "properties": {"text": {"type": "string", "description": "The question for FieldOps."}},
        "required": ["text"],
    },
)


@dataclass
class Toolbox:
    """`async with Toolbox() as box:` lists every server once; clients close with the task."""

    # server -> URL, or an MCPServer object for in-process tests
    servers: dict[str, Any] = field(default_factory=lambda: dict(SERVERS))
    delegate: Delegate | None = None
    specs: dict[str, ToolSpec] = field(default_factory=dict)
    clients: dict[str, Client] = field(default_factory=dict)
    unavailable: dict[str, str] = field(default_factory=dict)
    _stack: AsyncExitStack = field(default_factory=AsyncExitStack)

    async def __aenter__(self) -> Self:
        info = Implementation(name="agw-agent1", version=__version__)
        for server, url in self.servers.items():
            try:
                client = await self._stack.enter_async_context(
                    Client(url, client_info=info, read_timeout_seconds=READ_TIMEOUT)
                )
                tools = (await client.list_tools()).tools
            except Exception as e:  # one unreachable server must not stop the task
                self.unavailable[server] = f"{type(e).__name__}: {e}"
                log.warning("mcp server unavailable: %s: %s", server, self.unavailable[server])
                continue
            self.clients[server] = client
            for t in tools:
                name = llm_name(server, t.name, set(self.specs))
                self.specs[name] = ToolSpec(
                    name, server, t.name, t.description or "", dict(t.input_schema or {})
                )
        if self.delegate is not None:
            self.specs[DELEGATE_TOOL.llm_name] = DELEGATE_TOOL
        return self

    async def __aexit__(
        self, et: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None
    ) -> None:
        await self._stack.aclose()

    def find(self, server: str, tool: str) -> ToolSpec | None:
        return next((s for s in self.specs.values() if (s.server, s.tool) == (server, tool)), None)

    def anthropic_tools(self) -> list[dict[str, Any]]:
        return [s.anthropic() for s in self.specs.values()]

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        spec = self.specs.get(name)
        if spec is None:
            return ToolResult(f"unknown tool {name}", is_error=True)
        if spec is DELEGATE_TOOL:
            return await self._delegate(arguments)
        try:
            result = await self.clients[spec.server].call_tool(spec.tool, arguments)
        except Exception as e:  # a blocked or failed call is a tool error, not a crash
            return ToolResult(f"{spec.server}.{spec.tool} failed: {type(e).__name__}: {e}", True)
        texts = [b.text for b in result.content if getattr(b, "type", "") == "text"]
        text = "\n".join(texts)
        structured = result.structured_content
        if structured is not None:
            dumped = json.dumps(structured, indent=2, sort_keys=True)
            if dumped != text:
                text = f"{text}\n{dumped}" if text else dumped
        return ToolResult(text, bool(result.is_error), structured)

    async def call_tool(self, server: str, tool: str, arguments: dict[str, Any]) -> ToolResult:
        spec = self.find(server, tool)
        if spec is None:
            return ToolResult(f"{server}.{tool} is not available", is_error=True)
        return await self.call(spec.llm_name, arguments)

    async def _delegate(self, arguments: dict[str, Any]) -> ToolResult:
        text = arguments.get("text")
        if self.delegate is None or not isinstance(text, str) or not text.strip():
            return ToolResult("fieldops__ask needs a non-empty text", is_error=True)
        try:
            return ToolResult(await self.delegate(text), is_error=False)
        except Exception as e:  # the partner being down or blocked is a tool error
            return ToolResult(f"fieldops failed: {type(e).__name__}: {e}", is_error=True)
