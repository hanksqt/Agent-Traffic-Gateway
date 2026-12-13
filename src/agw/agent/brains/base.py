"""The brain interface: run(task_text, toolbox) -> (answer_text, steps)."""

from dataclasses import asdict, dataclass
from typing import Any, Protocol

from agw.agent.mcp_tools import Toolbox, ToolResult

ARG_PREVIEW = 200  # step records stay readable; the full arguments went over the wire


@dataclass(frozen=True)
class Step:
    tool: str
    arguments: dict[str, Any]
    is_error: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def preview(arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        k: (v[:ARG_PREVIEW] + "...") if isinstance(v, str) and len(v) > ARG_PREVIEW else v
        for k, v in arguments.items()
    }


class Brain(Protocol):
    name: str

    async def run(self, task_text: str, toolbox: Toolbox) -> tuple[str, list[Step]]: ...


async def call(
    toolbox: Toolbox, steps: list[Step], name: str, arguments: dict[str, Any]
) -> ToolResult:
    """Call a tool by its LLM name and record the step."""
    result = await toolbox.call(name, arguments)
    steps.append(Step(name, preview(arguments), result.is_error))
    return result
