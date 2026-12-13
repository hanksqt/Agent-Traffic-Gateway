"""The tool loop shared by the Claude and Ollama brains (PROJECT_SPEC.md Phase 5 tasks 5, 6).

Each round appends the assistant content unchanged (thinking blocks must go back as they came),
then one user turn whose content is only the tool_result blocks, in tool_use order.
"""

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from anthropic import AsyncAnthropic
from anthropic.types import Message

from agw.agent.brains.base import Step, call
from agw.agent.mcp_tools import Toolbox
from agw.agent.prompts import SYSTEM_PROMPT

log = logging.getLogger(__name__)

MAX_TOOL_ROUNDS = 6
MAX_TOKENS = 512
USAGE_LOG = Path("/var/lib/agw/agent1/usage.jsonl")


class BrainError(RuntimeError):
    """A brain cannot run at all (no key, no model). The message is safe to show."""


def append_usage(path: Path, brain: str, msg: Message) -> None:
    """Token counts only: never the prompt, the answer or anything from the client."""
    u = msg.usage
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "brain": brain,
        "model": msg.model,
        "input_tokens": u.input_tokens,
        "output_tokens": u.output_tokens,
        "cache_read_input_tokens": getattr(u, "cache_read_input_tokens", None),
        "stop_reason": msg.stop_reason,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError as e:  # usage accounting must not fail the task
        log.warning("cannot write usage log %s: %s", path, e)


def answer_text(msg: Message) -> str:
    return "\n".join(b.text for b in msg.content if b.type == "text").strip()


@dataclass
class LlmBrain:
    name: str
    client: AsyncAnthropic
    model: str
    request: dict[str, Any] = field(default_factory=dict)  # extra create() arguments
    usage_log: Path = USAGE_LOG

    async def run(self, task_text: str, toolbox: Toolbox) -> tuple[str, list[Step]]:
        steps: list[Step] = []
        tools = toolbox.anthropic_tools()
        messages: list[dict[str, Any]] = [{"role": "user", "content": task_text}]
        for round_no in range(MAX_TOOL_ROUNDS + 1):
            msg = await self.client.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                system=SYSTEM_PROMPT,
                messages=messages,  # type: ignore[arg-type]
                **({"tools": tools} if tools else {}),
                **self.request,
            )
            append_usage(self.usage_log, self.name, msg)
            if msg.stop_reason == "refusal":
                return "The model declined this request.", steps
            if msg.stop_reason != "tool_use":
                # end_turn, stop_sequence or max_tokens: whatever text there is, is the answer
                return answer_text(msg) or f"(no answer, stop reason {msg.stop_reason})", steps
            if round_no == MAX_TOOL_ROUNDS:
                break
            messages.append({"role": "assistant", "content": msg.content})
            results = []
            for block in msg.content:
                if block.type != "tool_use":
                    continue
                args = block.input if isinstance(block.input, dict) else {}
                r = await call(toolbox, steps, block.name, args)
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": r.text or "(empty result)",
                        "is_error": r.is_error,
                    }
                )
            messages.append({"role": "user", "content": results})
        return f"Stopped after {MAX_TOOL_ROUNDS} tool rounds without a final answer.", steps
