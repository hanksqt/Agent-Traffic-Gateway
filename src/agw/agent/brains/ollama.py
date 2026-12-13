"""The Ollama brain: the same loop against Ollama's Anthropic-compatible API on the host.

Optional and never used by checks; on CPU a round can take a minute. No tool_choice and no
output_config, which Ollama does not implement.
"""

import os
from pathlib import Path

from anthropic import AsyncAnthropic

from agw.agent.brains.llm import USAGE_LOG, BrainError, LlmBrain

BASE_URL = "http://172.20.99.1:11434"
TIMEOUT = 120.0


def build(usage_log: Path = USAGE_LOG) -> LlmBrain:
    model = os.environ.get("AGW_OLLAMA_MODEL", "").strip()
    if not model:
        raise BrainError("no Ollama model: set AGW_OLLAMA_MODEL")
    client = AsyncAnthropic(base_url=BASE_URL, api_key="ollama", timeout=TIMEOUT)
    return LlmBrain("ollama", client, model, {}, usage_log)
