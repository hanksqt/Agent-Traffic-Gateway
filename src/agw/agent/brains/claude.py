"""The Claude brain (PROJECT_SPEC.md 3.16): claude-haiku-5-5 through the async SDK client.

The async client keeps context variables, so the a2a.task span stays active across every await.
The key is read from the secret file only and never logged; neither is the client object.
"""

from pathlib import Path

from anthropic import AsyncAnthropic

from agw.agent.brains.llm import USAGE_LOG, BrainError, LlmBrain
from agw.paths import CONTAINER_API_KEY_FILE

MODEL = "claude-haiku-5-5"
TIMEOUT = 60.0
RETRIES = 2
# The pinned SDK speaks API version 2026-10-21, where any temperature is a 400 (decisions B34).
# Haiku 5.5 thinks by default and thinking counts toward max_tokens 512: keep it short.
REQUEST = {"output_config": {"effort": "low"}}


def read_key(path: Path = CONTAINER_API_KEY_FILE) -> str:
    try:
        key = path.read_text().strip()
    except OSError:
        key = ""
    if not key:
        raise BrainError(
            f"no API key: {path} is missing or empty. Put the key in .secrets/anthropic_api_key "
            "on the host (mode 600), then make lab-down lab-up."
        )
    return key


def build(key_file: Path = CONTAINER_API_KEY_FILE, usage_log: Path = USAGE_LOG) -> LlmBrain:
    client = AsyncAnthropic(api_key=read_key(key_file), timeout=TIMEOUT, max_retries=RETRIES)
    return LlmBrain("claude", client, MODEL, dict(REQUEST), usage_log)
