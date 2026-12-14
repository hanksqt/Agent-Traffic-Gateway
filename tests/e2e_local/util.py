"""Helpers for the e2e_local tests."""

import json
from typing import Any

from agw.corpus.backends.local import LocalStack


def events(stack: LocalStack, since: int = 0) -> list[dict[str, Any]]:
    try:
        lines = (stack.events_dir / "events.jsonl").read_text().splitlines()
    except OSError:
        return []
    return [json.loads(line) for line in lines[since:] if line.strip()]


def out_json(stdout: str) -> dict[str, Any]:
    """The JSON object an actor printed (agw-agent ask prints it indented)."""
    return json.loads(stdout[stdout.index("{") :])
