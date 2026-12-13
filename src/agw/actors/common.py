"""Small shared helpers for agw-actor."""

import base64
import json
from typing import Any

MCP_PROTOCOL_VERSION = "2026-07-28"
LEGACY_PROTOCOL_VERSION = "2025-11-25"
ACCEPT_MCP = "application/json, text/event-stream"
TEXT_LIMIT = 2000


def header_value(value: str) -> str:
    """MCP 2026-07-28: values that are not plain header-safe ASCII travel base64-wrapped."""
    if value.isascii() and value.isprintable() and value == value.strip():
        return value
    return "=?base64?" + base64.b64encode(value.encode("utf-8")).decode("ascii") + "?="


def parse_headers(raw: list[str]) -> dict[str, str]:
    out = {}
    for h in raw:
        key, sep, value = h.partition(":")
        if not sep or not key.strip():
            raise ValueError(f"header must look like 'Name: value', got {h!r}")
        out[key.strip()] = value.strip()
    return out


def sse_data(text: str) -> list[str]:
    """The data payloads of an SSE body, one per event. Accepts LF and CRLF framing."""
    events = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data = [ln[5:].removeprefix(" ") for ln in block.split("\n") if ln.startswith("data:")]
        if data:
            events.append("\n".join(data))
    return events


def json_or_text(body: str) -> Any:
    try:
        return json.loads(body)
    except ValueError:
        return body[:TEXT_LIMIT]


def emit(obj: dict[str, Any]) -> None:
    print(json.dumps(obj, sort_keys=True, default=str))  # noqa: T201 - CLI output is the product
