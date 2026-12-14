"""Action strength: block > withhold, redact, quarantine, remove > alert > allow (PROJECT_SPEC.md
3.9 step 9). Inside the middle tier the order only breaks ties for the event's decision field."""

from collections.abc import Iterable

ORDER = ("allow", "alert", "remove", "quarantine", "redact", "withhold", "block")
BLOCKING = frozenset({"remove", "quarantine", "redact", "withhold", "block"})


def rank(action: str) -> int:
    return ORDER.index(action)


def strongest(actions: Iterable[str]) -> str:
    return max(actions, key=rank, default="allow")
