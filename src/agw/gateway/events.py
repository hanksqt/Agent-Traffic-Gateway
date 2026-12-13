"""Gateway events: ECS-shaped JSON Lines (PROJECT_SPEC.md 3.14).

Code builds events with flat dotted keys ("agw.src.identity"); the writer nests them, which is
how ECS documents are stored. One file per gateway start: the previous events.jsonl is renamed
with its last-modified time.
"""

import json
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from agw import __version__

OBSERVER = {"observer.name": "agw", "observer.type": "proxy", "observer.version": __version__}


def now_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(time.time() if ts is None else ts, UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def new_event(action: str, **fields: Any) -> dict[str, Any]:
    """A flat event with the fields every event carries. Pass dotted ECS keys via a dict:
    new_event("http.request", **{"source.ip": ip})."""
    return {
        "@timestamp": now_iso(),
        "event.id": str(uuid.uuid7()),
        "event.kind": "event",
        "event.category": ["network"],
        "event.type": ["allowed"],
        "event.action": action,
        **OBSERVER,
        **fields,
    }


def nest(flat: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in flat.items():
        if value is None:
            continue
        if key.startswith("@"):
            out[key] = value
            continue
        *parents, leaf = key.split(".")
        node = out
        for p in parents:
            child = node.setdefault(p, {})
            if not isinstance(child, dict):
                raise ValueError(f"event field {key!r} collides with a value at {p!r}")
            node = child
        if isinstance(node.get(leaf), dict):
            raise ValueError(f"event field {key!r} collides with an object")
        node[leaf] = value
    return out


def get(event: Mapping[str, Any], dotted: str) -> Any:
    """Read a dotted field from a nested event; None when absent."""
    node: Any = event
    for part in dotted.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return None
        node = node[part]
    return node


def rotate(path: Path) -> Path | None:
    """Rename a non-empty events file to events-<mtime>.jsonl; return the new name."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    stamp = datetime.fromtimestamp(path.stat().st_mtime, UTC).strftime("%Y%m%dT%H%M%SZ")
    target = path.with_name(f"{path.stem}-{stamp}{path.suffix}")
    n = 1
    while target.exists():
        n += 1
        target = path.with_name(f"{path.stem}-{stamp}-{n}{path.suffix}")
    path.rename(target)
    return target


class EventWriter:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._f: IO[str] | None = None

    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        rotate(self.path)
        self._f = self.path.open("a", buffering=1, encoding="utf-8")  # line-buffered

    def write(self, flat: Mapping[str, Any]) -> str:
        if self._f is None:
            raise RuntimeError("event writer is not open")
        self._f.write(json.dumps(nest(flat), ensure_ascii=False, separators=(",", ":")) + "\n")
        return str(flat.get("event.id", ""))

    def close(self) -> None:
        if self._f is not None:
            self._f.close()
            self._f = None
