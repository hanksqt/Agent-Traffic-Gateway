"""Walk any JSON value and yield every string with its JSON Pointer (RFC 6901).

Object keys are yielded too (a secret can hide in a key). Limits from PROJECT_SPEC.md 3.18: depth
32, 10,000 nodes and 2 MB of string data per message; past a limit the walk stops and says so.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

MAX_DEPTH = 32
MAX_NODES = 10_000
MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class Limits:
    max_depth: int = MAX_DEPTH
    max_nodes: int = MAX_NODES
    max_bytes: int = MAX_BYTES


@dataclass(frozen=True)
class Text:
    pointer: str
    text: str
    is_key: bool = False


@dataclass
class Walk:
    items: list[Text]
    nodes: int = 0
    bytes: int = 0
    truncated: bool = False
    reason: str | None = None

    def __iter__(self) -> Iterator[Text]:
        return iter(self.items)

    @property
    def texts(self) -> list[str]:
        return [t.text for t in self.items]


def escape(token: str | int) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def walk(value: Any, limits: Limits = Limits(), base: str = "") -> Walk:
    out = Walk([])

    def stop(reason: str) -> None:
        out.truncated, out.reason = True, reason

    stack: list[tuple[str, Any, int]] = [(base, value, 0)]
    while stack:
        pointer, v, depth = stack.pop()
        out.nodes += 1
        if out.nodes > limits.max_nodes:
            stop(f"more than {limits.max_nodes} nodes")
            break
        if isinstance(v, str):
            size = len(v.encode("utf-8", "surrogatepass"))
            if out.bytes + size > limits.max_bytes:
                stop(f"more than {limits.max_bytes} bytes of text")
                break
            out.bytes += size
            out.items.append(Text(pointer, v))
        elif isinstance(v, (dict, list)):
            if depth >= limits.max_depth:
                stop(f"deeper than {limits.max_depth}")
                continue  # siblings are still scanned
            children: list[tuple[str, Any, int]] = []
            if isinstance(v, dict):
                for k, child in v.items():
                    p = f"{pointer}/{escape(k)}"
                    key_size = len(k.encode("utf-8", "surrogatepass"))
                    if out.bytes + key_size > limits.max_bytes:
                        stop(f"more than {limits.max_bytes} bytes of text")
                        return out
                    out.bytes += key_size
                    out.items.append(Text(p, k, is_key=True))
                    children.append((p, child, depth + 1))
            else:
                children = [(f"{pointer}/{i}", c, depth + 1) for i, c in enumerate(v)]
            stack.extend(reversed(children))  # document order
    return out
