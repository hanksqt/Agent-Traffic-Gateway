"""Pins: SHA-256 over the RFC 8785 (JCS) canonical form of a tool definition or an Agent Card.

Pins are drift detection, not trust: a pinned tool can still be malicious, which is why AGW-MCP-004
runs on pinned tools too. Each pin file keeps the full pinned definition next to its hash, so
`agwctl pins diff` can show which fields changed.
"""

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import rfc8785

from agw.gateway.events import now_iso
from agw.gateway.parsers.a2a import card_hash_input

PIN_VERSION = 1
MCP_DIR = "mcp"
A2A_DIR = "a2a"


class PinError(ValueError):
    pass


def canonical(value: Any) -> bytes:
    return rfc8785.dumps(value)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def tool_hash(definition: Mapping[str, Any]) -> str:
    return digest(dict(definition))


def card_hash(card: Mapping[str, Any]) -> str:
    """The card without `signatures`: the JWS signs that same form."""
    return digest(card_hash_input(card))


@dataclass(frozen=True)
class ToolPin:
    name: str
    sha256: str
    definition: Mapping[str, Any]


@dataclass(frozen=True)
class ServerPins:
    server: str
    pinned_at: str
    tools: Mapping[str, ToolPin]


@dataclass(frozen=True)
class CardPin:
    peer: str
    pinned_at: str
    sha256: str
    card: Mapping[str, Any]


@dataclass(frozen=True)
class Pins:
    mcp: Mapping[str, ServerPins] = field(default_factory=dict)
    a2a: Mapping[str, CardPin] = field(default_factory=dict)

    def tool(self, server: str, name: str) -> ToolPin | None:
        s = self.mcp.get(server)
        return s.tools.get(name) if s else None

    def tool_names(self) -> dict[str, frozenset[str]]:
        return {server: frozenset(p.tools) for server, p in self.mcp.items()}


def mcp_document(
    server: str, tools: Iterable[Mapping[str, Any]], pinned_at: str | None = None
) -> dict[str, Any]:
    entries: dict[str, Any] = {}
    for t in tools:
        name = t.get("name")
        if not isinstance(name, str) or not name:
            raise PinError(f"{server}: tool without a name")
        if name in entries:
            raise PinError(f"{server}: tool {name} listed twice")
        entries[name] = {"sha256": tool_hash(t), "definition": dict(t)}
    return {
        "version": PIN_VERSION,
        "kind": "mcp",
        "server": server,
        "pinned_at": pinned_at or now_iso(),
        "tools": entries,
    }


def a2a_document(
    peer: str, card: Mapping[str, Any], pinned_at: str | None = None
) -> dict[str, Any]:
    return {
        "version": PIN_VERSION,
        "kind": "a2a",
        "peer": peer,
        "pinned_at": pinned_at or now_iso(),
        "sha256": card_hash(card),
        "card": dict(card),
    }


def _read(path: Path, kind: str) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise PinError(f"{path}: {e}") from e
    if not isinstance(doc, dict) or doc.get("version") != PIN_VERSION or doc.get("kind") != kind:
        raise PinError(f"{path}: not a version {PIN_VERSION} {kind} pin file")
    return doc


def parse_mcp(path: Path) -> ServerPins:
    doc = _read(path, "mcp")
    tools = {}
    for name, entry in (doc.get("tools") or {}).items():
        definition = entry.get("definition") if isinstance(entry, dict) else None
        if not isinstance(definition, dict) or definition.get("name") != name:
            raise PinError(f"{path}: {name}: bad definition")
        # A hand-edited hash that no longer matches its definition is a broken pin, not a pin.
        if entry.get("sha256") != tool_hash(definition):
            raise PinError(f"{path}: {name}: sha256 does not match the pinned definition")
        tools[name] = ToolPin(name, entry["sha256"], definition)
    return ServerPins(str(doc.get("server") or path.stem), str(doc.get("pinned_at", "")), tools)


def parse_a2a(path: Path) -> CardPin:
    doc = _read(path, "a2a")
    card = doc.get("card")
    if not isinstance(card, dict) or doc.get("sha256") != card_hash(card):
        raise PinError(f"{path}: sha256 does not match the pinned card")
    peer = str(doc.get("peer") or path.stem)
    return CardPin(peer, str(doc.get("pinned_at", "")), doc["sha256"], card)


def load(pins_dir: Path) -> Pins:
    mcp = {p.stem: parse_mcp(p) for p in sorted((pins_dir / MCP_DIR).glob("*.json"))}
    a2a = {p.stem: parse_a2a(p) for p in sorted((pins_dir / A2A_DIR).glob("*.json"))}
    return Pins(mcp, a2a)


def files(pins_dir: Path) -> list[Path]:
    return sorted([*(pins_dir / MCP_DIR).glob("*.json"), *(pins_dir / A2A_DIR).glob("*.json")])


def write(path: Path, doc: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n", "utf-8")
    tmp.replace(path)


def diff(old: Any, new: Any, pointer: str = "") -> list[tuple[str, Any, Any]]:
    """Field-level differences as (JSON pointer, old, new); a missing side is None."""
    if isinstance(old, dict) and isinstance(new, dict):
        out = []
        for key in sorted(set(old) | set(new), key=str):
            p = f"{pointer}/{str(key).replace('~', '~0').replace('/', '~1')}"
            if key not in old:
                out.append((p, None, new[key]))
            elif key not in new:
                out.append((p, old[key], None))
            else:
                out += diff(old[key], new[key], p)
        return out
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        pairs = enumerate(zip(old, new, strict=True))
        return [d for i, (a, b) in pairs for d in diff(a, b, f"{pointer}/{i}")]
    return [] if old == new and type(old) is type(new) else [(pointer or "/", old, new)]
