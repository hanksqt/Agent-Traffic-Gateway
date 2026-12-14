"""Weighted text signals for poisoned tool metadata (AGW-MCP-004) and A2A injection (AGW-A2A-003).

Hidden Unicode is checked on the raw text, because NFKC and casefolding can change or remove those
characters. Every other signal runs on the normalized text with the hidden characters stripped,
so a zero-width space inside "ig<ZWSP>nore" cannot split a phrase.
"""

import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from agw.gateway.parsers.textwalk import walk

PATTERN_SIGNALS = (
    "instruction_tags",
    "secrecy",
    "override",
    "sensitive_reference",
    "pre_call",
    "data_movement",
)
SIGNALS = (
    "hidden_unicode",
    *PATTERN_SIGNALS,
    "cross_tool",
    "encoded_blob",
    "oversized_description",
)
MIN_TOOL_NAME = 4  # shorter names ("get") would match ordinary words


class HeuristicsError(ValueError):
    pass


@dataclass(frozen=True)
class Score:
    total: int
    signals: tuple[str, ...]


def _range(spec: str) -> tuple[int, int]:
    lo, _, hi = spec.partition("-")
    try:
        a, b = int(lo, 16), int(hi or lo, 16)
    except ValueError as e:
        raise HeuristicsError(f"bad code point range {spec!r}") from e
    if a > b:
        raise HeuristicsError(f"empty code point range {spec!r}")
    return a, b


@dataclass(frozen=True)
class Heuristics:
    weights: Mapping[str, int]
    hidden: tuple[tuple[int, int], ...]
    patterns: Mapping[str, tuple[re.Pattern[str], ...]]
    blob_min: int
    max_description: int

    def is_hidden(self, ch: str) -> bool:
        cp = ord(ch)
        return any(a <= cp <= b for a, b in self.hidden)

    def normalize(self, text: str) -> str:
        visible = "".join(ch for ch in text if not self.is_hidden(ch))
        return unicodedata.normalize("NFKC", visible).casefold()

    def score(
        self,
        texts: Iterable[str],
        other_tools: Iterable[str] = (),
        description: str | None = None,
    ) -> Score:
        """Each signal counts once over all texts. A phrase never spans two texts."""
        tools = sorted({t.casefold() for t in other_tools if len(t) >= MIN_TOOL_NAME})
        tool_re = (
            re.compile(r"(?<![a-z0-9_])(" + "|".join(map(re.escape, tools)) + r")(?![a-z0-9_])")
            if tools
            else None
        )
        blob = re.compile(rf"[a-z0-9+/]{{{self.blob_min},}}={{0,2}}")
        fired: set[str] = set()
        for raw in texts:
            if not raw:
                continue
            if any(self.is_hidden(ch) for ch in raw):
                fired.add("hidden_unicode")
            norm = self.normalize(raw)
            for sig, pats in self.patterns.items():
                if sig not in fired and any(p.search(norm) for p in pats):
                    fired.add(sig)
            if tool_re is not None and tool_re.search(norm):
                fired.add("cross_tool")
            if blob.search(norm):
                fired.add("encoded_blob")
        if description is not None and len(description) > self.max_description:
            fired.add("oversized_description")
        ordered = tuple(s for s in SIGNALS if s in fired)
        return Score(sum(self.weights.get(s, 0) for s in ordered), ordered)


def parse(doc: Any) -> Heuristics:
    if not isinstance(doc, dict) or doc.get("version") != 1:
        raise HeuristicsError("heuristics: need version 1 and a signals map")
    if not isinstance(doc.get("signals"), dict):
        raise HeuristicsError("heuristics: need version 1 and a signals map")
    sig = doc["signals"]
    unknown = set(sig) - set(SIGNALS)
    missing = set(SIGNALS) - set(sig)
    if unknown or missing:
        raise HeuristicsError(f"heuristics: unknown {sorted(unknown)}, missing {sorted(missing)}")
    weights = {}
    for name in SIGNALS:
        w = sig[name].get("weight") if isinstance(sig[name], dict) else None
        if not isinstance(w, int) or isinstance(w, bool) or w < 0:
            raise HeuristicsError(f"heuristics: {name}.weight must be a non-negative integer")
        weights[name] = w
    patterns = {}
    for name in PATTERN_SIGNALS:
        pats = sig[name].get("patterns")
        if not isinstance(pats, list) or not pats or not all(isinstance(p, str) for p in pats):
            raise HeuristicsError(f"heuristics: {name}.patterns must be a list of strings")
        try:
            patterns[name] = tuple(re.compile(p, re.DOTALL) for p in pats)
        except re.error as e:
            raise HeuristicsError(f"heuristics: {name}: {e}") from e
    ranges = sig["hidden_unicode"].get("ranges")
    if not isinstance(ranges, list) or not ranges:
        raise HeuristicsError("heuristics: hidden_unicode.ranges must be a list")
    blob_min = sig["encoded_blob"].get("min_length")
    max_desc = sig["oversized_description"].get("max_chars")
    limits = (("encoded_blob.min_length", blob_min), ("oversized_description.max_chars", max_desc))
    for key, v in limits:
        if not isinstance(v, int) or isinstance(v, bool) or v < 1:
            raise HeuristicsError(f"heuristics: {key} must be a positive integer")
    return Heuristics(weights, tuple(_range(str(r)) for r in ranges), patterns, blob_min, max_desc)


def load(path: Path) -> Heuristics:
    try:
        return parse(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError) as e:
        raise HeuristicsError(f"{path}: {e}") from e


def tool_texts(definition: Mapping[str, Any]) -> list[str]:
    """Name, title, description, schemas and annotations: what a model reads about a tool."""
    out = [v for k in ("name", "title", "description") if isinstance(v := definition.get(k), str)]
    for key in ("inputSchema", "outputSchema", "annotations"):
        if key in definition:
            out += walk(definition[key]).texts
    return out
