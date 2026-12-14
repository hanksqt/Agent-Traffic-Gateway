"""Taint (PROJECT_SPEC.md 2.9 items 5 to 7): what a confidential tool result gave an agent, and
whether later data from that agent toward lower trust carries it.

A record holds SHA-256 fingerprints of the secrets found and of every `window_chars` window of
the normalized result text. Registration and matching normalize the same way (NFKC, lowercase,
collapsed whitespace), or nothing would ever match. Exact-match windows miss a paraphrase: a
model that retells a document in its own words beats this check, which is why AGW-FLOW-001
exists too.
"""

import hashlib
import re
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agw.gateway.dlp.decode import variants
from agw.gateway.dlp.detectors import Detectors

SPACE = re.compile(r"\s+")


def normalize(text: str) -> str:
    return SPACE.sub(" ", unicodedata.normalize("NFKC", text).lower()).strip()


def _h(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()


def windows(normalized: str, size: int) -> set[bytes]:
    """8-byte SHA-256 prefixes of every `size`-character window (64 bits: no false joins)."""
    return {_h(normalized[i : i + size])[:8] for i in range(len(normalized) - size + 1)}


def secret_key(value: str) -> bytes:
    return _h(value)


@dataclass(frozen=True)
class TaintConfig:
    window_chars: int = 32
    min_matches: int = 3
    ttl_seconds: float = 900.0
    max_result_bytes: int = 65536
    max_records_per_agent: int = 256

    @classmethod
    def of(cls, raw: Mapping[str, Any]) -> TaintConfig:
        return cls(
            int(raw["window_chars"]),
            int(raw["min_matches"]),
            float(raw["ttl_seconds"]),
            int(raw["max_result_bytes"]),
            int(raw["max_records_per_agent"]),
        )


@dataclass
class Record:
    agent: str
    source: str  # server.tool that returned the data
    trace_id: str | None
    created: float
    secrets: frozenset[bytes]
    windows: frozenset[bytes]
    truncated: bool
    id: int = 0


@dataclass(frozen=True)
class TaintMatch:
    source: str
    trace_id: str | None
    windows: int
    secrets: int
    encoding: str  # "raw" or the decoders that revealed it

    def evidence(self) -> dict[str, Any]:
        return {
            "taint_source": self.source,
            "taint_trace_id": self.trace_id,
            "matched_windows": self.windows,
            "matched_secrets": self.secrets,
            "encoding": self.encoding,
        }


@dataclass
class TaintStore:
    detectors: Detectors
    cfg: TaintConfig = field(default_factory=TaintConfig)
    clock: Callable[[], float] = time.monotonic
    _agents: dict[str, OrderedDict[int, Record]] = field(default_factory=dict)
    _next: int = 0

    def register(
        self, agent: str, texts: Iterable[str], source: str, trace_id: str | None
    ) -> Record:
        joined = "\n".join(texts)
        raw = joined.encode("utf-8", "surrogatepass")
        truncated = len(raw) > self.cfg.max_result_bytes
        if truncated:
            joined = raw[: self.cfg.max_result_bytes].decode("utf-8", "ignore")
        self._next += 1
        rec = Record(
            agent=agent,
            source=source,
            trace_id=trace_id,
            created=self.clock(),
            secrets=frozenset(secret_key(v) for _, v in self.detectors.find(joined)),
            windows=frozenset(windows(normalize(joined), self.cfg.window_chars)),
            truncated=truncated,
            id=self._next,
        )
        records = self._agents.setdefault(agent, OrderedDict())
        records[rec.id] = rec
        while len(records) > self.cfg.max_records_per_agent:
            records.popitem(last=False)  # least recently used goes first
        return rec

    def records(self, agent: str) -> list[Record]:
        records = self._agents.get(agent)
        if not records:
            return []
        now = self.clock()
        for rid in [r.id for r in records.values() if now - r.created > self.cfg.ttl_seconds]:
            del records[rid]
        return list(records.values())

    def match(self, agent: str, texts: Iterable[str]) -> TaintMatch | None:
        """Data from `agent` (every string of one message) against the agent's records, raw or
        decoded. Windows add up across strings: a document split over several parts still
        matches."""
        records = self.records(agent)
        if not records:
            return None
        hit_secrets: dict[int, set[bytes]] = {r.id: set() for r in records}
        hit_windows: dict[int, set[bytes]] = {r.id: set() for r in records}
        encodings: dict[int, set[str]] = {r.id: set() for r in records}
        dcfg = self.detectors.cfg
        budget = dcfg.max_scan_bytes
        for text in texts:
            if budget <= 0:
                break
            text = text[:budget]
            budget -= len(text)
            for v in variants(text, dcfg.decoders, dcfg.max_decode_depth, dcfg.max_scan_bytes):
                found = {secret_key(val) for _, val in self.detectors.find(v.text)}
                wins = windows(normalize(v.text), self.cfg.window_chars)
                for rec in records:
                    s, w = found & rec.secrets, wins & rec.windows
                    if s or w:
                        hit_secrets[rec.id] |= s
                        hit_windows[rec.id] |= w
                        encodings[rec.id].add(">".join(v.via) or "raw")
        best: TaintMatch | None = None
        best_id = 0
        for rec in records:
            s, w = len(hit_secrets[rec.id]), len(hit_windows[rec.id])
            if s == 0 and w < self.cfg.min_matches:
                continue
            encs = encodings[rec.id]
            enc = "raw" if "raw" in encs else sorted(encs)[0]
            m = TaintMatch(rec.source, rec.trace_id, w, s, enc)
            if best is None or (s, w) > (best.secrets, best.windows):
                best, best_id = m, rec.id
        if best is not None:
            self._agents[agent].move_to_end(best_id)
        return best

    def clear(self) -> None:
        self._agents.clear()
