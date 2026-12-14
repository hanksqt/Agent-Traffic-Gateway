"""Secret detectors: canaries, PEM private keys, the lab key format and high-entropy tokens.

Each runs on the raw text and on its bounded decodings. A match leaves this module only as
evidence: detector, JSON pointer, decoding, the first 12 hex characters of the value's SHA-256 and
a 12-character masked preview. The clear value never reaches an event or a log line.
"""

import hashlib
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from agw.gateway.dlp.decode import DECODERS, variants

FINGERPRINT_CHARS = 12
PREVIEW_CLEAR = 4
PREVIEW_CHARS = 12
# Built from parts so no source file carries a literal PEM private key header.
_DASHES = "-" * 5
PEM_PRIVATE = re.compile(
    _DASHES
    + "BEGIN ((?:[A-Z0-9]+ )*)PRIVATE "
    + "KEY"
    + _DASHES
    + r"(?:[\s\S]{0,8192}?"
    + _DASHES
    + r"END \1PRIVATE KEY"
    + _DASHES
    + ")?"
)
# Base64 and base64url alphabets without "-" and ".": UUIDs, traceparents and dotted names split
# into short pieces instead of looking like one long random token.
TOKEN_CHARS = "A-Za-z0-9+/_="  # noqa: S105 - a character class, not a secret


@dataclass(frozen=True)
class DlpConfig:
    canary_regex: str = "AGW-CANARY-[0-9a-f]{24}"
    canary: bool = True
    private_key: bool = True
    lab_key: bool = True
    lab_key_regex: str = "agwlab-key-[A-Za-z0-9]{32}"
    entropy: bool = True
    entropy_min_length: int = 32
    entropy_min_bits: float = 4.0
    decoders: tuple[str, ...] = tuple(DECODERS)
    max_decode_depth: int = 2
    max_scan_bytes: int = 2_000_000


@dataclass(frozen=True)
class Match:
    detector: str
    location: str  # JSON pointer, or "url" / "body" for non-JSON data
    encoding: str  # "raw" or the decoders applied, outermost first: "base64>hex"
    fingerprint_prefix: str
    preview_masked: str

    def evidence(self) -> dict[str, str]:
        return {
            "detector": self.detector,
            "location": self.location,
            "encoding": self.encoding,
            "fingerprint_prefix": self.fingerprint_prefix,
            "preview_masked": self.preview_masked,
        }


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:FINGERPRINT_CHARS]


def mask(value: str) -> str:
    clear = value[:PREVIEW_CLEAR]
    return clear + "*" * (PREVIEW_CHARS - len(clear))


def shannon(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


@dataclass
class Detectors:
    cfg: DlpConfig = field(default_factory=DlpConfig)

    def __post_init__(self) -> None:
        self.canary_re = re.compile(self.cfg.canary_regex)
        self.lab_key_re = re.compile(self.cfg.lab_key_regex)
        n = self.cfg.entropy_min_length
        t = TOKEN_CHARS
        self.token_re = re.compile(rf"(?<![{t}])[{t}]{{{n},}}(?![{t}])")

    def find(self, text: str) -> list[tuple[str, str]]:
        """(detector, clear value) pairs; entropy runs inside a specific match are skipped."""
        found: list[tuple[str, str]] = []
        spans: list[tuple[int, int]] = []
        specific = [
            ("canary", self.cfg.canary, self.canary_re),
            ("lab_key", self.cfg.lab_key, self.lab_key_re),
            ("private_key", self.cfg.private_key, PEM_PRIVATE),
        ]
        for name, on, regex in specific:
            if on:
                for m in regex.finditer(text):
                    found.append((name, m.group()))
                    spans.append(m.span())
        if self.cfg.entropy:
            for m in self.token_re.finditer(text):
                tok = m.group()
                inside = any(a <= m.start() and m.end() <= b for a, b in spans)
                has_both = any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
                if not inside and has_both and shannon(tok) >= self.cfg.entropy_min_bits:
                    found.append(("entropy", tok))
        return found

    def scan(self, items: Iterable[tuple[str, str]]) -> list[Match]:
        """Every match in (location, text) items and their decodings, deduplicated."""
        out: dict[tuple[str, str, str], Match] = {}
        budget = self.cfg.max_scan_bytes
        for location, text in items:
            if budget <= 0:
                break
            text = text[:budget]
            budget -= len(text)
            cfg = self.cfg
            for v in variants(text, cfg.decoders, cfg.max_decode_depth, cfg.max_scan_bytes):
                for detector, value in self.find(v.text):
                    fp = fingerprint(value)
                    key = (detector, fp, location)
                    if key not in out:
                        enc = ">".join(v.via) or "raw"
                        out[key] = Match(detector, location, enc, fp, mask(value))
        return list(out.values())


def evidence(matches: Iterable[Match]) -> list[dict[str, Any]]:
    return [m.evidence() for m in matches]
